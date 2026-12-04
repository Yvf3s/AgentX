-- 0003_outbox.up.sql — Transactional outbox and audit trail (ADR-0006 §6).
--
-- Division of responsibility (approved):
--   run_events  immutable business record + replay source; never updated
--   outbox      delivery state and retries; published_at/attempts change
--   audit_logs  security audit; immutable
--
-- All three are written in the same transaction as the business state change.

BEGIN;

-- ---------------------------------------------------------------------------
-- outbox: one row per event to deliver. The row is created in the same
-- transaction as the state change, so a committed state change always has a
-- pending delivery.
-- ---------------------------------------------------------------------------
CREATE TABLE outbox (
    -- Sequence primary key gives insertion order for fair delivery.
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    -- event_id is the idempotency key for consumers.
    event_id     text NOT NULL,
    kind         text NOT NULL CHECK (length(kind) > 0),
    run_id       text REFERENCES runs (id) ON DELETE CASCADE,
    project_id   text REFERENCES projects (id) ON DELETE RESTRICT,
    -- Business entity the event is about (intent, task, asset, ...).
    entity_id    text NOT NULL DEFAULT '',
    payload      jsonb NOT NULL,
    schema_version integer NOT NULL DEFAULT 1,

    -- Delivery state. At-least-once: published_at set once a consumer succeeded.
    published_at timestamptz,
    attempts     integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    max_attempts integer NOT NULL DEFAULT 10 CHECK (max_attempts >= 1),
    last_error   text,
    -- Earliest time this row may be delivered again (backoff).
    available_at timestamptz NOT NULL DEFAULT now(),

    created_at   timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT outbox_event_id_unique UNIQUE (event_id),
    CONSTRAINT outbox_payload_object CHECK (jsonb_typeof(payload) = 'object')
);

-- Delivery query: oldest unpublished, available row.
CREATE INDEX outbox_pending_idx ON outbox (id)
    WHERE published_at IS NULL;

CREATE INDEX outbox_run_idx ON outbox (run_id, id);

-- ---------------------------------------------------------------------------
-- outbox_consumers: one row per logical consumer with its cursor.
-- ---------------------------------------------------------------------------
CREATE TABLE outbox_consumers (
    name          text PRIMARY KEY,
    -- Highest outbox id this consumer has processed.
    last_event_id bigint NOT NULL DEFAULT 0,
    updated_at    timestamptz NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------------
-- consumed_events: consumer-side deduplication. At-least-once delivery means a
-- consumer may see the same event twice; this table makes handling idempotent.
-- ---------------------------------------------------------------------------
CREATE TABLE consumed_events (
    consumer_name text NOT NULL REFERENCES outbox_consumers (name) ON DELETE CASCADE,
    event_id      text NOT NULL,
    consumed_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (consumer_name, event_id)
);

-- ---------------------------------------------------------------------------
-- audit_logs: security audit, separate from business events.
-- ---------------------------------------------------------------------------
CREATE TABLE audit_logs (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at  timestamptz NOT NULL DEFAULT now(),
    run_id       text,
    project_id   text,
    -- Who or what acted: operator, role name or process identity. Never a model.
    actor        text NOT NULL CHECK (length(actor) > 0),
    action       text NOT NULL CHECK (length(action) > 0),
    -- Outcome classification, stable and machine-readable.
    outcome      text NOT NULL CHECK (outcome IN ('allow', 'deny', 'error', 'info')),
    target       text NOT NULL DEFAULT '',
    detail       jsonb NOT NULL DEFAULT '{}'::jsonb,
    -- Correlation for cross-referencing with run_events.
    event_id     text
);

CREATE INDEX audit_logs_run_idx ON audit_logs (run_id, occurred_at DESC);
CREATE INDEX audit_logs_outcome_idx ON audit_logs (outcome, occurred_at DESC);

COMMIT;