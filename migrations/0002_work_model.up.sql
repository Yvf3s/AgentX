-- 0002_work_model.up.sql — Phase 2 work model: projects, intents, tasks.
--
-- Additive and backward compatible:
--   - new tables only, plus nullable columns on existing tables
--   - existing rows in runs/run_events stay valid (the new columns are nullable
--     and are not back-filled with invented values)
--
-- Entity relationships (ADR-0006 §5.2):
--   Project 1..n Run 1..n Intent 1..n Task
--
-- The Task is the ONLY claimable entity and the ONLY table carrying lease
-- columns. An Intent can fan out into several Tasks; Intent.status is an
-- aggregate recomputed in the same transaction as a Task state change, so the
-- same lease is never maintained in two places.

BEGIN;

-- ---------------------------------------------------------------------------
-- projects: the authorization container. Shared assets live here, not per run.
-- ---------------------------------------------------------------------------
CREATE TABLE projects (
    id          text PRIMARY KEY,
    name        text NOT NULL CHECK (length(name) > 0),
    -- Authorization boundary is held by the service, not the model. It is stored
    -- for audit and for re-validation on every reuse, never as the authority.
    scope_note  text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------------
-- runs: add an optional project link. Nullable on purpose: Phase 1 rows predate
-- projects and are not rewritten by this migration.
-- ---------------------------------------------------------------------------
ALTER TABLE runs
    ADD COLUMN project_id text REFERENCES projects (id) ON DELETE RESTRICT;

CREATE INDEX runs_project_created_idx ON runs (project_id, created_at DESC);

-- ---------------------------------------------------------------------------
-- intents: logical units proposed by the Planner. No lease columns here.
-- ---------------------------------------------------------------------------
CREATE TABLE intents (
    id           text PRIMARY KEY,
    run_id       text NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
    -- Stable identity of the intent within a run, used for idempotent planning.
    intent_key   text NOT NULL CHECK (length(intent_key) > 0),
    goal         text NOT NULL CHECK (length(goal) > 0),
    -- Aggregate status derived from Tasks; never a scheduling state of its own.
    status       text NOT NULL DEFAULT 'PENDING'
                 CHECK (status IN ('PENDING', 'ACTIVE', 'DONE', 'FAILED', 'CANCELLED')),
    -- Logical dependency: this intent may only start after the listed intents.
    depends_on   text[] NOT NULL DEFAULT '{}',
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT intents_run_key_unique UNIQUE (run_id, intent_key)
);

CREATE INDEX intents_run_status_idx ON intents (run_id, status);

-- ---------------------------------------------------------------------------
-- tasks: execution units. The single claimable object.
-- ---------------------------------------------------------------------------
CREATE TABLE tasks (
    id               text PRIMARY KEY,
    intent_id        text NOT NULL REFERENCES intents (id) ON DELETE CASCADE,
    -- Denormalised run id: lets the claim query filter by run without a join and
    -- lets the isolation constraints be expressed directly.
    run_id           text NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
    -- Stable identity of the task within its intent; repeated planning with the
    -- same key must not create a second executable unit.
    task_key         text NOT NULL CHECK (length(task_key) > 0),
    kind             text NOT NULL CHECK (length(kind) > 0),
    payload          jsonb NOT NULL DEFAULT '{}'::jsonb,
    status           text NOT NULL DEFAULT 'PENDING'
                     CHECK (status IN ('PENDING', 'RUNNING', 'SUCCEEDED', 'FAILED',
                                       'CANCELLED', 'UNVERIFIED', 'BLOCKED')),

    -- Attempt accounting: attempts is incremented on every claim and every
    -- reclaim, so an expired lease cannot be retried forever.
    attempts         integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    max_attempts     integer NOT NULL DEFAULT 3 CHECK (max_attempts >= 1),

    -- Lease columns. Only this table has them (ADR-0006 §5.2).
    lease_owner      text,
    lease_token      text,
    lease_expires_at timestamptz,

    -- Fencing: the last token that was accepted for a completion. A late
    -- submission carrying an older token is rejected by the conditional update.
    last_accepted_token text,

    result           jsonb,
    last_error       text,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT tasks_intent_key_unique UNIQUE (intent_id, task_key),

    -- Lease integrity: all three lease columns are set or none are.
    CONSTRAINT tasks_lease_complete CHECK (
        (lease_owner IS NULL AND lease_token IS NULL AND lease_expires_at IS NULL)
        OR (lease_owner IS NOT NULL AND lease_token IS NOT NULL AND lease_expires_at IS NOT NULL)
    ),
    -- A RUNNING task must hold a lease; a non-running task must not.
    CONSTRAINT tasks_running_requires_lease CHECK (
        (status = 'RUNNING') = (lease_token IS NOT NULL)
    )
);

-- Claim query: find the oldest claimable task.
CREATE INDEX tasks_claim_idx ON tasks (run_id, created_at)
    WHERE status = 'PENDING';

-- Reclaim query: find expired leases.
CREATE INDEX tasks_expired_lease_idx ON tasks (lease_expires_at)
    WHERE lease_token IS NOT NULL;

CREATE INDEX tasks_intent_status_idx ON tasks (intent_id, status);

-- ---------------------------------------------------------------------------
-- run_events: additive envelope columns. Existing rows keep NULL values and
-- remain valid; they are Phase 1 journal entries without correlation metadata.
-- ---------------------------------------------------------------------------
ALTER TABLE run_events
    ADD COLUMN project_id     text,
    ADD COLUMN intent_id      text,
    ADD COLUMN task_id        text,
    ADD COLUMN schema_version integer NOT NULL DEFAULT 1,
    ADD COLUMN correlation_id text,
    ADD COLUMN causation_id   text,
    ADD COLUMN event_id       text;

-- event_id is unique when present: it is the deduplication key for replay.
CREATE UNIQUE INDEX run_events_event_id_key ON run_events (event_id)
    WHERE event_id IS NOT NULL;

CREATE INDEX run_events_task_idx ON run_events (task_id, seq)
    WHERE task_id IS NOT NULL;

COMMIT;