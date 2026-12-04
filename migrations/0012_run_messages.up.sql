-- 0012_run_messages.up.sql — MainAgent conversation messages (P4-03).
--
-- Rationale (required for a Phase 4 schema change): the WebUI Run Workspace needs
-- a durable operator↔MainAgent conversation that survives a page refresh and is
-- part of the run's authoritative history. run_events is the append-only business
-- journal; a conversation is a distinct, queryable resource with its own ordering
-- and role, so it gets its own table rather than being reconstructed from event
-- payloads. Additive only; no existing table changes.

BEGIN;

CREATE TABLE run_messages (
    id         text PRIMARY KEY,
    run_id     text NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
    role       text NOT NULL CHECK (role IN ('operator', 'main_agent', 'system')),
    content    text NOT NULL CHECK (length(content) > 0),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX run_messages_run_created_idx ON run_messages (run_id, created_at);

COMMIT;
