-- 0001_core.up.sql — Phase 1 minimal authoritative schema.
--
-- Scope discipline: only what Phase 1 actually writes is created here.
-- Intents, asset/exploration graphs, evidence and approvals arrive in Phase 2
-- and Phase 3 with their own migrations.
--
-- Status vocabulary follows PROJECT_SPEC §3.2 for Run; Intent states are not
-- modelled yet.

BEGIN;

CREATE TABLE runs (
    id              text PRIMARY KEY,
    goal            text NOT NULL CHECK (length(goal) > 0),
    status          text NOT NULL DEFAULT 'CREATED'
                    CHECK (status IN ('CREATED', 'RUNNING', 'COMPLETED', 'PARTIAL', 'FAILED', 'CANCELLED')),
    -- Terminal cause emitted by the agent loop ("completed", "max_rounds", ...).
    -- NULL while the run has not finished.
    terminal_reason text,
    round_count     integer NOT NULL DEFAULT 0 CHECK (round_count >= 0),
    tool_call_count integer NOT NULL DEFAULT 0 CHECK (tool_call_count >= 0),
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT runs_terminal_reason_requires_status
        CHECK (terminal_reason IS NULL OR status IN ('COMPLETED', 'PARTIAL', 'FAILED', 'CANCELLED'))
);

CREATE INDEX runs_status_created_idx ON runs (status, created_at DESC);

-- Append-only run journal. Phase 1 records loop/tool lifecycle facts; the
-- transactional outbox with consumer cursors is Phase 2 work and must not be
-- conflated with this table.
CREATE TABLE run_events (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    run_id     text NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
    seq        integer NOT NULL CHECK (seq >= 0),
    kind       text NOT NULL CHECK (length(kind) > 0),
    payload    jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT run_events_run_seq_key UNIQUE (run_id, seq)
);

CREATE INDEX run_events_run_created_idx ON run_events (run_id, created_at);

COMMIT;