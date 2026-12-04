-- 0020_goals_constraints.up.sql — goal and constraint management (T7-01-D).
--
-- Goals are the planner/MainAgent's explicit, verifiable objectives. They are
-- SEPARATE from intents: an intent is a scheduling unit derived from a plan; a goal
-- is an outcome with acceptance criteria and a verification state that must be
-- backed by real evidence. goal_met checks these rows, never a model's prose.
--
-- Constraints are allow/deny operation rules with an explicit scope. The default is
-- deny; deny beats allow. They cannot widen the system safety boundary (the Guard
-- still enforces scope/permissions); they only narrow what a run may do.

BEGIN;

CREATE TABLE goals (
    id                  text PRIMARY KEY,
    run_id              text NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
    -- Stable identity within a run so re-setting the same goal is idempotent.
    goal_key            text NOT NULL CHECK (length(goal_key) > 0),
    description         text NOT NULL CHECK (length(description) > 0),
    -- Higher priority = more important. Ties broken by created_at.
    priority            integer NOT NULL DEFAULT 0,
    -- Acceptance criteria: a JSON array of strings the goal is judged against.
    acceptance_criteria jsonb NOT NULL DEFAULT '[]'::jsonb,
    -- Logical dependencies: goal keys that must be VERIFIED before this one counts.
    depends_on          text[] NOT NULL DEFAULT '{}',
    status              text NOT NULL DEFAULT 'PENDING'
                        CHECK (status IN ('PENDING','ACTIVE','VERIFIED','FAILED','INSUFFICIENT')),
    -- The evidence id that proved the goal, when VERIFIED. Empty otherwise.
    verified_evidence   text NOT NULL DEFAULT '',
    -- Whether this goal is REQUIRED for the run to be considered complete.
    required            boolean NOT NULL DEFAULT true,
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT goals_run_key_unique UNIQUE (run_id, goal_key)
);

CREATE INDEX goals_run_status_idx ON goals (run_id, status);

CREATE TABLE constraints (
    id          text PRIMARY KEY,
    run_id      text NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
    -- 'allow' or 'deny'. deny wins over allow.
    kind        text NOT NULL CHECK (kind IN ('allow','deny')),
    -- What the constraint is about, e.g. 'tool', 'target', 'action'.
    scope       text NOT NULL CHECK (length(scope) > 0),
    -- The subject within the scope, e.g. a tool id or a host.
    subject     text NOT NULL CHECK (length(subject) > 0),
    reason      text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT constraints_run_kind_scope_subject_unique UNIQUE (run_id, kind, scope, subject)
);

CREATE INDEX constraints_run_idx ON constraints (run_id);

COMMENT ON TABLE goals IS 'verifiable objectives (T7-01-D); goal_met checks these, not model prose';
COMMENT ON TABLE constraints IS 'allow/deny operation rules; default deny, deny beats allow';

COMMIT;
