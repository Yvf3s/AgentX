-- 0009_run_control.up.sql — pause / cancel / resume state (T2-10).
--
-- Run lifecycle gains an explicit control state distinct from Status:
--   status        what the run has done        (CREATED/RUNNING/COMPLETED/...)
--   control_state what the operator asked for  (ACTIVE/PAUSED/CANCELLED)
--
-- Keeping them separate means a paused run is still RUNNING (it has not failed),
-- and a cancelled run's status transition is recorded once, while the control
-- state explains why no new work is dispatched.
--
-- Additive only: existing rows get ACTIVE via the column default.

BEGIN;

ALTER TABLE runs
    ADD COLUMN control_state text NOT NULL DEFAULT 'ACTIVE'
        CHECK (control_state IN ('ACTIVE', 'PAUSED', 'CANCELLED'));

-- When the control state last changed, and why. Used for audit and for the
-- "resume from a safe checkpoint" rule.
ALTER TABLE runs
    ADD COLUMN control_changed_at timestamptz,
    ADD COLUMN control_reason     text;

-- A cancelled run must not be resumed; a paused run may. Encode the allowed
-- transitions in a helper table so the rule is queryable and testable.
CREATE TABLE run_control_transitions (
    from_state text NOT NULL CHECK (from_state IN ('ACTIVE', 'PAUSED', 'CANCELLED')),
    to_state   text NOT NULL CHECK (to_state IN ('ACTIVE', 'PAUSED', 'CANCELLED')),
    PRIMARY KEY (from_state, to_state)
);

INSERT INTO run_control_transitions (from_state, to_state) VALUES
    ('ACTIVE', 'PAUSED'),
    ('ACTIVE', 'CANCELLED'),
    ('PAUSED', 'ACTIVE'),      -- resume
    ('PAUSED', 'CANCELLED'),
    ('ACTIVE', 'ACTIVE'),      -- idempotent no-op
    ('PAUSED', 'PAUSED'),
    ('CANCELLED', 'CANCELLED');
    -- note: CANCELLED -> anything else is deliberately absent: cancel is final.

CREATE INDEX runs_control_state_idx ON runs (control_state)
    WHERE control_state <> 'ACTIVE';

COMMIT;