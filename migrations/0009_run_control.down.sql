-- 0009_run_control.down.sql — reverse of 0009_run_control.up.sql.

BEGIN;

DROP INDEX IF EXISTS runs_control_state_idx;
DROP TABLE IF EXISTS run_control_transitions;
ALTER TABLE runs
    DROP COLUMN IF EXISTS control_reason,
    DROP COLUMN IF EXISTS control_changed_at,
    DROP COLUMN IF EXISTS control_state;

COMMIT;
