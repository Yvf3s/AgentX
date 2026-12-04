-- 0005_hardening.down.sql — reverse of 0005_hardening.up.sql.

BEGIN;

DROP INDEX IF EXISTS outbox_abandoned_idx;
ALTER TABLE outbox
    DROP COLUMN IF EXISTS claim_token,
    DROP COLUMN IF EXISTS claimed_by,
    DROP COLUMN IF EXISTS claimed_at,
    DROP COLUMN IF EXISTS abandoned_at;

ALTER TABLE outbox DROP CONSTRAINT IF EXISTS outbox_run_id_fkey;
ALTER TABLE outbox
    ADD CONSTRAINT outbox_run_id_fkey FOREIGN KEY (run_id)
    REFERENCES runs (id) ON DELETE CASCADE;

ALTER TABLE runs DROP COLUMN IF EXISTS archived_at;

DROP TRIGGER IF EXISTS run_events_no_delete ON run_events;
DROP FUNCTION IF EXISTS run_events_no_delete();

DROP TRIGGER IF EXISTS run_events_no_update ON run_events;
DROP FUNCTION IF EXISTS run_events_immutable();

ALTER TABLE tasks DROP COLUMN IF EXISTS retryable;
ALTER TABLE tasks DROP CONSTRAINT IF EXISTS tasks_attempts_within_ceiling;

COMMIT;
