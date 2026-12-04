-- 0001_core.down.sql — reverse of 0001_core.up.sql.

BEGIN;

DROP INDEX IF EXISTS run_events_run_created_idx;
DROP TABLE IF EXISTS run_events;

DROP INDEX IF EXISTS runs_status_created_idx;
DROP TABLE IF EXISTS runs;

COMMIT;