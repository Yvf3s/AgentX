-- 0002_work_model.down.sql — reverse of 0002_work_model.up.sql.

BEGIN;

DROP INDEX IF EXISTS run_events_task_idx;
DROP INDEX IF EXISTS run_events_event_id_key;

ALTER TABLE run_events
    DROP COLUMN IF EXISTS event_id,
    DROP COLUMN IF EXISTS causation_id,
    DROP COLUMN IF EXISTS correlation_id,
    DROP COLUMN IF EXISTS schema_version,
    DROP COLUMN IF EXISTS task_id,
    DROP COLUMN IF EXISTS intent_id,
    DROP COLUMN IF EXISTS project_id;

DROP TABLE IF EXISTS tasks;
DROP TABLE IF EXISTS intents;

DROP INDEX IF EXISTS runs_project_created_idx;
ALTER TABLE runs DROP COLUMN IF EXISTS project_id;

DROP TABLE IF EXISTS projects;

COMMIT;