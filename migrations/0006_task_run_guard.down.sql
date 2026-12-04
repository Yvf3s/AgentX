-- 0006_task_run_guard.down.sql — reverse of 0006_task_run_guard.up.sql.

BEGIN;

ALTER TABLE tasks DROP CONSTRAINT IF EXISTS tasks_intent_run_fk;
ALTER TABLE intents DROP CONSTRAINT IF EXISTS intents_id_run_unique;

COMMIT;
