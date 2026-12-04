-- 0010_scope_binding.down.sql — reverse of 0010_scope_binding.up.sql.

BEGIN;

DROP TRIGGER IF EXISTS run_events_event_id_required ON run_events;
DROP FUNCTION IF EXISTS run_events_require_event_id();

ALTER TABLE exploration_nodes DROP CONSTRAINT IF EXISTS exploration_nodes_run_project_fk;
ALTER TABLE runs DROP CONSTRAINT IF EXISTS runs_id_project_unique;

COMMIT;
