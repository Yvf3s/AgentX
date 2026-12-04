-- 0010_scope_binding.up.sql — close the run↔project binding gap (review P0).
--
-- exploration_nodes carried run_id -> runs(id) and project_id -> projects(id) as
-- two INDEPENDENT single-column foreign keys, so a node could claim a project its
-- run does not belong to. anchors then validated against that claimed project,
-- which let a run authorized for project B hold an anchor to project A's asset.
--
-- The fix makes the mismatch unrepresentable: runs gains (id, project_id) as a
-- unique key and exploration_nodes gets a composite FK on (run_id, project_id).

BEGIN;

ALTER TABLE runs
    ADD CONSTRAINT runs_id_project_unique UNIQUE (id, project_id);

ALTER TABLE exploration_nodes
    ADD CONSTRAINT exploration_nodes_run_project_fk
    FOREIGN KEY (run_id, project_id) REFERENCES runs (id, project_id)
    ON DELETE CASCADE;

-- run_events.event_id must be present for every NEW event (review P2-5). The
-- journal is append-only (trigger from 0005), so existing rows are NOT rewritten;
-- instead a trigger requires an event_id on INSERT. Historical rows keep NULL and
-- remain readable; every new row is forced to carry an identity.
CREATE OR REPLACE FUNCTION run_events_require_event_id() RETURNS trigger AS $$
BEGIN
    IF NEW.event_id IS NULL OR NEW.event_id = '' THEN
        RAISE EXCEPTION 'run_events.event_id is required for new events'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER run_events_event_id_required
    BEFORE INSERT ON run_events
    FOR EACH ROW EXECUTE FUNCTION run_events_require_event_id();

COMMIT;
