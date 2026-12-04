-- 0006_task_run_guard.up.sql — close the cross-run gap on tasks.run_id.
--
-- tasks.run_id is denormalised from intents.run_id so claiming can filter by run
-- without a join. Nothing prevented a task from declaring an intent of run A and
-- a run_id of run B, which let the journal record that task's events under the
-- wrong run. A composite foreign key makes the invariant structural.

BEGIN;

-- Target for the composite key.
ALTER TABLE intents
    ADD CONSTRAINT intents_id_run_unique UNIQUE (id, run_id);

-- NO ACTION on purpose: tasks_intent_id_fkey already cascades from intents, and
-- two cascading paths would delete the same rows twice. This constraint only
-- guards the (intent_id, run_id) pairing.
ALTER TABLE tasks
    ADD CONSTRAINT tasks_intent_run_fk
    FOREIGN KEY (intent_id, run_id) REFERENCES intents (id, run_id);

COMMIT;
