-- 0005_hardening.up.sql — structural guarantees found missing during Phase 2 review.
--
-- Additive only; no Phase 1/2 object is dropped or altered destructively except
-- where explicitly noted below.

BEGIN;

-- ---------------------------------------------------------------------------
-- Retry ceiling as a structural invariant, not a query-order property.
-- Without this an interleaving claim can push attempts past max_attempts.
-- ---------------------------------------------------------------------------
ALTER TABLE tasks
    ADD CONSTRAINT tasks_attempts_within_ceiling CHECK (attempts <= max_attempts);

-- ---------------------------------------------------------------------------
-- tasks.retryable: a lease expiry may only be retried automatically for work
-- that is provably side-effect free. Non-retryable work that expires goes to
-- UNVERIFIED (needs human attention) instead of being silently redone.
-- ---------------------------------------------------------------------------
ALTER TABLE tasks
    ADD COLUMN retryable boolean NOT NULL DEFAULT true;

-- ---------------------------------------------------------------------------
-- run_events is the immutable business record (ADR-0006 §6.1). Until now that was
-- only a convention; enforce it.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION run_events_immutable() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'run_events is append-only: % is not allowed', TG_OP
        USING ERRCODE = 'check_violation';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER run_events_no_update
    BEFORE UPDATE ON run_events
    FOR EACH ROW EXECUTE FUNCTION run_events_immutable();

-- Deletes are allowed only through the run cascade (deleting the parent run),
-- which PostgreSQL would otherwise block here as well. A direct row delete must
-- still be refused, so the trigger looks at the parent's existence.
CREATE OR REPLACE FUNCTION run_events_no_delete() RETURNS trigger AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM runs r WHERE r.id = OLD.run_id) THEN
        RAISE EXCEPTION 'run_events is append-only: direct delete is not allowed'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN OLD;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER run_events_no_delete
    BEFORE DELETE ON run_events
    FOR EACH ROW EXECUTE FUNCTION run_events_no_delete();

-- ---------------------------------------------------------------------------
-- Deletion semantics for runs (review finding): Phase 2 made runs undeletable
-- whenever evidence exists (RESTRICT) while outbox rows cascaded away. Both
-- behaviours were accidental. Make it explicit and reversible:
--   runs.archived_at  soft archive for normal lifecycle
--   outbox.run_id     ON DELETE RESTRICT, because an undelivered event must not
--                     silently vanish with its run
-- ---------------------------------------------------------------------------
ALTER TABLE runs
    ADD COLUMN archived_at timestamptz;

ALTER TABLE outbox
    DROP CONSTRAINT IF EXISTS outbox_run_id_fkey;
ALTER TABLE outbox
    ADD CONSTRAINT outbox_run_id_fkey FOREIGN KEY (run_id)
    REFERENCES runs (id) ON DELETE RESTRICT;

-- ---------------------------------------------------------------------------
-- Delivery-state honesty (review finding): published_at must mean "delivered",
-- never "abandoned". Abandoned rows are recorded separately and stay queryable.
-- ---------------------------------------------------------------------------
ALTER TABLE outbox
    ADD COLUMN abandoned_at timestamptz,
    ADD COLUMN claimed_at    timestamptz,
    ADD COLUMN claimed_by    text,
    ADD COLUMN claim_token   text;

CREATE INDEX outbox_abandoned_idx ON outbox (abandoned_at)
    WHERE abandoned_at IS NOT NULL;

COMMIT;