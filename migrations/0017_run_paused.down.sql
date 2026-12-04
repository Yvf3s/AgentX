-- 0017_run_paused.down.sql
BEGIN;
-- A paused run cannot exist once the status is removed; move any to FAILED first so the
-- narrower constraint applies.
UPDATE runs SET status = 'FAILED' WHERE status = 'PAUSED';
ALTER TABLE runs DROP CONSTRAINT IF EXISTS runs_status_check;
ALTER TABLE runs ADD CONSTRAINT runs_status_check
    CHECK (status IN ('CREATED', 'RUNNING', 'COMPLETED', 'PARTIAL', 'FAILED', 'CANCELLED'));
COMMIT;
