-- 0017_run_paused.up.sql — a PAUSED run status (T6-04 P0-5).
--
-- Rationale: a run that hits its budget allocation or a context limit it cannot compact is not
-- FAILED — the work is intact and can resume after a top-up or a context reduction. Recording
-- it as FAILED would be a false verdict, and would make the benchmark count a recoverable pause
-- as a model failure.
--
-- PAUSED is a NON-TERMINAL status: a run can leave PAUSED for RUNNING again when it resumes.
-- The pause reason and a resume snapshot live in run_events (kind='run.paused'), so the durable
-- record of WHY and WHAT is preserved without new columns here.
--
-- This migration only widens the CHECK constraint; no data is rewritten.

BEGIN;

ALTER TABLE runs DROP CONSTRAINT IF EXISTS runs_status_check;
ALTER TABLE runs ADD CONSTRAINT runs_status_check
    CHECK (status IN ('CREATED', 'RUNNING', 'COMPLETED', 'PARTIAL', 'FAILED', 'CANCELLED', 'PAUSED'));

-- A paused run carries no terminal_reason (it has not terminated); the existing constraint
-- already permits terminal_reason only for terminal statuses, and PAUSED is not one of them.

COMMENT ON COLUMN runs.status IS
  'CREATED|RUNNING|COMPLETED|PARTIAL|FAILED|CANCELLED|PAUSED; PAUSED is non-terminal and resumable';

COMMIT;
