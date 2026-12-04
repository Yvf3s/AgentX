-- 0008_retry_policy.up.sql — P2-6 approved retry semantics.
--
-- Approved: max_attempts = 3 INCLUDING the first execution; default is no_retry;
-- only tasks explicitly marked retryable may be retried automatically.
--
-- Phase 2 shipped with retryable defaulting to TRUE (opt-out). The approval makes
-- the safe default the other way: a task is NOT retried unless it says so. This
-- migration flips the column default and back-fills nothing (existing rows keep
-- their recorded value, so no history is rewritten).

BEGIN;

ALTER TABLE tasks
    ALTER COLUMN retryable SET DEFAULT false;

-- max_attempts already defaults to 3 and CHECK (attempts <= max_attempts) exists
-- from 0005; assert the intent here so a future change is a visible migration.
COMMENT ON COLUMN tasks.max_attempts IS
    'Total attempts allowed, including the first execution (approved: 3).';
COMMENT ON COLUMN tasks.retryable IS
    'true only when the task is provably side-effect free; default false (no_retry).';

COMMIT;
