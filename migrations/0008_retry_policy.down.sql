-- 0008_retry_policy.down.sql — restore the Phase 2 default.

BEGIN;

ALTER TABLE tasks ALTER COLUMN retryable SET DEFAULT true;
COMMENT ON COLUMN tasks.max_attempts IS NULL;
COMMENT ON COLUMN tasks.retryable IS NULL;

COMMIT;
