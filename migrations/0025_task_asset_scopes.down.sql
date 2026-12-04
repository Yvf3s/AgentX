-- 0025_task_asset_scopes.down.sql
BEGIN;
DROP INDEX IF EXISTS task_asset_scopes_run_idx;
DROP TABLE IF EXISTS task_asset_scopes;

-- Restore the company-authorization table with its original shape so a rollback is a
-- real rollback, not a half state.
CREATE TABLE task_scopes (
    id          text PRIMARY KEY,
    run_id      text NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
    task_key    text NOT NULL CHECK (length(task_key) > 0),
    company_id  text NOT NULL REFERENCES companies (id) ON DELETE CASCADE,
    reason      text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT task_scopes_unique UNIQUE (run_id, task_key, company_id)
);
CREATE INDEX task_scopes_run_idx ON task_scopes (run_id);
COMMIT;
