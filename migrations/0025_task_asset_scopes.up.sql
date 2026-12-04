-- 0025_task_asset_scopes.up.sql — the run's authorized ASSET scope (T9 workflow v2).
--
-- WHY
-- ---
-- The workflow's first step registers the asset the operator named:
--   add_task_scope {kind:"ip", value:"203.0.113.10", reason:"..."}
-- and every later network action must stay inside it. That is a SCOPE record, not a
-- company authorization.
--
-- The old `task_scopes` table authorized a COMPANY for a task of the run. That concept
-- is removed by the owner's decision: there is one authorization question — "which
-- assets may this run touch" — and companies are not part of the answer.
--
-- ENFORCEMENT (not just bookkeeping)
-- ----------------------------------
-- These rows are the source of truth the Guard reads: a network tool whose target is
-- not covered here is OUT_OF_SCOPE. Recording without enforcing would make the first
-- workflow step theatre, so the Guard check ships with this migration (see
-- policy.GuardOptions.AssetScope).

BEGIN;

CREATE TABLE task_asset_scopes (
    id          text PRIMARY KEY,
    run_id      text NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
    -- Denormalised so the Guard can validate without a join on the hot path, and so a
    -- row can never authorize an asset in another project.
    project_id  text NOT NULL REFERENCES projects (id) ON DELETE RESTRICT,
    -- ip      : a single address (203.0.113.10)
    -- cidr    : a network (10.0.0.0/8)
    -- domain  : a hostname (example.com) — exact match, no suffix wildcard
    -- url     : a full origin (http://h:8080) — scheme+host+port
    kind        text NOT NULL CHECK (kind IN ('ip','cidr','domain','url')),
    -- Normalized value: lower-case, no scheme/port for ip/cidr/domain.
    value       text NOT NULL CHECK (length(value) > 0),
    -- Optional port narrowing. NULL means "the scheme default / any port for this asset",
    -- which is what a bare IP entry means in practice.
    port        integer CHECK (port IS NULL OR (port >= 1 AND port <= 65535)),
    reason      text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now(),

    -- Re-registering the same asset is a no-op, not a duplicate.
    CONSTRAINT task_asset_scopes_unique UNIQUE (run_id, kind, value, port)
);

CREATE INDEX task_asset_scopes_run_idx ON task_asset_scopes (run_id);

-- The company-authorization table is removed. Companies themselves stay: they are a
-- project-level concept other screens read, and dropping them would be a data loss
-- unrelated to this change. Only the task-level authorization rows go.
DROP TABLE IF EXISTS task_scopes;

COMMIT;
