-- 0011_approvals.up.sql — human approval store (ADR-0007 D2).
--
-- An approval authorizes ONE exact call: run + tool + argument digest. It is
-- created only by the operator CLI, never by the model, and it is consumed
-- atomically at most once. It can never override Scope or a hard deny: the Guard
-- consults it only on the REQUIRE_APPROVAL branch, after scope and permission
-- checks have already passed.

BEGIN;

CREATE TABLE approvals (
    id           text PRIMARY KEY,
    run_id       text NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
    tool_id      text NOT NULL CHECK (length(tool_id) > 0),
    -- sha256 of the exact arguments; an approval for different arguments is void.
    args_digest  text NOT NULL CHECK (args_digest ~ '^sha256:[0-9a-f]{64}$'),
    -- Operator identity. Never a model identity.
    granted_by   text NOT NULL CHECK (length(granted_by) > 0),
    granted_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    -- Set exactly once when consumed; a consumed approval is never valid again.
    consumed_at  timestamptz,
    -- Set when an operator revokes before use.
    revoked_at   timestamptz,
    reason       text NOT NULL DEFAULT '',

    CONSTRAINT approvals_expiry_after_grant CHECK (expires_at > granted_at)
);

-- Lookup is by the exact call tuple. Partial unique index prevents two live
-- approvals for the same call, so a caller cannot accumulate duplicates.
CREATE UNIQUE INDEX approvals_live_call_unique
    ON approvals (run_id, tool_id, args_digest)
    WHERE consumed_at IS NULL AND revoked_at IS NULL;

CREATE INDEX approvals_run_idx ON approvals (run_id, granted_at DESC);
CREATE INDEX approvals_expiry_idx ON approvals (expires_at)
    WHERE consumed_at IS NULL AND revoked_at IS NULL;

-- Consumption is a single conditional UPDATE; this function is the only way to
-- consume, so the "at most once" rule cannot be bypassed by ad-hoc SQL.
CREATE OR REPLACE FUNCTION consume_approval(p_id text) RETURNS boolean AS $$
DECLARE
    affected integer;
BEGIN
    UPDATE approvals
       SET consumed_at = now()
     WHERE id = p_id
       AND consumed_at IS NULL
       AND revoked_at IS NULL
       AND expires_at > now();
    GET DIAGNOSTICS affected = ROW_COUNT;
    RETURN affected = 1;
END;
$$ LANGUAGE plpgsql;

COMMIT;
