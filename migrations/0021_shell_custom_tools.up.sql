-- 0021_shell_custom_tools.up.sql — interactive shell sessions and custom tools (T7-01-F/G).
--
-- shell_sessions: an interactive shell is a long-lived process the agent drives with
-- shell_open (start) and shell_send (write input / read output). It is OFF by default
-- and only injected when an agent's binding enables interactive_shell. Sessions are
-- run-scoped: one run can never address another run's session.
--
-- custom_tools: HTTP / Shell / MCP tools defined by the operator. They create a row
-- here for management/audit, but they are NOT platform-catalogue tools and are NOT
-- bound like managed tools. An MCP tool is callable only after approval; the row
-- records the approval state and schema digest so a changed schema re-requires it.

BEGIN;

CREATE TABLE shell_sessions (
    id          text PRIMARY KEY,
    run_id      text NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
    -- The agent that owns the session (role name or custom agent id).
    agent       text NOT NULL DEFAULT '',
    -- Optional plan-local task the session belongs to.
    task_key    text NOT NULL DEFAULT '',
    -- The command that started the session (audit only).
    command     text NOT NULL DEFAULT '',
    status      text NOT NULL DEFAULT 'OPEN'
                CHECK (status IN ('OPEN','CLOSED')),
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX shell_sessions_run_idx ON shell_sessions (run_id, status);

CREATE TABLE custom_tools (
    id            text PRIMARY KEY,
    -- Operator-facing name. For MCP tools this is mcp__<server>__<tool>.
    name          text NOT NULL CHECK (length(name) > 0),
    kind          text NOT NULL CHECK (kind IN ('http','shell','mcp')),
    -- JSON config: method/url/headers/query/body/timeout for http; env for shell;
    -- server/tool/schema_digest for mcp.
    config        jsonb NOT NULL DEFAULT '{}'::jsonb,
    -- Approval state. MCP tools must be approved before they can be bound/injected.
    approved      boolean NOT NULL DEFAULT false,
    approved_by   text NOT NULL DEFAULT '',
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT custom_tools_name_unique UNIQUE (name)
);

CREATE INDEX custom_tools_kind_idx ON custom_tools (kind);

COMMENT ON TABLE shell_sessions IS 'interactive shell sessions (T7-01-F); run-scoped, off by default';
COMMENT ON TABLE custom_tools IS 'operator-defined HTTP/Shell/MCP tools (T7-01-G); not platform-catalogue; MCP requires approval';

COMMIT;
