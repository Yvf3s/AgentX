BEGIN;

-- MCP servers an operator can attach to a run.
--
-- WHY A TABLE AND NOT ENV VARS
-- ----------------------------
-- The tool catalogue is a security surface: which agent may call which external tool is a
-- decision someone has to make deliberately and be able to see later. Env vars would make
-- that decision invisible after the fact and impossible to change without a restart.
--
-- The row is the SERVER, not a tool. Tools are discovered at connect time and change when
-- the server is upgraded; storing them would mean storing a stale copy of someone else's
-- contract. What is stored here is the operator's decision: this server exists, it is
-- (or is not) enabled, and these agents may reach it.
CREATE TABLE mcp_servers (
    id          text PRIMARY KEY,
    name        text NOT NULL CHECK (length(name) > 0),
    -- command is the executable to spawn; args is the JSON array after it.
    -- Kept as two columns rather than one shell string: there is no shell here, so a
    -- value with a space cannot silently become two arguments.
    command     text NOT NULL CHECK (length(command) > 0),
    args        jsonb NOT NULL DEFAULT '[]'::jsonb,
    -- env is a JSON object of extra environment variables for the child process.
    -- Secrets do NOT belong here; this table is readable by the API.
    env         jsonb NOT NULL DEFAULT '{}'::jsonb,
    -- enabled is the operator's master switch. A disabled server is never spawned.
    enabled     boolean NOT NULL DEFAULT true,
    -- agents lists which agent parties may call this server's tools: main / planner / worker.
    -- An empty array means NOBODY, not everybody: the default must be closed, and an
    -- operator who wants a server usable has to say by whom.
    agents      text[] NOT NULL DEFAULT '{}',
    -- connect_timeout_seconds bounds the spawn + initialize handshake. A server that hangs
    -- on startup must not hang the run.
    connect_timeout_seconds integer NOT NULL DEFAULT 30
                CHECK (connect_timeout_seconds BETWEEN 1 AND 300),
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT mcp_servers_name_unique UNIQUE (name)
);

CREATE INDEX mcp_servers_enabled_idx ON mcp_servers (enabled);

COMMIT;
