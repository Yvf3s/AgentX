-- 0019_agent_tool_bindings.up.sql — per-agent tool bindings (T7-01).
--
-- The tool system separates four concepts that used to be one hard-coded boolean:
--
--   tool definition   — the Go registration (descriptor + handler), unchanged.
--   tool catalogue    — the set of MANAGED domain tools the platform offers. SDK
--                       tools and custom tools are NOT in this catalogue.
--   agent binding     — which tools a given agent may SEE. This table.
--   effective execution permission — the Guard, which is unchanged and remains the
--                       only authority. A binding grants visibility, never execution.
--
-- A binding row is keyed by (scope, agent). scope is 'default' for the shipped
-- preset of a role, or 'run:<run_id>' for a single-run override. agent is a role
-- name ('planner','main','worker') or a custom agent id. tools is a JSON array of
-- tool ids; an empty array means "no managed tools" (SDK tools are always present
-- and are not listed here). SDK general-purpose tools are NEVER stored in this
-- table — they are fixed capability every agent owns.
--
-- The table stores only MANAGED tool selections. It cannot grant a capability the
-- Guard would refuse: the Guard still checks scope, permissions and approval on
-- every call.

BEGIN;

CREATE TABLE agent_tool_bindings (
    id          text PRIMARY KEY,
    -- 'default' or 'run:<run_id>'.
    scope       text NOT NULL CHECK (length(scope) > 0),
    -- role name or custom agent id.
    agent       text NOT NULL CHECK (length(agent) > 0),
    -- JSON array of managed tool ids this agent may see.
    tools       jsonb NOT NULL DEFAULT '[]'::jsonb,
    -- interactive_shell is OFF unless explicitly enabled for this agent.
    interactive_shell boolean NOT NULL DEFAULT false,
    -- goal_met is a high-weight tool bound to NO agent unless explicitly opted in.
    goal_met_opt_in   boolean NOT NULL DEFAULT false,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT agent_tool_bindings_scope_agent_unique UNIQUE (scope, agent)
);

CREATE INDEX agent_tool_bindings_scope_idx ON agent_tool_bindings (scope);

COMMENT ON TABLE agent_tool_bindings IS
  'per-agent managed-tool visibility (T7-01). SDK tools are fixed and not stored here; the Guard remains the only execution authority.';

COMMIT;
