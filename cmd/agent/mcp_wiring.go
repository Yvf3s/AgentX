package main

// MCP wiring: connect the enabled servers a run is allowed to use, register their tools.
//
// WHERE THIS RUNS
// ---------------
// Inside buildRegistry, which is the single place the tool catalogue is assembled for both
// the CLI (`agent run`) and the cockpit (`agent serve`). Putting it anywhere else would mean
// two code paths, and only one of them would be exercised by a test.
//
// WHAT IT DOES NOT DO
// -------------------
// It does not decide who may call what. A server names the agents it serves in
// mcp_servers.agents; this file registers each discovered tool and, when the list is not
// "everyone", records the restriction in the Guard's per-agent deny list. The Guard still
// evaluates every call afterwards, and the platform's default is still deny.
//
// It also does not spawn anything when there is no store: `agent run --no-db` has no
// mcp_servers rows, so there is nothing to connect.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/Yvf3s/agentx/internal/config"
	"github.com/Yvf3s/agentx/internal/mcp"
	scopepkg "github.com/Yvf3s/agentx/internal/policy/scope"
	"github.com/Yvf3s/agentx/internal/store"
	"github.com/Yvf3s/agentx/internal/tools"
)

// mcpRuntime owns the sessions opened for one registry. Close is called when the run ends.
type mcpRuntime struct {
	sessions []*mcp.Session
}

// Close terminates every child process. Idempotent.
func (r *mcpRuntime) Close() {
	if r == nil {
		return
	}
	for _, s := range r.sessions {
		_ = s.Close()
	}
	r.sessions = nil
}

// mcpServerRow is one enabled server with its agent assignment.
type mcpServerRow struct {
	cfg mcp.ServerConfig
}

// loadEnabledMCPServers reads the enabled servers.
func loadEnabledMCPServers(ctx context.Context, s *store.Store) ([]mcpServerRow, error) {
	rows, err := s.Pool().Query(ctx, `
		select id, name, command, args, env, agents, connect_timeout_seconds
		  from mcp_servers where enabled order by name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []mcpServerRow
	for rows.Next() {
		var cfg mcp.ServerConfig
		var argsRaw, envRaw []byte
		var timeout int
		if err := rows.Scan(&cfg.ID, &cfg.Name, &cfg.Command, &argsRaw, &envRaw,
			&cfg.Agents, &timeout); err != nil {
			continue
		}
		_ = json.Unmarshal(argsRaw, &cfg.Args)
		envMap := map[string]string{}
		_ = json.Unmarshal(envRaw, &envMap)
		cfg.Env = envMap
		cfg.ConnectTimeout = time.Duration(timeout) * time.Second
		out = append(out, mcpServerRow{cfg: cfg})
	}
	return out, nil
}

// mcpDenyFor returns the per-agent deny entries an MCP tool needs.
//
// The Guard's deny list is the ONLY place a per-agent tool restriction is enforced: the
// visibility table (internal/tools/access) is a static list that cannot know about tools
// discovered at runtime, so an MCP tool would otherwise be visible to every agent that has
// AllSDK. Denying it for the agents the operator did not name is what makes the assignment
// real.
func mcpDenyFor(toolID string, allowed []string) map[string][]string {
	allow := map[string]bool{}
	for _, a := range allowed {
		allow[a] = true
	}
	out := map[string][]string{}
	for _, agent := range allMCPAgents {
		if !allow[agent] {
			out[agent] = append(out[agent], toolID)
		}
	}
	return out
}

// registerMCPTools connects every enabled server and registers the tools its agents may use.
//
// FAILURE IS PER SERVER
// ---------------------
// A server that will not start is reported and skipped; the run continues without it. The
// alternative — failing the whole registry because one optional tool server is down — would
// turn a convenience into a single point of failure.
//
// A SERVER WITH NO AGENTS IS NOT STARTED
// --------------------------------------
// `agents` empty means nobody may use it. Spawning a process for a server no agent can reach
// would cost startup time and a child process for nothing.
func registerMCPTools(ctx context.Context, reg *tools.MapToolRegistry, s *store.Store,
	denyByAgent map[string][]string, stderr io.Writer) *mcpRuntime {

	rt := &mcpRuntime{}
	if s == nil {
		return rt
	}
	if stderr == nil {
		stderr = io.Discard
	}

	servers, err := loadEnabledMCPServers(ctx, s)
	if err != nil {
		fmt.Fprintf(stderr, "mcp: load servers: %v\n", err)
		return rt
	}

	for _, srv := range servers {
		cfg := srv.cfg
		agents := normalizeMCPAgents(cfg.Agents)
		if len(agents) == 0 {
			fmt.Fprintf(stderr, "mcp %s: enabled but assigned to no agent; not started\n", cfg.Name)
			continue
		}

		sess, oerr := mcp.Open(ctx, cfg)
		if oerr != nil {
			// Say why, per server. A typo in the command is the common case, and the
			// operator needs the child's stderr to see it.
			fmt.Fprintf(stderr, "mcp %s: connect failed: %v\n", cfg.Name, oerr)
			continue
		}
		rt.sessions = append(rt.sessions, sess)

		for _, t := range sess.Tools() {
			toolID := mcp.ToolIDFor(cfg.Name, t.Name)
			desc := mcpToolDescriptor(toolID, cfg.Name, t)
			handler := &mcpToolHandler{session: sess, tool: t.Name, toolID: toolID}
			if rerr := reg.Register(desc, handler); rerr != nil {
				// A duplicate id means two servers sanitise to the same name; report it
				// rather than silently dropping one.
				fmt.Fprintf(stderr, "mcp %s: register %s: %v\n", cfg.Name, toolID, rerr)
				continue
			}
			// Restrict the tool to the agents the operator named.
			for agent, ids := range mcpDenyFor(toolID, agents) {
				denyByAgent[agent] = append(denyByAgent[agent], ids...)
			}
		}
		fmt.Fprintf(stderr, "mcp %s: %d tools available to %s\n",
			cfg.Name, len(sess.Tools()), strings.Join(agents, ","))
	}
	return rt
}

// normalizeMCPAgents lowercases and validates the stored list.
//
// An unknown party is DROPPED, not kept: it names an agent that does not exist, so keeping
// it would look like an assignment while granting nothing.
func normalizeMCPAgents(in []string) []string {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, a := range in {
		a = strings.ToLower(strings.TrimSpace(a))
		switch a {
		case "main", "planner", "worker":
			if !seen[a] {
				seen[a] = true
				out = append(out, a)
			}
		}
	}
	return out
}

// allMCPAgents is the closed set the deny-list logic inverts.
var allMCPAgents = []string{"main", "planner", "worker"}

// mcpToolDescriptor maps a discovered MCP tool into the catalogue.
//
// The schema is passed through UNCHANGED. Rewriting it would mean the platform validates
// arguments against something other than the server's own contract, so a call the server
// would accept could be rejected here (or worse, the reverse).
func mcpToolDescriptor(toolID, server string, t mcp.ToolInfo) tools.ToolDescriptor {
	schema := t.InputSchema
	if len(schema) == 0 {
		// A server that advertises no schema still takes an object; say so rather than
		// handing the gateway a nil schema.
		schema = json.RawMessage(`{"type":"object","additionalProperties":true}`)
	}
	desc := t.Description
	if strings.TrimSpace(desc) == "" {
		desc = "MCP tool " + t.Name + " from server " + server + "."
	}
	return tools.ToolDescriptor{
		ID:          toolID,
		Version:     "1.0.0",
		Description: desc + " (MCP server: " + server + ")",
		InputSchema: schema,
		// Read: an MCP tool observes the world through its server. A server that mutates
		// something is a decision the operator made by attaching it, and the Guard's
		// target rules still apply to the calls the model constructs.
		Risk:    tools.ToolRiskRead,
		Timeout: 60 * time.Second,
		Enabled: true,
	}
}

// mcpToolHandler forwards one call to its session.
type mcpToolHandler struct {
	session *mcp.Session
	tool    string
	toolID  string
}

// Execute implements tools.ToolHandler.
func (h *mcpToolHandler) Execute(ctx context.Context, args tools.Arguments) (tools.ToolResult, error) {
	out, err := h.session.Call(ctx, h.tool, json.RawMessage(args))
	if err != nil {
		return tools.ToolResult{}, fmt.Errorf("mcp %s: %w", h.toolID, err)
	}
	return tools.ToolResult{Content: out}, nil
}

// buildRegistryWithMCP assembles the catalogue, then connects MCP servers.
//
// WHY A WRAPPER
// -------------
// The Guard copies its per-agent deny list at construction, and MCP tools need entries there.
// The registry must therefore exist (and have discovered the MCP tools) before the Guard is
// built. This wrapper is the seam: it calls the shipped builder with a nil guard, adds MCP,
// and returns the deny entries the caller must fold into the Guard.
//
// A NIL GUARD IS SAFE HERE
// ------------------------
// Inside buildRegistry the guard is used only by list_assets and add_task_scope, both of
// which accept nil (nil means "no scope filtering", which is the documented harness
// behaviour). Those two tools are re-registered with the real guard by
// registerToolSystem once the Guard exists — see rebuildScopedTools.
func buildRegistryWithMCP(fixtures string, s *store.Store, sc scopepkg.Scope, cfg config.Config,
	stderr io.Writer) (*tools.MapToolRegistry, *mcpRuntime, map[string][]string, int) {

	reg, code := buildRegistry(fixtures, s, sc, cfg, nil, stderr)
	if code != exitOK {
		return nil, nil, nil, code
	}
	mcpDeny := map[string][]string{}
	rt := registerMCPTools(context.Background(), reg, s, mcpDeny, stderr)
	return reg, rt, mcpDeny, exitOK
}
