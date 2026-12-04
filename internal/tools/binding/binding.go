// Package binding implements AgentX's per-agent tool binding (T7-01).
//
// It separates four concepts that were previously one hard-coded boolean:
//
//	tool definition  — the Go registration (descriptor + handler). Unchanged.
//	tool catalogue   — the MANAGED domain tools the platform offers. SDK tools and
//	                   custom tools are NOT in the catalogue.
//	agent binding    — which MANAGED tools an agent may SEE. Stored in
//	                   agent_tool_bindings (scope='default' preset, or 'run:<id>'
//	                   override).
//	execution perm   — the Guard. Unchanged; the only authority. A binding grants
//	                   visibility, never execution.
//
// SDK general-purpose tools are FIXED capability: every agent owns them, they are
// never in the catalogue and never in a binding row. This package computes the
// EFFECTIVE visible set for a role as: SDK tools (always) + bound managed tools +
// opt-in specials (goal_met, interactive_shell) when enabled.
package binding

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"

	"github.com/Yvf3s/agentx/internal/store"
	"github.com/Yvf3s/agentx/internal/tools/access"
)

// Special tool ids that are gated by opt-in flags rather than the tools array.
const (
	GoalMetToolID   = "goal_met"
	ShellOpenToolID = "shell_open"
	ShellSendToolID = "shell_send"
)

// T9: the per-agent SDK visibility now lives in internal/tools/access, which is the single
// table that also drives the Guard's deny-list. This package no longer keeps its own copy:
// the duplicate was silently authoritative over roles' policy, so an edit in either place
// could look correct and do nothing.

// sdkForAgent returns the SDK tools one agent may see, from the shared table.
func sdkForAgent(agent string, all []string) []string {
	return access.SDKFor(agent, all)
}

// Preset is a named default tool set for a role.
type Preset struct {
	// Managed is the list of managed tool ids the role may see by default.
	Managed []string
	// GoalMetOptIn / InteractiveShell are the special-tool switches.
	GoalMetOptIn     bool
	InteractiveShell bool
}

// DefaultPresets returns the shipped default binding for each role (T7-01 §九).
//
// goal_met is bound to NO role by default (high-weight tool; explicit opt-in only).
// interactive_shell is OFF by default. These are DEFAULTS, not hard limits: a
// run-scoped binding row can override them.
func DefaultPresets() map[string]Preset {
	return map[string]Preset{
		// goals preset: goal/constraint management + prove_goal.
		"goals": {
			Managed: []string{"set_goals", "set_constraints", "prove_goal"},
		},
		// auto preset: vulnerability reporting + asset management five-piece set.
		// The five ids are the T7-01 managed tools (verified against the registered
		// set): report_finding, insert_assets, list_assets, list_findings, record_fact.
		"auto": {
			Managed: []string{"report_finding", "insert_assets", "list_assets", "list_findings", "record_fact"},
		},
		// pentest preset.
		"pentest": {
			Managed: []string{"list_assets", "insert_assets", "report_finding", "list_findings", "add_task_scope"},
		},
		// Planner: exploration posture + cross-task queries + run control + goals.
		// Planner: posture + cross-task queries + run control + goals, and record_fact so
		// reconnaissance can be cited (prove_goal needs a node id).
		//
		// NOTE: this preset is only a FALLBACK. The authoritative list is
		// internal/tools/access; Resolve prefers a database binding row, then this preset.
		// Keep the two in sync or a run without a binding row will see a different set.
		"planner": {
			Managed: []string{
				"graph_overview", "list_untested_assets", "get_task_node_detail",
				"list_task_findings", "get_task_graph", "node_detail",
				"kill_work", "steer_work",
				// set_goals is deliberately absent: the planner judges goals, it does not
				// define them. See access.AgentPlanner for the failure this prevents.
				"set_constraints", "prove_goal",
				"record_fact",
				// A Planner that reconnaissance-and-done must leave a vulnerability record,
				// not just a fact. See access.AgentPlanner for why.
				"report_finding", "insert_assets",
			},
		},
		// MainAgent: goals + constraints + prove_goal.
		"main": {
			Managed: []string{
				"set_goals", "set_constraints", "prove_goal",
				// Skill CRUD is the operator's channel: see access.AgentMain.
				"list_skills", "load_skill", "create_skill", "update_skill", "delete_skill",
			},
		},
		// Worker: the domain tools a worker needs to do and record work. This preset
		// MUST include the existing recon + evidence/finding tools the worker already
		// uses, so migrating to the binding system does not drop current capability
		// (T7-01 test #16). It also carries the new domain read/write tools.
		"worker": {
			Managed: []string{
				// existing recon tools (network probes)
				"http_probe", "endpoint_discover", "dns_lookup", "tls_inspect",
				// existing evidence/finding/candidate tools
				"evidence_record", "evidence_read", "evidence_consistency", "finding_verify",
				"finding_record", "candidate_disposition", "asset_query",
				// helper tools used by scripted/e2e runs
				"echo", "asset_lookup", "read_fixture",
				// new domain read tools
				"list_assets", "list_findings", "get_task_node_detail", "get_task_graph",
				"list_untested_assets",
				// new domain write tools
				"record_fact", "insert_assets", "report_finding", "add_task_hint", "add_finding",
				// T7-02: companies/scope + finding traffic
				"add_task_scope", "bind_finding_traffic",
			},
		},
	}
}

// Effective is the resolved visible tool set for one agent in one run.
type Effective struct {
	// SDK is the fixed general-purpose tool ids (always visible).
	SDK []string
	// Managed is the bound managed tool ids (visibility only; Guard still decides).
	Managed []string
	// GoalMet / InteractiveShell report whether the special tools are enabled.
	GoalMet          bool
	InteractiveShell bool
}

// VisibleIDs returns the full set of tool ids this agent may see: SDK + managed +
// enabled specials. The loop filters descriptors by this set; the Guard still
// authorizes every call.
func (e Effective) VisibleIDs() map[string]bool {
	out := make(map[string]bool, len(e.SDK)+len(e.Managed)+2)
	for _, id := range e.SDK {
		out[id] = true
	}
	for _, id := range e.Managed {
		out[id] = true
	}
	if e.GoalMet {
		out[GoalMetToolID] = true
	}
	if e.InteractiveShell {
		out[ShellOpenToolID] = true
		out[ShellSendToolID] = true
	}
	return out
}

// Resolver loads bindings from the database and merges them with the defaults.
type Resolver struct {
	store *store.Store
	// sdkIDs is the fixed general-purpose set, injected so this package does not
	// import the sdk package (avoids a cycle and keeps the set configurable).
	sdkIDs []string
}

// NewResolver builds a resolver. sdkIDs is the fixed general-purpose tool set.
func NewResolver(s *store.Store, sdkIDs []string) *Resolver {
	return &Resolver{store: s, sdkIDs: append([]string(nil), sdkIDs...)}
}

// Resolve computes the effective visible set for agent in runID.
//
// Precedence: a run-scoped binding row ('run:<runID>') overrides the default
// preset for that agent; otherwise the default preset for the role name is used.
// If neither exists the agent gets SDK tools only (fail-closed: no managed tools
// without an explicit binding).
func (r *Resolver) Resolve(ctx context.Context, runID, agent string) (Effective, error) {
	eff := Effective{SDK: sdkForAgent(agent, r.sdkIDs)}

	row, found, err := r.loadBinding(ctx, "run:"+runID, agent)
	if err != nil {
		return Effective{}, err
	}
	if !found {
		row, found, err = r.loadBinding(ctx, "default", agent)
		if err != nil {
			return Effective{}, err
		}
	}
	if found {
		eff.Managed = row.tools
		eff.GoalMet = row.goalMet
		eff.InteractiveShell = row.shell
		return eff, nil
	}

	// Fall back to the in-code default preset for the role name.
	if p, ok := DefaultPresets()[agent]; ok {
		eff.Managed = append([]string(nil), p.Managed...)
		eff.GoalMet = p.GoalMetOptIn
		eff.InteractiveShell = p.InteractiveShell
	}
	return eff, nil
}

type bindingRow struct {
	tools   []string
	goalMet bool
	shell   bool
}

func (r *Resolver) loadBinding(ctx context.Context, scope, agent string) (bindingRow, bool, error) {
	if r.store == nil {
		return bindingRow{}, false, nil
	}
	var rawTools string
	var goalMet, shell bool
	err := r.store.Pool().QueryRow(ctx, `
		select tools::text, goal_met_opt_in, interactive_shell
		  from agent_tool_bindings
		 where scope = $1 and agent = $2`, scope, agent).Scan(&rawTools, &goalMet, &shell)
	if err != nil {
		if isNoRows(err) {
			return bindingRow{}, false, nil
		}
		return bindingRow{}, false, fmt.Errorf("binding: load %s/%s: %w", scope, agent, err)
	}
	var tools []string
	if err := json.Unmarshal([]byte(rawTools), &tools); err != nil {
		return bindingRow{}, false, fmt.Errorf("binding: parse tools for %s/%s: %w", scope, agent, err)
	}
	sort.Strings(tools)
	return bindingRow{tools: tools, goalMet: goalMet, shell: shell}, true, nil
}

// SetBinding upserts a binding row. Used by the customisation API and tests.
func (r *Resolver) SetBinding(ctx context.Context, scope, agent string, tools []string, goalMet, shell bool) error {
	if r.store == nil {
		return fmt.Errorf("binding: no store")
	}
	if tools == nil {
		tools = []string{}
	}
	b, err := json.Marshal(tools)
	if err != nil {
		return err
	}
	_, err = r.store.Pool().Exec(ctx, `
		insert into agent_tool_bindings (id, scope, agent, tools, goal_met_opt_in, interactive_shell)
		values ($1, $2, $3, $4::jsonb, $5, $6)
		on conflict (scope, agent) do update
		   set tools = excluded.tools,
		       goal_met_opt_in = excluded.goal_met_opt_in,
		       interactive_shell = excluded.interactive_shell,
		       updated_at = now()`,
		"bind-"+scope+"-"+agent, scope, agent, string(b), goalMet, shell)
	if err != nil {
		return fmt.Errorf("binding: set %s/%s: %w", scope, agent, err)
	}
	return nil
}

// VisibleToolIDs implements roles.ToolBinder: it resolves the agent's effective
// binding and returns the full visible tool id set (SDK + managed + enabled
// specials). The Guard still authorizes every call.
func (r *Resolver) VisibleToolIDs(ctx context.Context, runID, agent string) (map[string]bool, error) {
	eff, err := r.Resolve(ctx, runID, agent)
	if err != nil {
		return nil, err
	}
	return eff.VisibleIDs(), nil
}
