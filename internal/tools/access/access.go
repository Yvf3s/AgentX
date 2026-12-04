// Package access is the SINGLE definition of which tools each agent may see.
//
// WHY THIS PACKAGE EXISTS
// -----------------------
// Before T9 the same decision was written in three places and none of them was authoritative:
//
//	roles.mainAgentTools / plannerTools / workerTools   the legacy per-role boolean
//	binding.PlannerSDK / plannerSDKDenied               the effective visibility set
//	cmd/agent.plannerDeniedTools                        the Guard's execution deny-list
//
// The middle one silently OVERRODE the first (roles.run replaces the ToolPolicy with the
// binder's set whenever a binder is configured), so editing roles.plannerTools did nothing —
// a trap that cost a full debugging round: the Planner still had no Bash after the "fix".
// The third had to be kept in sync by hand with no mechanism enforcing it.
//
// This package is now the only place the answer lives. roles reads it for the legacy path,
// binding reads it to build the visible set, and the Guard's deny-list is DERIVED from it.
// Changing an agent's tools is one edit here.
//
// WHAT THIS IS NOT
// ----------------
// It is not the authorization boundary. The Guard still decides whether a specific CALL is
// allowed, from server-held state, and the Gateway still refuses unregistered tools. This
// table says what an agent can SEE; the Guard says what it may DO. Keeping those separate is
// deliberate: a visibility mistake must not become an authorization grant.
package access

import "sort"

// Agent names as they appear in bindings, traces and the Guard's deny-list.
const (
	AgentMain    = "main"
	AgentPlanner = "planner"
	AgentWorker  = "worker"
)

// Policy is one agent's tool visibility.
type Policy struct {
	// SDK lists the general-purpose tools the agent may see. Empty means none: the
	// MainAgent is a conversation surface and never acts on the target.
	SDK []string
	// Managed lists the domain tools the agent may see. A run-scoped binding row may
	// override this list; the SDK set is not overridable, because it is a property of the
	// role rather than of the run.
	Managed []string
	// AllSDK means "every registered SDK tool", which is what the Worker gets. It exists so
	// a nil SDK can unambiguously mean "none" (MainAgent) rather than "all".
	AllSDK bool
	// GoalMet and InteractiveShell are the opt-in specials.
	GoalMet          bool
	InteractiveShell bool
}

// defaultPolicies is the shipped table. It is a variable, not a const, only so tests can
// swap it; production code must not mutate it.
var defaultPolicies = map[string]Policy{
	// MainAgent: conversation only.
	//
	// SDK is EMPTY on purpose. The MainAgent relays the operator's intent and reports back;
	// it has no business reading files or running commands. It can still HAND WORK to the
	// Planner (that is a platform action, not a tool), which is the whole point of the
	// role — see cmd/agent.lifecycle, where the parsed intent is handed to the Planner.
	AgentMain: {
		SDK: nil,
		Managed: []string{
			"set_goals", "set_constraints", "prove_goal",
			// Skill CRUD belongs to the OPERATOR's channel.
			//
			// A skill is prose a model reads and may act on, so a role that could rewrite one
			// would be able to edit its own instructions. That is self-escalation by
			// documentation, and it is why writing a skill sits here rather than with the
			// Worker. Reading is different: the Planner and Worker may load a skill, because
			// reading untrusted text grants no capability.
			"list_skills", "load_skill", "create_skill", "update_skill", "delete_skill",
		},
	},

	// Planner: proposes AND looks before it proposes.
	//
	// Bash is here by the owner's decision (T9): the planner does its own situational
	// awareness — is the target reachable, what does the root path return, what stack is it
	// — so the plan is made from observations. The write tools are NOT here: a planner that
	// edits files has stopped planning.
	AgentPlanner: {
		SDK: []string{"Read", "LS", "Glob", "Grep", "Bash"},
		Managed: []string{
			"graph_overview", "list_untested_assets", "get_task_node_detail",
			"list_task_findings", "get_task_graph", "node_detail",
			"kill_work", "steer_work",
			// set_goals is NOT here.
			//
			// Defining the target is not the planner's job. When it had this tool it
			// re-registered the goal every time it re-planned, each time with slightly
			// different wording ("获取 X 上的 flag" → "获取该目标上的 flag" → "拿到 X 的 flag"),
			// producing several REQUIRED goals for ONE intention. The planner then proved the
			// one it remembered and the rest stayed PENDING, so the completion rule correctly
			// refused to finish — with the flag already captured
			// (run-12c7aefe3beccc82: 3 goals, 1 verified, PARTIAL).
			//
			// String de-duplication was tried three times (synonym table → core normalisation
			// → subset overlap) and each round the model found new wording. Removing the tool
			// removes the failure mode: goals are derived once at run creation, and only the
			// operator's MainAgent may add one (which notifies the planner and revives the run).
			"set_constraints", "prove_goal",
			// record_fact is how reconnaissance becomes citable. prove_goal needs a NODE ID,
			// and the only way the Planner can produce one is by recording what it observed.
			// Without this the planner could find the flag and still be unable to prove the
			// goal — which is exactly what happened on run-fb4b50bf9d9cdbcc.
			"record_fact",
			// report_finding and insert_assets are here for the case where reconnaissance
			// DOES the job.
			//
			// The Planner is not supposed to exploit, but P1 tells it to act when it has
			// already read the logic — and sometimes one curl settles the target. When that
			// happens the run has its deliverable but nothing describing it: measured on
			// run-565a0df9658d46d0, which COMPLETED with the flag and left 1 fact, 0 findings,
			// 0 evidence rows and 0 assets. "We got the flag" is not an assessment; the
			// operator needs the vulnerability record, and the next run needs the endpoint.
			//
			// evidence_record is deliberately NOT here: record_fact already carries the raw
			// excerpt, and the Planner citing its own probe is one hop of bookkeeping that the
			// fact's evidence field covers.
			"report_finding", "insert_assets",
			// Skills are READ here, never written: see AgentMain for why.
			"list_skills", "load_skill",
		},
	},

	// Worker: does the work and records it.
	AgentWorker: {
		AllSDK: true,
		Managed: []string{
			"report_finding", "insert_assets", "list_assets", "list_findings", "record_fact",
			"add_task_scope", "add_intent", "bind_finding_traffic", "add_finding",
			"graph_overview", "list_untested_assets", "node_detail",
			"set_goals", "set_constraints", "prove_goal",
			"finding_record", "evidence_record", "candidate_disposition",
			// A Worker may READ a skill for guidance. It may NOT create, update or delete
			// one: that would let it rewrite the instructions it is following.
			"list_skills", "load_skill",
		},
	},
}

// For returns the policy for one agent.
//
// An unknown agent gets the ZERO policy (nothing visible), which fails closed: a typo in an
// agent name must not silently grant the full tool set.
func For(agent string) Policy {
	return defaultPolicies[agent]
}

// SDKFor returns the SDK tools one agent may see, given the full registered SDK set.
//
// A nil SDK in the policy means "all of them" for roles that execute, and "none" for the
// MainAgent — the distinction is made by the policy's own value, not by the caller:
//
//   - MainAgent:  SDK = nil  -> none   (it is a conversation surface)
//   - Planner:    SDK = [...] -> exactly those
//   - Worker:     SDK = nil  -> all    (it does the work)
//
// To keep that unambiguous, the worker's entry declares AllSDK instead of relying on nil.
func SDKFor(agent string, allSDK []string) []string {
	p, ok := defaultPolicies[agent]
	if !ok {
		return nil
	}
	if p.AllSDK {
		return append([]string(nil), allSDK...)
	}
	return append([]string(nil), p.SDK...)
}

// DeniedSDK returns the SDK tools an agent must NEVER call, derived from the same table.
//
// This is what the Guard's DenyToolsByAgent consumes. Deriving it (rather than listing it
// by hand) is the point of this package: the visibility set and the deny-list cannot drift.
func DeniedSDK(agent string, allSDK []string) []string {
	p, ok := defaultPolicies[agent]
	if !ok {
		// Unknown agent: deny everything, matching the fail-closed visibility above.
		return append([]string(nil), allSDK...)
	}
	if p.AllSDK {
		return nil
	}
	allowed := make(map[string]bool, len(p.SDK))
	for _, id := range p.SDK {
		allowed[id] = true
	}
	denied := make([]string, 0, len(allSDK))
	for _, id := range allSDK {
		if !allowed[id] {
			denied = append(denied, id)
		}
	}
	sort.Strings(denied)
	return denied
}

// AllAgents lists the agents with a policy, for diagnostics and tests.
func AllAgents() []string {
	out := make([]string, 0, len(defaultPolicies))
	for a := range defaultPolicies {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}
