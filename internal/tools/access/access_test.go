package access_test

// T9: this package is the SINGLE source of per-agent tool visibility. The tests below pin
// the properties that make that true, because the whole point is that no second list exists
// to drift from it.

import (
	"testing"

	"github.com/Yvf3s/agentx/internal/tools/access"
)

var allSDK = []string{"Read", "Write", "Edit", "MultiEdit", "LS", "Glob", "Grep", "Bash", "WebFetch", "web_search"}

// TestMainAgentSeesNoSDK: the MainAgent is a conversation surface.
func TestMainAgentSeesNoSDK(t *testing.T) {
	if got := access.SDKFor(access.AgentMain, allSDK); len(got) != 0 {
		t.Fatalf("main must see no SDK tool, got %v", got)
	}
	// And the deny-list derived from the same table must refuse every SDK tool.
	denied := access.DeniedSDK(access.AgentMain, allSDK)
	if len(denied) != len(allSDK) {
		t.Fatalf("main deny-list = %v, want all %d", denied, len(allSDK))
	}
}

// TestPlannerSeesBashButNotWrites: situational awareness, no file mutation.
func TestPlannerSeesBashButNotWrites(t *testing.T) {
	allowed := access.SDKFor(access.AgentPlanner, allSDK)
	want := map[string]bool{"Read": true, "LS": true, "Glob": true, "Grep": true, "Bash": true}
	for _, id := range allowed {
		if !want[id] {
			t.Errorf("planner must not see %q", id)
		}
		delete(want, id)
	}
	if len(want) != 0 {
		t.Errorf("planner is missing %v", want)
	}
	for _, id := range []string{"Write", "Edit", "MultiEdit", "WebFetch", "web_search"} {
		if !contains(access.DeniedSDK(access.AgentPlanner, allSDK), id) {
			t.Errorf("planner deny-list must contain %q", id)
		}
	}
}

// TestWorkerSeesEverySDK: the worker does the work.
func TestWorkerSeesEverySDK(t *testing.T) {
	if got := access.SDKFor(access.AgentWorker, allSDK); len(got) != len(allSDK) {
		t.Fatalf("worker must see all %d SDK tools, got %d", len(allSDK), len(got))
	}
	if denied := access.DeniedSDK(access.AgentWorker, allSDK); len(denied) != 0 {
		t.Fatalf("worker deny-list must be empty, got %v", denied)
	}
}

// TestUnknownAgentFailsClosed: a typo must not grant the SDK.
func TestUnknownAgentFailsClosed(t *testing.T) {
	if got := access.SDKFor("custom-unknown", allSDK); len(got) != 0 {
		t.Fatalf("unknown agent got %v, want nothing", got)
	}
	if got := access.DeniedSDK("custom-unknown", allSDK); len(got) != len(allSDK) {
		t.Fatalf("unknown agent deny-list = %v, want all", got)
	}
}

// TestVisibilityAndDenyListCannotDisagree is the property this package exists for.
//
// Before T9 the visible set and the Guard's deny-list were two hand-written lists. Editing
// one and not the other produced a tool that was invisible but callable, or visible but
// refused — and nothing detected it. Deriving both from one table makes disagreement
// impossible, and this test states that as an invariant.
func TestVisibilityAndDenyListCannotDisagree(t *testing.T) {
	for _, agent := range access.AllAgents() {
		visible := map[string]bool{}
		for _, id := range access.SDKFor(agent, allSDK) {
			visible[id] = true
		}
		denied := map[string]bool{}
		for _, id := range access.DeniedSDK(agent, allSDK) {
			denied[id] = true
		}
		for _, id := range allSDK {
			switch {
			case visible[id] && denied[id]:
				t.Errorf("%s: %q is both visible and denied", agent, id)
			case !visible[id] && !denied[id]:
				t.Errorf("%s: %q is neither visible nor denied (a gap the Guard cannot see)", agent, id)
			}
		}
	}
}

// TestPlannerCanRecordTheProduct pins that a Planner who reconnaissance-and-done can leave a
// complete record.
//
// run-565a0df9658d46d0 COMPLETED with the flag and left 1 fact, 0 findings, 0 evidence rows
// and 0 assets: it had no tool to write them. A run that does the work and throws away the
// product is not a usable assessment — the finding is what the operator reads, and the
// endpoint asset is what the next run inherits.
// TestPlannerCannotDefineGoals pins the removal of set_goals from the Planner.
//
// The planner re-registered the goal on every re-plan with new wording, creating several
// REQUIRED goals for one intention; it proved one and the rest stayed PENDING, so the run
// reported PARTIAL with the flag captured (run-12c7aefe3beccc82).
func TestPlannerCannotDefineGoals(t *testing.T) {
	for _, id := range access.For(access.AgentPlanner).Managed {
		if id == "set_goals" {
			t.Fatal("the Planner must not define goals: it re-registers them on every re-plan " +
				"with new wording, producing several required goals for one intention")
		}
	}
	// The MainAgent keeps it: adding a goal is an OPERATOR action, delivered through the
	// MainAgent and accompanied by a notice to the planner.
	var mainHas bool
	for _, id := range access.For(access.AgentMain).Managed {
		if id == "set_goals" {
			mainHas = true
		}
	}
	if !mainHas {
		t.Error("the MainAgent must keep set_goals: it is the operator's channel")
	}
}

func TestPlannerCanRecordTheProduct(t *testing.T) {
	managed := map[string]bool{}
	for _, id := range access.For(access.AgentPlanner).Managed {
		managed[id] = true
	}
	for _, id := range []string{"record_fact", "report_finding", "insert_assets"} {
		if !managed[id] {
			t.Errorf("the Planner must be able to call %q", id)
		}
	}
	// prove_goal needs a node id, and report_finding produces one — so the pair must travel
	// together or the planner can find the answer and still not prove it.
	if !managed["prove_goal"] {
		t.Error("the Planner must be able to prove goals")
	}
}

func TestPlannerStillCannotUseTheStructuredReconTools(t *testing.T) {
	// The Planner's SDK set is Read/LS/Glob/Grep/Bash. The structured recon tools belong to
	// the worker: giving them to the planner would duplicate the worker's job rather than
	// let it record an incidental result.
	managed := map[string]bool{}
	for _, id := range access.For(access.AgentPlanner).Managed {
		managed[id] = true
	}
	for _, id := range []string{"http_probe", "endpoint_discover", "dns_lookup", "tls_inspect"} {
		if managed[id] {
			t.Errorf("%q belongs to the worker, not the Planner", id)
		}
	}
}

// TestOnlyMainAgentCanWriteSkills pins the asymmetry that keeps a skill from being a
// self-escalation channel.
//
// A skill is prose a model reads and may act on. A role that could rewrite one would be able
// to edit its own instructions, so writing sits with the operator's channel (MainAgent) while
// reading is open to the Planner and Worker — reading untrusted text grants no capability.
func TestOnlyMainAgentCanWriteSkills(t *testing.T) {
	writers := []string{"create_skill", "update_skill", "delete_skill"}

	main := map[string]bool{}
	for _, id := range access.For(access.AgentMain).Managed {
		main[id] = true
	}
	for _, id := range writers {
		if !main[id] {
			t.Errorf("the MainAgent must be able to %q: it is the operator's channel", id)
		}
	}

	for _, role := range []string{access.AgentPlanner, access.AgentWorker} {
		managed := map[string]bool{}
		for _, id := range access.For(role).Managed {
			managed[id] = true
		}
		for _, id := range writers {
			if managed[id] {
				t.Errorf("%s must NOT have %q: rewriting a skill rewrites its own instructions", role, id)
			}
		}
		// Reading is fine: loading a skill grants no capability.
		for _, id := range []string{"list_skills", "load_skill"} {
			if !managed[id] {
				t.Errorf("%s must be able to %q", role, id)
			}
		}
	}
}

func contains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}
