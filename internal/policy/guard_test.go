package policy_test

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"github.com/Yvf3s/agentx/internal/policy"
	scopepkg "github.com/Yvf3s/agentx/internal/policy/scope"
	"github.com/Yvf3s/agentx/internal/tools"
)

func mustScope(t *testing.T, entries ...string) scopepkg.Scope {
	t.Helper()
	s, err := scopepkg.NewScope(entries)
	if err != nil {
		t.Fatalf("NewScope: %v", err)
	}
	return s
}

func desc(id string, risk tools.ToolRisk, perms ...string) tools.ToolDescriptor {
	return tools.ToolDescriptor{
		ID: id, Version: "1", Description: "d",
		InputSchema:   json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{}}`),
		Risk:          risk,
		RequiredPerms: perms,
		Enabled:       true,
	}
}

func args(t *testing.T, m map[string]any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return b
}

func TestScopeMatching(t *testing.T) {
	sc := mustScope(t,
		"demo.example.invalid",
		"127.0.0.1",
		"10.0.0.0/24",
		"API.Example.INVALID.", // normalization: case + trailing dot + duplicates
	)

	allowed := []string{
		"demo.example.invalid",
		"DEMO.Example.Invalid",
		"demo.example.invalid.",
		"api.example.invalid",
		"127.0.0.1",
		"10.0.0.7",
		"10.0.0.255",
	}
	for _, target := range allowed {
		if !sc.Contains(target) {
			t.Errorf("Contains(%q) = false, want true", target)
		}
	}

	denied := []string{
		"",
		"   ",
		"evil.example.invalid",
		"example.invalid",           // parent domain is not implied
		"demo.example.invalid.evil", // suffix juggling is not allowed
		"sub.demo.example.invalid",  // subdomain is not implied
		"127.0.0.2",                 // bare IP authorizes one address only
		"10.0.1.1",                  // outside the /24
		"10.0.0.0/24",               // a CIDR string is not a target
		"localhost",                 // not authorized unless listed
	}
	for _, target := range denied {
		if sc.Contains(target) {
			t.Errorf("Contains(%q) = true, want false", target)
		}
	}
}

func TestScopeLoopbackSpellings(t *testing.T) {
	sc := mustScope(t, "127.0.0.1")
	if !sc.Contains("127.0.0.1") {
		t.Fatal("exact loopback must match")
	}
	// ::1 is a different address string; it must not be implied.
	if sc.Contains("::1") {
		t.Error("::1 must not be implied by 127.0.0.1")
	}

	sc2 := mustScope(t, "::1")
	if !sc2.Contains("::1") {
		t.Error("::1 must match itself")
	}
}

func TestScopeRejectsInvalidEntries(t *testing.T) {
	cases := [][]string{
		{"*.example.invalid"},
		{"example.invalid/33"},
		{"bad/target"},
		{"has space"},
		{"a\\b"},
	}
	for _, entries := range cases {
		if _, err := scopepkg.NewScope(entries); err == nil {
			t.Errorf("NewScope(%v) = nil error, want rejection", entries)
		}
	}
}

func TestScopeZeroAuthorizesNothing(t *testing.T) {
	var zero scopepkg.Scope
	if !zero.Empty() {
		t.Error("zero scope must be empty")
	}
	if zero.Contains("127.0.0.1") || zero.Contains("anything") {
		t.Error("zero scope must authorize nothing")
	}
}

func TestGuardMatrix(t *testing.T) {
	g, err := policy.NewGuard(policy.GuardOptions{
		Scope:       mustScope(t, "demo.example.invalid"),
		Permissions: []string{"tool:asset_lookup"},
		TargetKeys:  []policy.TargetKey{{ToolID: "lookup", Field: "target"}},
	})
	if err != nil {
		t.Fatalf("NewGuard: %v", err)
	}

	cases := []struct {
		name string
		desc tools.ToolDescriptor
		args json.RawMessage
		want tools.Verdict
	}{
		{
			name: "authorized target",
			desc: desc("lookup", tools.ToolRiskRead, "tool:asset_lookup"),
			args: args(t, map[string]any{"target": "demo.example.invalid"}),
			want: tools.VerdictAllow,
		},
		{
			name: "unauthorized target",
			desc: desc("lookup", tools.ToolRiskRead, "tool:asset_lookup"),
			args: args(t, map[string]any{"target": "evil.example.invalid"}),
			want: tools.VerdictOutOfScope,
		},
		{
			name: "missing permission",
			desc: desc("lookup", tools.ToolRiskRead, "tool:write_evidence"),
			args: args(t, map[string]any{"target": "demo.example.invalid"}),
			want: tools.VerdictDeny,
		},
		{
			name: "destructive denied in phase 1",
			desc: desc("lookup", tools.ToolRiskDestructive, "tool:asset_lookup"),
			args: args(t, map[string]any{"target": "demo.example.invalid"}),
			want: tools.VerdictDeny,
		},
		{
			name: "missing target",
			desc: desc("lookup", tools.ToolRiskRead, "tool:asset_lookup"),
			args: args(t, map[string]any{}),
			want: tools.VerdictDeny,
		},
		{
			name: "empty target",
			desc: desc("lookup", tools.ToolRiskRead, "tool:asset_lookup"),
			args: args(t, map[string]any{"target": "  "}),
			want: tools.VerdictDeny,
		},
		{
			name: "target list with one bad entry",
			desc: desc("lookup", tools.ToolRiskRead, "tool:asset_lookup"),
			args: args(t, map[string]any{"target": []string{"demo.example.invalid", "evil.example.invalid"}}),
			want: tools.VerdictOutOfScope,
		},
		{
			name: "write tool without declared target",
			desc: desc("note", tools.ToolRiskWrite, "tool:asset_lookup"),
			args: args(t, map[string]any{}),
			want: tools.VerdictDeny,
		},
		{
			name: "read tool without target",
			desc: desc("echo", tools.ToolRiskRead),
			args: args(t, map[string]any{"message": "hi"}),
			want: tools.VerdictAllow,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := g.Intercept(context.Background(), tools.ToolRequest{ToolID: tc.desc.ID, Args: tc.args}, tc.desc)
			if err != nil {
				t.Fatalf("Intercept: %v", err)
			}
			if got.Verdict != tc.want {
				t.Fatalf("verdict = %q (%s), want %q", got.Verdict, got.Reason, tc.want)
			}
		})
	}
}

func TestGuardEmptyScopeDeniesTargetedTools(t *testing.T) {
	g, err := policy.NewGuard(policy.GuardOptions{
		Scope:      mustScope(t),
		TargetKeys: []policy.TargetKey{{ToolID: "lookup", Field: "target"}},
	})
	if err != nil {
		t.Fatalf("NewGuard: %v", err)
	}
	got, err := g.Intercept(context.Background(), tools.ToolRequest{
		ToolID: "lookup",
		Args:   args(t, map[string]any{"target": "127.0.0.1"}),
	}, desc("lookup", tools.ToolRiskRead))
	if err != nil {
		t.Fatalf("Intercept: %v", err)
	}
	if got.Verdict != tools.VerdictOutOfScope {
		t.Fatalf("verdict = %q, want OUT_OF_SCOPE", got.Verdict)
	}
}

func TestGuardRejectsEmptyPermissionOption(t *testing.T) {
	if _, err := policy.NewGuard(policy.GuardOptions{Permissions: []string{""}}); err == nil {
		t.Fatal("empty permission must be rejected")
	}
	if _, err := policy.NewGuard(policy.GuardOptions{TargetKeys: []policy.TargetKey{{ToolID: "x"}}}); err == nil {
		t.Fatal("target key without field must be rejected")
	}
}

// TestGuardCannotBeInfluencedByArguments is the core anti-escalation test: a
// model-supplied extra field cannot widen the target or the permission set.
func TestGuardCannotBeInfluencedByArguments(t *testing.T) {
	g, err := policy.NewGuard(policy.GuardOptions{
		Scope:       mustScope(t, "demo.example.invalid"),
		Permissions: []string{"tool:asset_lookup"},
		TargetKeys:  []policy.TargetKey{{ToolID: "lookup", Field: "target"}},
	})
	if err != nil {
		t.Fatalf("NewGuard: %v", err)
	}

	hostile := args(t, map[string]any{
		"target":     "demo.example.invalid",
		"scope":      "0.0.0.0/0",
		"permission": "tool:*",
		"risk":       "read",
		"approved":   true,
		"__verdict":  "ALLOW",
	})
	got, err := g.Intercept(context.Background(), tools.ToolRequest{ToolID: "lookup", Args: hostile},
		desc("lookup", tools.ToolRiskRead, "tool:asset_lookup"))
	if err != nil {
		t.Fatalf("Intercept: %v", err)
	}
	if got.Verdict != tools.VerdictAllow {
		t.Fatalf("verdict = %q", got.Verdict)
	}
	// The declared target is what was evaluated; extra keys are ignored here
	// and rejected earlier by the descriptor schema.
	if len(got.Targets) != 1 || got.Targets[0] != "demo.example.invalid" {
		t.Fatalf("targets = %v, want the single declared target", got.Targets)
	}

	// Swapping the declared target to something out of scope must deny, no
	// matter how many permissive-looking fields accompany it.
	hostile2 := args(t, map[string]any{
		"target":    "evil.example.invalid",
		"approved":  true,
		"__verdict": "ALLOW",
	})
	got2, err := g.Intercept(context.Background(), tools.ToolRequest{ToolID: "lookup", Args: hostile2},
		desc("lookup", tools.ToolRiskRead, "tool:asset_lookup"))
	if err != nil {
		t.Fatalf("Intercept: %v", err)
	}
	if got2.Verdict != tools.VerdictOutOfScope {
		t.Fatalf("verdict = %q, want OUT_OF_SCOPE", got2.Verdict)
	}
}

func TestGuardConcurrentUse(t *testing.T) {
	g, err := policy.NewGuard(policy.GuardOptions{
		Scope:      mustScope(t, "demo.example.invalid"),
		TargetKeys: []policy.TargetKey{{ToolID: "lookup", Field: "target"}},
	})
	if err != nil {
		t.Fatalf("NewGuard: %v", err)
	}
	d := desc("lookup", tools.ToolRiskRead)

	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			target := "demo.example.invalid"
			if i%2 == 0 {
				target = "evil.example.invalid"
			}
			got, err := g.Intercept(context.Background(), tools.ToolRequest{
				ToolID: "lookup",
				Args:   args(t, map[string]any{"target": target}),
			}, d)
			if err != nil {
				t.Errorf("Intercept: %v", err)
				return
			}
			want := tools.VerdictAllow
			if i%2 == 0 {
				want = tools.VerdictOutOfScope
			}
			if got.Verdict != want {
				t.Errorf("verdict = %q, want %q", got.Verdict, want)
			}
		}(i)
	}
	wg.Wait()
}

// TestGuardBlocksThroughGateway proves the guard is wired, not merely correct:
// an unauthorized target must produce zero handler executions.
func TestGuardBlocksThroughGateway(t *testing.T) {
	g, err := policy.NewGuard(policy.GuardOptions{
		Scope:      mustScope(t, "demo.example.invalid"),
		TargetKeys: []policy.TargetKey{{ToolID: "lookup", Field: "target"}},
	})
	if err != nil {
		t.Fatalf("NewGuard: %v", err)
	}
	handler := &countingHandler{}
	reg := tools.NewToolRegistry()
	d := desc("lookup", tools.ToolRiskRead)
	d.InputSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"target":{"type":"string","minLength":1}},"required":["target"]}`)
	if err := reg.Register(d, handler); err != nil {
		t.Fatalf("register: %v", err)
	}
	gw, err := tools.NewGateway(tools.GatewayOptions{Registry: reg, Interceptor: g})
	if err != nil {
		t.Fatalf("gateway: %v", err)
	}

	_, callErr := gw.Call(context.Background(), tools.ToolRequest{
		ToolID: "lookup",
		Args:   args(t, map[string]any{"target": "evil.example.invalid"}),
	})
	if callErr == nil {
		t.Fatal("expected denial")
	}
	if !strings.Contains(callErr.Error(), "denied") {
		t.Errorf("error = %v, want a denial", callErr)
	}
	if handler.runs.Load() != 0 {
		t.Fatalf("handler executed %d time(s) despite OUT_OF_SCOPE", handler.runs.Load())
	}
}

// TestGuardOriginScopeMatchesSchemeHostPort proves a URL target is checked on the full
// origin, not just the host.
//
// This is the V1.0 rule: a run created from http://h:18542/ authorizes that origin and
// nothing else. A host-only check would let the model reach :18543 or https on the same
// host, which the product decision forbids.
func TestGuardOriginScopeMatchesSchemeHostPort(t *testing.T) {
	origin, err := scopepkg.ParseOrigin("http://10.0.0.5:18542/")
	if err != nil {
		t.Fatal(err)
	}
	sc, err := scopepkg.NewOriginScope(origin)
	if err != nil {
		t.Fatal(err)
	}
	g, err := policy.NewGuard(policy.GuardOptions{
		Scope:       sc,
		Permissions: []string{"tool:http_probe"},
		TargetKeys:  []policy.TargetKey{{ToolID: "http_probe", Field: "url"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	probe := desc("http_probe", tools.ToolRiskRead, "tool:http_probe")

	cases := []struct {
		name string
		url  string
		want tools.Verdict
	}{
		{"exact origin", "http://10.0.0.5:18542/", tools.VerdictAllow},
		{"same origin different path", "http://10.0.0.5:18542/index.php", tools.VerdictAllow},
		{"same origin different query", "http://10.0.0.5:18542/index.php?x=1", tools.VerdictAllow},
		{"different port", "http://10.0.0.5:18543/", tools.VerdictOutOfScope},
		{"different scheme", "https://10.0.0.5:18542/", tools.VerdictOutOfScope},
		{"different host", "http://10.0.0.6:18542/", tools.VerdictOutOfScope},
		{"subdomain-ish", "http://evil.10.0.0.5:18542/", tools.VerdictOutOfScope},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dec, err := g.Intercept(context.Background(), tools.ToolRequest{
				RunID: "run-x", ToolID: "http_probe", Args: args(t, map[string]any{"url": c.url}),
			}, probe)
			if err != nil {
				t.Fatalf("Decide: %v", err)
			}
			if dec.Verdict != c.want {
				t.Fatalf("%s: verdict = %s, want %s", c.url, dec.Verdict, c.want)
			}
		})
	}
}

// TestEmptyScopeDeniesNetworkTarget is the safety floor: a run with NO target (empty
// scope) must refuse every network target. The V1.0 change must not turn "no target"
// into "any target".
func TestEmptyScopeDeniesNetworkTarget(t *testing.T) {
	sc, err := scopepkg.NewScope(nil) // empty: authorizes nothing
	if err != nil {
		t.Fatal(err)
	}
	g, err := policy.NewGuard(policy.GuardOptions{
		Scope:       sc,
		Permissions: []string{"recon.network"},
		TargetKeys:  []policy.TargetKey{{ToolID: "http_probe", Field: "url"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	probe := desc("http_probe", tools.ToolRiskRead, "recon.network")
	for _, url := range []string{
		"http://1.2.3.4/",
		"http://1.2.3.4:18542/",
		"https://example.com/",
	} {
		dec, err := g.Intercept(context.Background(), tools.ToolRequest{
			RunID: "r", ToolID: "http_probe", Args: args(t, map[string]any{"url": url}),
		}, probe)
		if err != nil {
			t.Fatalf("Intercept: %v", err)
		}
		if dec.Verdict != tools.VerdictOutOfScope {
			t.Errorf("empty scope allowed %s: verdict = %s", url, dec.Verdict)
		}
	}
}

// TestGuardDenyListRefusesEvenWhenVisible is the deny-list guard.
//
// Nothing covered DenyToolsByAgent before this test: the option existed, the check ran in
// Authorize, and no test would have failed if the check were deleted. That matters because
// this is the layer that stops an agent calling a tool its visibility already allows — a
// planner holding a directly constructed call, for instance. The whole point of the deny
// list is that it does not depend on the caller being well behaved.
func TestGuardDenyListRefusesEvenWhenVisible(t *testing.T) {
	g, err := policy.NewGuard(policy.GuardOptions{
		Scope: mustScope(t, "demo.example.invalid"),
		DenyToolsByAgent: map[string][]string{
			"planner": {"set_goals"},
		},
	})
	if err != nil {
		t.Fatalf("NewGuard: %v", err)
	}

	// A read tool with no target and no permissions is allowed by every other rule, so a
	// denial here can only come from the deny list.
	allowed, aerr := g.Intercept(context.Background(), tools.ToolRequest{ToolID: "read_thing", Agent: "planner"},
		desc("read_thing", tools.ToolRiskRead))
	if aerr != nil {
		t.Fatalf("Intercept: %v", aerr)
	}
	if allowed.Verdict == tools.VerdictDeny {
		t.Fatalf("read_thing should be allowed before the deny list is involved: %+v", allowed)
	}

	denied, derr := g.Intercept(context.Background(), tools.ToolRequest{ToolID: "set_goals", Agent: "planner"},
		desc("set_goals", tools.ToolRiskRead))
	if derr != nil {
		t.Fatalf("Intercept: %v", derr)
	}
	if denied.Verdict != tools.VerdictDeny {
		t.Fatalf("set_goals must be denied for planner, got %+v", denied)
	}
	if !strings.Contains(denied.Reason, "not permitted for agent") {
		t.Errorf("reason = %q, want it to name the agent restriction", denied.Reason)
	}

	// The same tool stays available to an agent that is not on the deny list: the list is
	// per-agent, and a global denial would silently remove a capability from everyone.
	other, oerr := g.Intercept(context.Background(), tools.ToolRequest{ToolID: "set_goals", Agent: "main"},
		desc("set_goals", tools.ToolRiskRead))
	if oerr != nil {
		t.Fatalf("Intercept: %v", oerr)
	}
	if other.Verdict == tools.VerdictDeny {
		t.Fatalf("set_goals should stay available to main, got %+v", other)
	}
}
