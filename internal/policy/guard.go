package policy

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	scopepkg "github.com/Yvf3s/agentx/internal/policy/scope"
	"github.com/Yvf3s/agentx/internal/tools"
)

// TrustedScope is the operator-approved authorization boundary.
//
// It is a value, not a capability: parts of the platform that must not authorize
// (handlers, the model adapter, tool registration) depend on Guard alone. Only
// process assembly and the operator control path touch TrustedScope.
type TrustedScope = scopepkg.Scope

// Origin and ParseOrigin are re-exported so the API can derive a run's scope without
// importing the scope sub-package directly (the frozen dependency direction is
// policy → tools; the API depends on policy, not on policy internals).
type Origin = scopepkg.Origin

// ParseOrigin derives an Origin from an operator target URL.
func ParseOrigin(raw string) (Origin, error) { return scopepkg.ParseOrigin(raw) }

// NewOriginScope builds a TrustedScope authorizing exactly one origin.
func NewOriginScope(o Origin) (TrustedScope, error) { return scopepkg.NewOriginScope(o) }

// NewTrustedScope builds a TrustedScope from raw target strings.
//
// Entries are normalized (lower-case, trimmed, IP canonicalized, CIDR masked);
// invalid entries, wildcards and duplicates are rejected or collapsed rather than
// silently ignored. An empty list authorizes nothing.
func NewTrustedScope(raw []string) (TrustedScope, error) {
	return scopepkg.NewScope(raw)
}

// Decision is the frozen policy verdict for one call.
type Decision = tools.PolicyDecision

// Verdict values re-exported for callers that only depend on policy.
const (
	VerdictAllow           = tools.VerdictAllow
	VerdictRequireApproval = tools.VerdictRequireApproval
	VerdictDeny            = tools.VerdictDeny
	VerdictOutOfScope      = tools.VerdictOutOfScope
)

// Approval is a human authorization for one concrete call.
//
// Phase 1 has no approval store: nothing can produce a valid Approval, and
// REQUIRE_APPROVAL therefore always refuses. The contract is frozen now so Phase 3
// can implement the store without changing call sites.
//
// Security rules the Phase 3 store must enforce (recorded here so they cannot be
// forgotten during implementation):
//   - an Approval is bound to run, tool, argument digest, caller identity and
//     expiry, and is single-use;
//   - it is re-validated at execution time, not only when it was granted;
//   - it can never override a DENY or a failed isolation check.
type Approval struct {
	// ID identifies the approval for revocation and audit.
	ID string
	// RunID, ToolID and ArgsDigest scope the approval to one exact call.
	RunID      string
	ToolID     string
	ArgsDigest string
	// GrantedBy records the operator identity; never a model identity.
	GrantedBy string
	// ExpiresAt bounds validity in wall-clock time.
	ExpiresAt time.Time
	// ConsumedAt marks single use; a consumed approval is invalid.
	ConsumedAt time.Time
}

// Valid reports whether the approval could authorize a call right now. A zero
// Approval is never valid.
func (a Approval) Valid(now time.Time) bool {
	if a.ID == "" || a.RunID == "" || a.ToolID == "" || a.ArgsDigest == "" || a.GrantedBy == "" {
		return false
	}
	if !a.ConsumedAt.IsZero() {
		return false
	}
	return now.Before(a.ExpiresAt)
}

// ApprovalStore is the seam the Guard uses to look up approvals. Phase 3 owns
// the persistence; Phase 1 always denies.
type ApprovalStore interface {
	// Lookup returns the approval bound to this exact call, or false.
	// Implementations must be safe for concurrent use and must honour ctx.
	Lookup(ctx context.Context, req tools.ToolRequest, desc tools.ToolDescriptor) (Approval, bool, error)
}

// GuardOptions configure the default policy.
type GuardOptions struct {
	// Scope is the operator-approved boundary. Zero value authorizes nothing.
	Scope TrustedScope
	// Permissions is the set of permission strings granted to this process.
	// A tool declaring a permission not present here is denied.
	Permissions []string
	// TargetKeys maps tool ids to the argument field holding the target.
	TargetKeys []TargetKey
	// DenyToolsByAgent maps an agent name to tool ids that agent must NEVER call, even
	// if it can see them. This is the EXECUTION half of a per-agent restriction (T7-04:
	// the Planner may not call Write/Edit/MultiEdit/Bash). It is enforced here, not in
	// the prompt, so a directly-constructed tool call is still refused.
	DenyToolsByAgent map[string][]string
	// Approvals is optional. When nil (Phase 1) REQUIRE_APPROVAL never passes.
	Approvals ApprovalStore
	// Now is injectable for tests; defaults to time.Now.
	Now func() time.Time
}

// TargetKey names the argument field that carries the call's target for a given
// tool. Tools without an entry are treated as target-less, which is only
// permissible for read-only tools that perform no external I/O.
type TargetKey struct {
	ToolID string
	Field  string
	// RunScoped means the target is the RUN the call belongs to, not a value the
	// operator must pre-authorize in the network scope.
	//
	// Why it exists: a tool that only writes platform state (evidence_record) has no
	// network target at all. Its "target" is the run it appends to, and that run is
	// already an authorized object — the operator created it, the Guard resolved the
	// scope before it started. Requiring the operator to also list every project id in
	// SCOPE_ALLOWED_TARGETS was a real defect found on the first live recon run: no
	// evidence could ever be recorded from a GUI run, because a network scope holds
	// hosts, not project ids.
	//
	// It is NOT a scope bypass: when RunScoped is set the request must carry a non-empty
	// RunID, the value is compared against that same RunID, and the tool's own handler
	// re-checks the run against its project. Field is ignored.
	RunScoped bool
}

// Guard implements tools.Interceptor using server-held state only.
//
// Thread safety: all methods are safe for concurrent use. The scope may be
// replaced by an operator control path; reads and writes are mutex-protected.
//
// Resource ownership: the guard owns no connections or goroutines.
type Guard struct {
	mu    sync.RWMutex
	sc    TrustedScope
	perms map[string]struct{}
	// targetKey maps tool id -> declared target field; a "" field with runScoped set
	// marks a run-scoped tool.
	targetKey map[string]string
	// runScoped marks tools whose target is the run, not a network value.
	runScoped map[string]bool
	// denyByAgent maps agent -> set of tool ids it may never call.
	denyByAgent map[string]map[string]bool
	approvals   ApprovalStore
	now         func() time.Time
}

// NewGuard builds a Guard. Invalid option combinations are errors, never
// warnings: a misconfigured policy must fail at startup.
func NewGuard(opts GuardOptions) (*Guard, error) {
	g := &Guard{
		sc:          opts.Scope,
		perms:       make(map[string]struct{}, len(opts.Permissions)),
		targetKey:   make(map[string]string, len(opts.TargetKeys)),
		runScoped:   make(map[string]bool, len(opts.TargetKeys)),
		denyByAgent: make(map[string]map[string]bool, len(opts.DenyToolsByAgent)),
		approvals:   opts.Approvals,
		now:         opts.Now,
	}
	for _, p := range opts.Permissions {
		p = strings.TrimSpace(p)
		if p == "" {
			return nil, fmt.Errorf("policy: empty permission granted")
		}
		g.perms[p] = struct{}{}
	}
	for _, tk := range opts.TargetKeys {
		if strings.TrimSpace(tk.ToolID) == "" {
			return nil, fmt.Errorf("policy: target key needs a tool id")
		}
		// A run-scoped key has no argument field: its target is the run itself, which
		// the request carries. A field on a run-scoped key would be ignored, so it is
		// rejected rather than silently dropped.
		if tk.RunScoped {
			if strings.TrimSpace(tk.Field) != "" {
				return nil, fmt.Errorf("policy: run-scoped target key must not name a field")
			}
			g.runScoped[tk.ToolID] = true
			continue
		}
		if strings.TrimSpace(tk.Field) == "" {
			return nil, fmt.Errorf("policy: target key needs tool id and field")
		}
		g.targetKey[tk.ToolID] = tk.Field
		if tk.RunScoped {
			g.runScoped[tk.ToolID] = true
		}
	}
	for agent, ids := range opts.DenyToolsByAgent {
		set := make(map[string]bool, len(ids))
		for _, id := range ids {
			set[id] = true
		}
		g.denyByAgent[agent] = set
	}
	if g.now == nil {
		g.now = time.Now
	}
	return g, nil
}

// Intercept implements tools.Interceptor.
//
// Decision order (first match wins, and every branch defaults to refuse):
//  1. destructive impact                     -> DENY (no approval path in Phase 1)
//  2. declared permission not held            -> DENY
//  3. target present but outside scope        -> OUT_OF_SCOPE
//  4. target required but missing             -> DENY
//  5. non-read tool without a declared target -> DENY
//  6. otherwise                               -> ALLOW
func (g *Guard) Intercept(ctx context.Context, req tools.ToolRequest, desc tools.ToolDescriptor) (tools.PolicyDecision, error) {
	if err := ctx.Err(); err != nil {
		return tools.PolicyDecision{Verdict: tools.VerdictDeny, Reason: "context done"}, err
	}

	g.mu.RLock()
	sc := g.sc
	perms := g.perms
	targetKey := g.targetKey
	runScoped := g.runScoped
	approvals := g.approvals
	now := g.now
	denySet := g.denyByAgent[req.Agent]
	g.mu.RUnlock()

	// T7-04: per-agent execution denial. A tool the agent may not call is refused here
	// even if a call is constructed directly, bypassing visibility.
	if denySet != nil && denySet[desc.ID] {
		return tools.PolicyDecision{
			Verdict: tools.VerdictDeny,
			Reason:  "tool " + desc.ID + " is not permitted for agent " + req.Agent,
		}, nil
	}

	if desc.Risk == tools.ToolRiskDestructive {
		impact := desc.ImpactOf()
		if impact == tools.ImpactTargetMutating {
			// Phase 1 has no approval store; a target-mutating call never runs.
			return tools.PolicyDecision{
				Verdict: tools.VerdictDeny,
				Reason:  "target-mutating tools require an approval store (not available in phase 1)",
			}, nil
		}
	}

	for _, p := range desc.RequiredPerms {
		if _, ok := perms[p]; !ok {
			return tools.PolicyDecision{
				Verdict: tools.VerdictDeny,
				Reason:  "missing permission: " + p,
			}, nil
		}
	}

	field, hasTarget := targetKey[desc.ID]

	// Run-scoped tools authorize against the run they belong to. The runner is the
	// only producer of RunID, so this cannot be widened by a model, and an empty RunID
	// is refused rather than treated as "all runs".
	if runScoped[desc.ID] {
		if req.RunID == "" {
			return tools.PolicyDecision{
				Verdict: tools.VerdictDeny,
				Reason:  "run-scoped tool called without a run",
			}, nil
		}
		if desc.Risk != tools.ToolRiskRead {
			// Still a write, still needs the declared permission: this branch only
			// replaces the target check, never the permission check above.
			return tools.PolicyDecision{
				Verdict: tools.VerdictAllow,
				Reason:  "run-scoped write authorized for " + req.RunID,
				Targets: []string{req.RunID},
			}, nil
		}
		return tools.PolicyDecision{
			Verdict: tools.VerdictAllow,
			Reason:  "run-scoped read authorized for " + req.RunID,
			Targets: []string{req.RunID},
		}, nil
	}

	targets, err := extractTargets(req.Args, field, hasTarget)
	if err != nil {
		return tools.PolicyDecision{Verdict: tools.VerdictDeny, Reason: "unattributable target"}, nil
	}

	if !hasTarget {
		// ADR-0005 rule 6 (frozen): a non-read tool must declare a target. A tool
		// that writes platform state still declares the run it writes into, so the
		// Guard can evaluate it against the run's scope. A non-read tool with no
		// declared target is denied: we cannot reason about what it would affect.
		if desc.Risk != tools.ToolRiskRead {
			return tools.PolicyDecision{
				Verdict: tools.VerdictDeny,
				Reason:  "non-read tool without a declared target",
			}, nil
		}
		return tools.PolicyDecision{Verdict: tools.VerdictAllow, Reason: "no target required"}, nil
	}

	if len(targets) == 0 {
		return tools.PolicyDecision{Verdict: tools.VerdictDeny, Reason: "target missing from arguments"}, nil
	}

	for _, t := range targets {
		if !scopeAllowsTarget(sc, t) {
			return tools.PolicyDecision{
				Verdict: tools.VerdictOutOfScope,
				Reason:  "target not authorized",
				Targets: targets,
			}, nil
		}
	}

	// A tool that declares an approval requirement and a store that can satisfy
	// it are both required; otherwise this branch refuses.
	if desc.Risk == tools.ToolRiskWrite && approvals != nil {
		approval, found, lookupErr := approvals.Lookup(ctx, req, desc)
		if lookupErr != nil {
			return tools.PolicyDecision{Verdict: tools.VerdictDeny, Reason: "approval lookup failed"}, nil
		}
		if !found || !approval.Valid(now()) {
			return tools.PolicyDecision{
				Verdict:          tools.VerdictRequireApproval,
				Reason:           "approval required",
				Targets:          targets,
				RequiresApproval: true,
			}, nil
		}
		// An approval exists: the call is allowed, but the Gateway must still
		// consume it at execution time, so mark it as requiring approval.
		return tools.PolicyDecision{
			Verdict:          tools.VerdictAllow,
			Reason:           "approval present",
			Targets:          targets,
			RequiresApproval: true,
		}, nil
	}

	return tools.PolicyDecision{
		Verdict: tools.VerdictAllow,
		Reason:  "target authorized",
		Targets: targets,
	}, nil
}

// SetScope replaces the authorization boundary. Only an operator-facing control
// path may call this; no model-facing code path may.
func (g *Guard) SetScope(s TrustedScope) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.sc = s
}

// Scope returns the current boundary.
func (g *Guard) Scope() TrustedScope {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.sc
}

// scopeAllowsTarget decides whether one target string is inside the scope.
//
// Two shapes are possible:
//
//   - A URL (has a scheme): when the scope carries origins (a Run scope), the scheme,
//     host and port must ALL match. This is what makes "http://h:18542/" authorize that
//     origin and nothing else — not :18543, not another host, not https.
//   - A bare host or host:port: matched by host containment, so host-only tools and
//     legacy deployment scopes behave as before.
//
// A URL that cannot be parsed is refused here rather than falling back to host matching:
// a malformed target must not be silently reduced to its host.
func scopeAllowsTarget(sc TrustedScope, target string) bool {
	t := strings.TrimSpace(target)
	if t == "" {
		return false
	}
	if strings.Contains(t, "://") {
		u, err := url.Parse(t)
		if err != nil || u.Host == "" {
			return false
		}
		host := strings.ToLower(u.Hostname())
		port := 0
		if p := u.Port(); p != "" {
			n, convErr := net.LookupPort("tcp", p)
			if convErr != nil {
				return false
			}
			port = n
		} else {
			switch u.Scheme {
			case "http":
				port = 80
			case "https":
				port = 443
			}
		}
		if len(sc.Origins()) == 0 {
			// Legacy scope without origins: authorize by host, as before.
			return sc.Contains(host)
		}
		return sc.ContainsOrigin(u.Scheme, host, port)
	}
	return sc.Contains(t)
}

// extractTargets reads the declared target field from validated arguments.
func extractTargets(args json.RawMessage, field string, has bool) ([]string, error) {
	if !has || len(args) == 0 {
		return nil, nil
	}

	var doc map[string]json.RawMessage
	if err := json.Unmarshal(args, &doc); err != nil {
		return nil, err
	}

	raw, present := doc[field]
	if !present {
		return nil, nil
	}

	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		trimmed := strings.TrimSpace(single)
		if trimmed == "" {
			return nil, nil
		}
		return []string{trimmed}, nil
	}

	var many []string
	if err := json.Unmarshal(raw, &many); err != nil {
		return nil, fmt.Errorf("target field %q is neither a string nor a string list", field)
	}
	out := make([]string, 0, len(many))
	for _, m := range many {
		if trimmed := strings.TrimSpace(m); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out, nil
}

var _ tools.Interceptor = (*Guard)(nil)
