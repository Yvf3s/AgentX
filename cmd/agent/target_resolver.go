package main

// target_id resolution at the Gateway boundary (T6-03 Phase 3 §3.5).
//
// # The problem this solves
//
// http_probe now accepts EITHER `url` + `host` OR a `target_id` referring to a discovered
// candidate. The Guard decides authorization from a URL argument (`Field: "url"`), which is
// the right design: the Guard must see the thing it is authorizing. But with the target_id
// form there is no URL in the arguments at all, so the Guard correctly refuses with
// "target missing from arguments".
//
// The fix must NOT be to let the Guard skip the check: that would authorize a call whose
// target nobody evaluated, which is exactly the hole the Guard exists to close.
//
// # The fix
//
// Resolve the candidate into concrete `url` + `host` arguments BEFORE the Guard runs, so the
// Guard evaluates the real URL it always did. This wrapper sits in front of the real
// interceptor:
//
//	Gateway -> resolvingInterceptor -> Guard (unchanged, sees a full url)
//
// The resolution itself grants no authority. If the target_id is unknown, belongs to another
// run, or carries an illegal parameter, the rewrite does not happen and the Guard refuses
// the call as it would any target-less probe. A resolved URL is still subject to the scope
// check, the recon layer's own re-authorization, and the pinned-address dial.

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/Yvf3s/agentx/internal/attack"
	"github.com/Yvf3s/agentx/internal/tools"
	"github.com/Yvf3s/agentx/internal/tools/domain"
	"github.com/Yvf3s/agentx/internal/tools/recon"
)

// resolvingExecutor rewrites a candidate reference into concrete arguments BEFORE the call
// reaches the Gateway.
//
// # Why an executor and not an interceptor
//
// The Gateway passes `req` (a value) to the interceptor, so an interceptor CANNOT change the
// arguments the handler later sees: the rewrite would affect the decision and not the
// request, which is worse than doing nothing (the Guard would approve one URL and the tool
// would probe a different, unresolved one).
//
// Sitting in front of the Gateway means the arguments are already concrete when the schema
// is validated, when the Guard decides, and when the handler executes — all three see the
// same URL.
type resolvingExecutor struct {
	inner  tools.Executor
	ledger *attack.CandidateLedger
}

// resolveThenRun wraps an executor so a target_id argument becomes url + host first.
//
// It MUST be constructed around the run-id executor (i.e. inside it in the wrapping chain):
//
//	WithRunIDExecutor(resolveThenRun(gateway, ledger))
//
// The resolver reads the run id from the context, and WithRunIDExecutor is what puts it
// there. Wrapping the other way round compiles and looks right, but the resolver sees an
// empty run id, every ledger lookup misses, and every target_id probe is denied as
// "target missing from arguments". That inversion is exactly what the T6-04 Phase 2
// regression caught.
func resolveThenRun(inner tools.Executor, ledger *attack.CandidateLedger) tools.Executor {
	return withTargetResolution(inner, ledger)
}

// withTargetResolution wraps an executor so a target_id argument becomes url + host first.
func withTargetResolution(inner tools.Executor, ledger *attack.CandidateLedger) tools.Executor {
	if inner == nil || ledger == nil {
		return inner
	}
	return &resolvingExecutor{inner: inner, ledger: ledger}
}

// Execute resolves a candidate reference, then forwards the call.
func (r *resolvingExecutor) Execute(ctx context.Context, req tools.ToolRequest) (tools.ToolResult, error) {
	resolved, err := resolveRequestTarget(ctx, req, r.ledger)
	if err == nil {
		req = resolved
	}
	// A resolution failure is NOT turned into a pass-through: the request keeps its
	// target_id, the Guard refuses it as target-less, and the caller learns the call was
	// not authorized. Silence here would be the security hole.
	return r.inner.Execute(ctx, req)
}

// Descriptors implements tools.Executor.
func (r *resolvingExecutor) Descriptors() []tools.ToolDescriptor { return r.inner.Descriptors() }

// resolveRequestTarget rewrites a target_id probe into url + host arguments.
//
// It only touches http_probe: no other tool takes a candidate reference, and a generic
// rewrite would let one tool's argument shape authorize another's call.
func resolveRequestTarget(ctx context.Context, req tools.ToolRequest, ledger *attack.CandidateLedger) (tools.ToolRequest, error) {
	if req.ToolID != recon.HTTPProbeToolID || ledger == nil {
		return req, errNoResolution
	}
	runID := req.RunID
	if runID == "" {
		runID = domainRunID(ctx)
	}
	var in struct {
		URL      string `json:"url"`
		Host     string `json:"host"`
		Method   string `json:"method"`
		TargetID string `json:"target_id"`
		Query    string `json:"query_params"`
	}
	if err := json.Unmarshal(req.Args, &in); err != nil {
		return req, errNoResolution
	}
	if in.TargetID == "" || in.URL != "" {
		return req, errNoResolution // already a literal URL, or nothing to resolve
	}
	// A target_id with no run in scope cannot be resolved: report it as a resolution
	// failure so the caller sees the refusal, instead of silently passing the reference on
	// to a Guard that would refuse it for a different reason.
	if runID == "" {
		return req, errNoResolution
	}
	qp, qerr := recon.ParseQueryParams(in.Query)
	if qerr != nil {
		return req, qerr
	}
	rp, rerr := recon.ResolveTargetID(runID, in.TargetID, qp, ledger)
	if rerr != nil {
		return req, rerr
	}
	// Rewrite the arguments so the Guard sees the SAME url the handler will request. host is
	// filled from the resolution, never from the request, so the declared-host check in the
	// handler still holds.
	// Only carry method when the caller supplied one: an empty string fails the schema's
	// enum check, and the handler already defaults to GET.
	rewritten := map[string]string{"url": rp.URL, "host": rp.Host}
	if in.Method != "" {
		rewritten["method"] = in.Method
	}
	out, merr := json.Marshal(rewritten)
	if merr != nil {
		return req, merr
	}
	req.Args = out
	return req, nil
}

// errNoResolution means "nothing to rewrite": the call is passed through untouched.
var errNoResolution = errors.New("no target resolution needed")

// domainRunID reads the run id the domain tools use.
func domainRunID(ctx context.Context) string { return domain.RunIDFromContext(ctx) }
