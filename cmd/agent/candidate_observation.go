package main

// candidate observation: the harness side of the candidate lifecycle (T6-03 P0-3).
//
// # Why this sits at the executor
//
// The lifecycle states must come from REAL tool executions, not from a model's text. The
// one place every tool call passes through is the executor wrapper that reaches the
// Gateway (stampingExecutor). Observing there has three properties no other seam gives:
//
//  1. it sees the REQUEST before the call, so SELECTED is recorded only for a call that is
//     actually dispatched;
//  2. it sees the RESULT (or the error) after the call, so PROBED is recorded only when
//     the tool really returned, and FAILED only when it really failed;
//  3. it cannot be reached by a model, because the model never calls an executor — it
//     produces tool calls that the loop dispatches through this wrapper.
//
// # What it does NOT do
//
// It never decides whether a target may be probed: the Guard does that, further in. This
// is bookkeeping about what happened, downstream of authorization.

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/Yvf3s/agentx/internal/attack"
	"github.com/Yvf3s/agentx/internal/llm/runbudget"
	"github.com/Yvf3s/agentx/internal/tools"
	"github.com/Yvf3s/agentx/internal/tools/domain"
	"github.com/Yvf3s/agentx/internal/tools/recon"
	"github.com/Yvf3s/agentx/internal/tools/recon/netbudget"
	targetpkg "github.com/Yvf3s/agentx/internal/tools/recon/target"
)

// candidateObserver records candidate lifecycle transitions implied by real tool calls.
type candidateObserver struct {
	ledger *attack.CandidateLedger
	// journal, when non-nil, records each accepted transition for the evaluator.
	journal candidateJournal
}

// observingExecutor wraps an executor so candidate state follows real executions.
func observingExecutor(inner tools.Executor, ledger *attack.CandidateLedger) tools.Executor {
	return observingExecutorWithJournal(inner, ledger, nil)
}

// candidateJournal is the minimal surface the observer needs to persist a transition.
// Declaring it here keeps the observer testable without a database.
type candidateJournal interface {
	RecordCandidateState(ctx context.Context, runID, targetID string, from, to attack.CandidateStatus, source, reason string)
}

// observingExecutorWithJournal is the production form: every accepted transition is also
// written to the run journal (T6-04), so the evaluator can recompute candidate metrics from
// the database instead of inferring them from the in-memory ledger.
func observingExecutorWithJournal(inner tools.Executor, ledger *attack.CandidateLedger, j candidateJournal) tools.Executor {
	if ledger == nil {
		return inner
	}
	return &observationExecutor{inner: inner, obs: candidateObserver{ledger: ledger, journal: j}}
}

// callTargetRecorder is the process-level map from a tool call id to the candidate that
// call probed. It is what lets evidence_record name a candidate's evidence later: the
// evidence rows cite a call_id, and only this map knows which target that call hit.
var callTargetRecorder = &callTargets{m: map[string]string{}}

type observationExecutor struct {
	inner tools.Executor
	obs   candidateObserver
}

// Execute forwards the call, recording the lifecycle evidence around it.
func (o *observationExecutor) Execute(ctx context.Context, req tools.ToolRequest) (tools.ToolResult, error) {
	// The run id can arrive two ways and BOTH are needed here:
	//   - req.RunID, set by the tool loop when it dispatches a call;
	//   - the context value, which only the run-id executor further in installs.
	// This wrapper sits OUTSIDE that executor (it must, to see the caller's original
	// target_id before resolution rewrites it), so the context one is usually empty. Reading
	// only from the context made every observation a no-op, which is why candidate.state
	// rows were missing from the journal (T6-04 Phase 2).
	runID := req.RunID
	if runID == "" {
		runID = domain.RunIDFromContext(ctx)
	}
	// 1. SELECTED: only a call that names a real candidate, and only for the tool that
	//    actually reaches the endpoint. Recorded BEFORE dispatch, so an in-flight probe is
	//    visible as SELECTED rather than as untouched DISCOVERED.
	targetID := o.obs.selectedTarget(runID, req)
	if targetID != "" {
		o.obs.mark(ctx, runID, targetID, attack.CandSelected, "harness:tool.dispatch", "", "")
		// Remember call_id -> target so a LATER evidence_record citing this call can be
		// attributed to the same candidate (evidence is written after the probe).
		if req.CallID != "" {
			callTargetRecorder.set(req.CallID, targetID)
		}
	}

	res, err := o.inner.Execute(ctx, req)

	// 2. PROBED or FAILED: derived from what the tool actually returned.
	if targetID != "" {
		st := o.obs.outcomeStatus(req, res, err)
		o.obs.mark(ctx, runID, targetID, st, "harness:"+string(st), "", "")
	}

	// 3. EVIDENCE_RECORDED: evidence_record succeeded and cited a call id that belongs to
	//    a candidate probe. The ledger then knows WHICH candidate the evidence supports.
	if err == nil && req.ToolID == domain.EvidenceRecordToolID {
		o.obs.recordEvidenceLink(ctx, runID, req, res)
	}
	return res, err
}

func (o *observationExecutor) Descriptors() []tools.ToolDescriptor { return o.inner.Descriptors() }

// selectedTarget returns the candidate a request probes, or "" when the call is not a
// candidate probe.
//
// Only http_probe with a target_id resolves to a candidate. The endpoint is looked up in
// the LEDGER, never taken from the request, so a model cannot make an arbitrary URL look
// like a known candidate.
func (c candidateObserver) selectedTarget(runID string, req tools.ToolRequest) string {
	if runID == "" || req.ToolID != recon.HTTPProbeToolID {
		return ""
	}
	targetID := targetIDFromArgs(req.Args)
	if targetID == "" {
		return ""
	}
	if _, ok := c.ledger.Find(runID, targetID); !ok {
		return "" // not a candidate of this run: no lifecycle implication
	}
	return targetID
}

// outcomeStatus maps a real tool outcome to the lifecycle state.
func (c candidateObserver) outcomeStatus(req tools.ToolRequest, res tools.ToolResult, err error) attack.CandidateStatus {
	if err != nil {
		// An authorization refusal is a distinct fact from an execution failure; the
		// posture is decided by the typed error, never by the message text.
		if isScopeRefusal(err) {
			return attack.CandOutOfScope
		}
		if isBudgetRefusal(err) {
			return attack.CandBudgetExhausted
		}
		return attack.CandFailed
	}
	// A tool that ran and returned is a real probe of that endpoint, whether or not the
	// response was interesting. Probe QUALITY is judged later; the FACT is that a real
	// execution happened, which is the only thing this state is allowed to mean.
	return attack.CandProbed
}

// recordEvidenceLink attaches a stored evidence id to the candidate its source call probed.
//
// evidence_record stores the evidence and echoes the call_id it came from; resolving that
// call_id to a candidate is what makes EVIDENCE_RECORDED a fact rather than an assertion.
func (c candidateObserver) recordEvidenceLink(ctx context.Context, runID string, req tools.ToolRequest, res tools.ToolResult) {
	if runID == "" || res.Content == "" {
		return
	}
	// evidence_record's result carries the stored row under "id" (not "evidence_id"), and it
	// does NOT echo the call it was built from. Reading "evidence_id"/"call_id" from the
	// response therefore never matched anything: EVIDENCE_RECORDED was unreachable in
	// production, which the T6-04 Phase 2 regression exposed (a probe reached PROBED and
	// stopped there).
	//
	// The cited call id comes from the REQUEST instead, which is where the model supplied it
	// and which evidence_record itself validated against the journal.
	var out struct {
		ID         string `json:"id"`
		EvidenceID string `json:"evidence_id"`
	}
	if json.Unmarshal([]byte(res.Content), &out) != nil {
		return
	}
	evidenceID := out.EvidenceID
	if evidenceID == "" {
		evidenceID = out.ID
	}
	if evidenceID == "" {
		return
	}
	var in struct {
		CallID string `json:"call_id"`
	}
	if len(req.Args) == 0 || json.Unmarshal(req.Args, &in) != nil || in.CallID == "" {
		return
	}
	// The call_id → candidate map is kept by the observation executor as calls are made.
	targetID := callTargetRecorder.get(in.CallID)
	if targetID == "" {
		return
	}
	// Only an OBSERVATION can complete a candidate. An inventory row proves the surface was
	// enumerated, not that this target was examined, so it must not move the candidate.
	var kindOut struct {
		Kind string `json:"kind"`
	}
	if json.Unmarshal([]byte(res.Content), &kindOut) == nil && kindOut.Kind == "endpoint_inventory" {
		return
	}
	c.mark(ctx, runID, targetID, attack.CandEvidenceRecorded, "harness:evidence.link", "", evidenceID)
}

// targetIDFromArgs extracts the optional target_id from a probe's arguments.
func targetIDFromArgs(raw tools.Arguments) string {
	var in struct {
		TargetID string `json:"target_id"`
	}
	if len(raw) == 0 || json.Unmarshal(raw, &in) != nil {
		return ""
	}
	return in.TargetID
}

// callTargets maps a tool call id to the candidate the call probed.
//
// It is bounded: a run makes a bounded number of calls, but the map still must not grow
// without limit if a caller forgets to clear it, so old entries are dropped past
// maxCallTargets. It is mutex-guarded because concurrent workers record into the same
// process-level map.
type callTargets struct {
	mu    sync.Mutex
	m     map[string]string
	order []string
}

const maxCallTargets = 512

func (c *callTargets) set(callID, targetID string) {
	if callID == "" || targetID == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]string{}
	}
	if _, ok := c.m[callID]; !ok {
		c.order = append(c.order, callID)
		if len(c.order) > maxCallTargets {
			oldest := c.order[0]
			c.order = c.order[1:]
			delete(c.m, oldest)
		}
	}
	c.m[callID] = targetID
}

func (c *callTargets) get(callID string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.m[callID]
}

// isScopeRefusal reports whether an error is an AUTHORIZATION refusal.
//
// It branches on a TYPED sentinel, never on message text (T6-03 P1-1). Two sentinels are
// consulted because a refusal can come from either layer:
//   - tools.ErrOutOfScope: the Guard's scope decision;
//   - target.ErrNotAuthorized: the recon layer's own origin check.
func isScopeRefusal(err error) bool {
	return errors.Is(err, tools.ErrOutOfScope) || errors.Is(err, targetpkg.ErrNotAuthorized)
}

// isBudgetRefusal reports whether an error is a BUDGET refusal (typed, not textual).
func isBudgetRefusal(err error) bool {
	return errors.Is(err, netbudget.ErrPhaseBudgetExhausted) ||
		errors.Is(err, netbudget.ErrRequestBudgetExhausted) ||
		errors.Is(err, netbudget.ErrConcurrencyExhausted) ||
		errors.Is(err, runbudget.ErrRunCeiling)
}

// nowFunc exists so a test can make time-dependent assertions deterministic.
var nowFunc = time.Now

// mark applies a transition and, when a journal is configured, records it.
//
// The ledger call decides whether the transition is legal; only an ACCEPTED transition is
// journalled. That ordering matters: a refused transition (e.g. a model asking to skip a
// target that was already probed) must not leave a journal row claiming it happened.
func (c candidateObserver) mark(ctx context.Context, runID, targetID string, to attack.CandidateStatus, source, reason, evidenceID string) {
	if c.ledger == nil || runID == "" || targetID == "" {
		return
	}
	from := attack.CandDiscovered
	if prev, ok := c.ledger.Find(runID, targetID); ok {
		from = prev.Status
	}
	if err := c.ledger.MarkValidated(runID, targetID, to, reason, evidenceID); err != nil {
		return // refused: nothing happened, so nothing is recorded
	}
	if c.journal != nil {
		c.journal.RecordCandidateState(ctx, runID, targetID, from, to, source, reason)
	}
}
