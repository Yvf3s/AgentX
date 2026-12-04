package domain

// candidate_disposition: the ONE lifecycle state a model is allowed to drive (T6-03 P0-3).
//
// The candidate lifecycle has ten states, but only one of them is a DECLARATION rather
// than an observation:
//
//	SKIPPED — "I am choosing not to probe this, because ..."
//
// Everything else (SELECTED, PROBED, EVIDENCE_RECORDED, EVIDENCE_CONSISTENT, VERIFIED,
// FAILED, OUT_OF_SCOPE, BUDGET_EXHAUSTED) is an OBSERVATION the Harness makes from a real
// tool execution or a real authorization decision. A model that could write those states
// could claim work it never did, so this tool deliberately cannot express them.
//
// Why a separate tool instead of folding this into evidence_record: evidence_record writes
// EVIDENCE, which is a fact about a response. A skip is a decision about the PLAN. Mixing
// them would let a skip acquire the appearance of evidence.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Yvf3s/agentx/internal/attack"
	"github.com/Yvf3s/agentx/internal/tools"
)

// CandidateDispositionToolID is the registry id.
const CandidateDispositionToolID = "candidate_disposition"

// maxSkipReasonLen bounds the recorded reason. It is stored in the ledger and rendered
// back into prompts, so it must not be a channel for unbounded text.
const maxSkipReasonLen = 300

// ErrDispositionRejected reports a disposition the ledger refuses.
var ErrDispositionRejected = errors.New("candidate_disposition: rejected")

// NewCandidateDisposition builds the skip-declaration tool over a run-scoped ledger.
//
// ledgerForRun returns the ledger entry for the run in the tool's context. It is a
// function rather than a concrete ledger because the ledger is process-level state owned
// by the runner; the tool must not capture one run's ledger permanently.
func NewCandidateDisposition(ledgerForRun func(runID string) Ledger) (tools.ToolDescriptor, tools.ToolHandler) {
	desc := tools.ToolDescriptor{
		ID:      CandidateDispositionToolID,
		Version: "1.0.0",
		Description: "Declare that one candidate target will NOT be probed, and why. " +
			"This is the only candidate lifecycle state a model may set: it records SKIPPED " +
			"with a mandatory reason. It cannot record a probe, evidence, or verification - " +
			"those are observed by the harness from real tool executions. Use it for a " +
			"candidate you consciously choose not to pursue (out of priority, duplicate of a " +
			"more valuable target, static content); any candidate left unhandled is reported " +
			"as unresolved.",
		InputSchema: json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{
				"target_id":{"type":"string","minLength":1,"maxLength":128},
				"reason":{"type":"string","minLength":4,"maxLength":300}
			},
			"required":["target_id","reason"]
		}`),
		Risk:    tools.ToolRiskRead,
		Timeout: 5 * time.Second,
		Enabled: true,
	}
	return desc, &candidateDispositionHandler{ledgerForRun: ledgerForRun}
}

// Ledger is the subset of the candidate ledger this tool needs. Declaring it here keeps
// the tool testable without a live registry.
type Ledger interface {
	Find(runID, targetID string) (attack.CandidateProbeTarget, bool)
	// FindResolve resolves an id / URL / path alias and reports ambiguity (T7-07-A4).
	FindResolve(runID, targetID string) (attack.CandidateProbeTarget, bool, bool)
	MarkValidated(runID, targetID string, st attack.CandidateStatus, reason, evidenceID string) error
	Stats(runID string) attack.Stats
}

type candidateDispositionHandler struct {
	ledgerForRun func(runID string) Ledger
}

// Execute records a SKIPPED disposition for one candidate of the current run.
func (h *candidateDispositionHandler) Execute(ctx context.Context, args tools.Arguments) (tools.ToolResult, error) {
	var in struct {
		TargetID string `json:"target_id"`
		Reason   string `json:"reason"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return tools.ToolResult{}, fmt.Errorf("candidate_disposition: %w", err)
	}
	targetID := strings.TrimSpace(in.TargetID)
	reason := strings.TrimSpace(in.Reason)
	if targetID == "" {
		return tools.ToolResult{}, fmt.Errorf("%w: target_id is required", ErrDispositionRejected)
	}
	if len(reason) < 4 {
		return tools.ToolResult{}, fmt.Errorf("%w: a skip must state a reason", ErrDispositionRejected)
	}
	if len(reason) > maxSkipReasonLen {
		reason = reason[:maxSkipReasonLen]
	}

	runID := RunIDFromContext(ctx)
	if runID == "" {
		return tools.ToolResult{}, fmt.Errorf("%w: no run in context", ErrDispositionRejected)
	}
	if h.ledgerForRun == nil {
		return tools.ToolResult{}, fmt.Errorf("%w: no candidate ledger configured", ErrDispositionRejected)
	}
	ledger := h.ledgerForRun(runID)
	if ledger == nil {
		return tools.ToolResult{}, fmt.Errorf("%w: run %s has no candidate ledger", ErrDispositionRejected, runID)
	}
	// The target must belong to THIS run. The ledger is run-scoped, so an id from another
	// run simply is not found; the explicit check keeps the error message honest.
	// T7-07-A4: resolve id / URL / path alias, and refuse an ambiguous alias rather than
	// silently picking one. The resolved canonical id is what we mark.
	cand, ok, ambiguous := ledger.FindResolve(runID, targetID)
	if ambiguous {
		return tools.ToolResult{}, fmt.Errorf(
			"%w: target_id %q matches more than one candidate; use the exact cand-<id> from the attack surface",
			ErrDispositionRejected, targetID)
	}
	if !ok {
		return tools.ToolResult{}, fmt.Errorf(
			"%w: candidate %q does not exist in run %s; use a target_id from the attack-surface block",
			ErrDispositionRejected, targetID, runID)
	}
	resolvedID := cand.TargetID
	// SKIPPED is the only status this tool can write. The ledger validates the edge too.
	if err := ledger.MarkValidated(runID, resolvedID, attack.CandSkipped, reason, ""); err != nil {
		return tools.ToolResult{}, fmt.Errorf("candidate_disposition: %w", err)
	}

	stats := ledger.Stats(runID)
	content, _ := json.Marshal(map[string]any{
		"ok":         true,
		"target_id":  resolvedID,
		"status":     string(attack.CandSkipped),
		"reason":     reason,
		"unresolved": stats.Unresolved,
		"total":      stats.Total,
	})
	return tools.ToolResult{
		// Skipping is a decision, not an observation: it produces no evidence.
		Content: string(content),
	}, nil
}
