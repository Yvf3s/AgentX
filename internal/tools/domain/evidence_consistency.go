package domain

// evidence_consistency: the DOWNGRADED form of the old finding_verify (T6-03 P0-2).
//
// # What changed and why
//
// The tool used to be called finding_verify and returned
// hypothesis|candidate|confirmed|rejected, with "confirmed" mapped onto the stored
// confidence "confirmed". That vocabulary claimed an independent verification this code
// never performs: it reads evidence excerpts and applies local text rules. It does NOT
// re-contact the target, so it cannot establish that a vulnerability is real — only that
// the recorded evidence does not contradict the claim.
//
// The tool is therefore renamed to evidence_consistency and its verdicts are
// consistent|inconsistent|insufficient. It never returns "confirmed", and StoredConfidence
// can no longer produce one.
//
// # What it still does correctly
//
// The evidence it reads is NOT author-supplied text: evidence_record resolves the cited
// call_id back to the Gateway's recorded tool output (see evidence_record.recordedCall), so
// the excerpt is a real observation. What it cannot do is prove causation — that is the
// part that needs a re-test.
//
// # Boundaries
//
//   - It never writes a candidate to VERIFIED. EVIDENCE_CONSISTENT is a separate state.
//   - A 404, an error page, a dynamic token or a timestamp change cannot make a claim
//     consistent (see internal/verify's rules).

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/Yvf3s/agentx/internal/store"
	"github.com/Yvf3s/agentx/internal/tools"
	"github.com/Yvf3s/agentx/internal/verify"
)

// EvidenceConsistencyToolID is the consistency checker's registry id.
const EvidenceConsistencyToolID = "evidence_consistency"

// FindingVerifyToolID is the OLD name, retained so existing plans, stored runs and tests
// that reference it still resolve. It is an ALIAS: it registers the same handler and
// produces the same consistency output. Nothing under this name can return a
// confirmation, which is the point of the downgrade (T6-03 P0-2).
const FindingVerifyToolID = "finding_verify"

// NewEvidenceConsistency builds the read-only consistency checker.
func NewEvidenceConsistency(s *store.Store) (tools.ToolDescriptor, tools.ToolHandler) {
	desc := tools.ToolDescriptor{
		ID:      EvidenceConsistencyToolID,
		Version: "2.0.0",
		Description: "Check whether a recorded finding's cited evidence is CONSISTENT with " +
			"its claim, in the current run. Returns: insufficient (no usable evidence), " +
			"consistent (the evidence does not contradict the claim), or inconsistent (the " +
			"evidence contradicts it, e.g. a 404 reported as unauthorized access). This is " +
			"NOT an independent verification: the target is not re-tested, so a consistent " +
			"result never means the vulnerability was proven. Read-only; reads no ground truth.",
		InputSchema: json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{"finding_id":{"type":"string","minLength":1,"maxLength":128,
				"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]*$"}},
			"required":["finding_id"]
		}`),
		Risk:    tools.ToolRiskRead,
		Timeout: 5 * time.Second,
		Enabled: true,
	}
	return desc, &evidenceConsistencyHandler{store: s}
}

type evidenceConsistencyHandler struct{ store *store.Store }

// Execute checks one finding of the current run against the evidence it cites.
func (h *evidenceConsistencyHandler) Execute(ctx context.Context, args tools.Arguments) (tools.ToolResult, error) {
	var in struct {
		FindingID string `json:"finding_id"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return tools.ToolResult{}, fmt.Errorf("evidence_consistency: %w", err)
	}
	if in.FindingID == "" {
		return tools.ToolResult{}, fmt.Errorf("evidence_consistency: finding_id is required")
	}
	runID := runIDFromCtx(ctx)
	if runID == "" {
		return tools.ToolResult{}, fmt.Errorf("evidence_consistency: no run in context")
	}

	// Load the finding's claim text. The run filter is the isolation boundary: a finding
	// from another run is simply not found.
	var title, detail string
	if err := h.store.Pool().QueryRow(ctx, `
		select title, detail from findings where id = $1 and run_id = $2`,
		in.FindingID, runID).Scan(&title, &detail); err != nil {
		return tools.ToolResult{}, fmt.Errorf("evidence_consistency: finding %q not found in this run", in.FindingID)
	}

	// Load the cited evidence excerpts (same run only). These excerpts originate from the
	// Gateway's recorded tool output, not from model-authored text.
	rows, err := h.store.Pool().Query(ctx, `
		select e.excerpt, e.kind from finding_evidence fe
		  join evidence e on e.id = fe.evidence_id and e.run_id = fe.run_id
		 where fe.finding_id = $1 and fe.run_id = $2`, in.FindingID, runID)
	if err != nil {
		return tools.ToolResult{}, fmt.Errorf("evidence_consistency: %w", err)
	}
	defer rows.Close()
	var observations []verify.Observation
	for rows.Next() {
		var excerpt, kind string
		if err := rows.Scan(&excerpt, &kind); err != nil {
			return tools.ToolResult{}, fmt.Errorf("evidence_consistency: %w", err)
		}
		obs := verify.ParseObservation(excerpt)
		obs.Kind = kind
		observations = append(observations, obs)
	}
	if err := rows.Err(); err != nil {
		return tools.ToolResult{}, err
	}

	res := verify.Verify(verify.Finding{Title: title, Detail: detail, Evidence: observations})
	// The output deliberately carries NO confirmation vocabulary. "independent" is false,
	// and saying otherwise is what this downgrade exists to stop.
	body, _ := json.Marshal(map[string]any{
		"finding_id":  in.FindingID,
		"verdict":     string(res.Verdict),
		"claim":       string(res.Claim),
		"reason":      res.Reason,
		"evidence":    len(observations),
		"independent": false,
		"note": "evidence consistency only: the target was not re-tested, so this result " +
			"cannot confirm the vulnerability",
	})
	return tools.ToolResult{Content: string(body), Data: body}, nil
}
