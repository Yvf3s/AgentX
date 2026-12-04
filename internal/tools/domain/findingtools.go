package domain

// Finding tools (T7-02): bind_finding_traffic and add_finding.
//
// # add_finding vs report_finding vs finding_record — audit conclusion
//
// All three write a finding row with cited evidence. They are NOT three behaviours:
//
//   - finding_record (original): records a candidate finding; confidence capped at
//     'supported'; requires an evidence citation.
//   - report_finding (T7-01): the formal-report name; same invariants; allows the
//     confidence enum.
//   - add_finding (T7-02 request): no distinct semantics beyond "add a finding".
//
// T7-01 already merged finding_record into report_finding (finding_record is an
// alias of the same handler). T7-02 therefore makes add_finding a THIRD alias of the
// same handler — one implementation of "write a finding", three accepted ids, so
// existing plans and new callers all work without a second code path. No duplicate
// logic, no divergent invariants.
//
// # bind_finding_traffic
//
// A finding need NOT carry traffic evidence at creation. This tool binds an EXISTING
// evidence row (kind 'http_observation' — real traffic) to a finding AFTER the fact,
// writing a traceable link row (finding_traffic_links) AND the finding_evidence
// citation, both idempotently. The evidence and finding must both belong to this run.

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/Yvf3s/agentx/internal/store"
	"github.com/Yvf3s/agentx/internal/tools"
)

// AddFindingToolID is the add_finding alias id.
const AddFindingToolID = "add_finding"

// BindFindingTrafficToolID is the traffic-link tool id.
const BindFindingTrafficToolID = "bind_finding_traffic"

// NewAddFinding returns add_finding. It is an ALIAS of report_finding (same handler,
// different id) — see the audit note above. The caller registers it under this id.
func NewAddFinding(s *store.Store) (tools.ToolDescriptor, tools.ToolHandler) {
	d, h := NewReportFinding(s)
	d.ID = AddFindingToolID
	d.Description = "Add a finding for the current run, citing at least one evidence id in this run. " +
		"Alias of report_finding: same invariants (unique id, evidence must exist, finding+citations atomic)."
	return d, h
}

// NewBindFindingTraffic returns bind_finding_traffic.
func NewBindFindingTraffic(s *store.Store) (tools.ToolDescriptor, tools.ToolHandler) {
	return WriteTool(WriteSpec{
		ID:          BindFindingTrafficToolID,
		Description: "Bind an existing traffic evidence (an evidence id of kind http_observation from this run) to a finding of this run. After-the-fact: a finding need not have traffic at creation. Idempotent on (finding, evidence).",
		Schema: json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{
				"finding_id":{"type":"string","minLength":1,"maxLength":128},
				"evidence_id":{"type":"string","minLength":1,"maxLength":128},
				"note":{"type":"string","maxLength":1000}
			},
			"required":["finding_id","evidence_id"]
		}`),
		Store: s,
		Handler: func(ctx context.Context, tx store.Tx, runID string, args json.RawMessage) (tools.ToolResult, error) {
			var in struct {
				FindingID  string `json:"finding_id"`
				EvidenceID string `json:"evidence_id"`
				Note       string `json:"note"`
			}
			if err := json.Unmarshal(args, &in); err != nil {
				return tools.ToolResult{}, fmt.Errorf("bind_finding_traffic: %w", err)
			}
			// The finding must belong to this run.
			var fExists bool
			if err := tx.QueryRow(ctx, `select exists (select 1 from findings where id = $1 and run_id = $2)`,
				in.FindingID, runID).Scan(&fExists); err != nil {
				return tools.ToolResult{}, fmt.Errorf("bind_finding_traffic: %w", err)
			}
			if !fExists {
				return tools.ToolResult{}, fmt.Errorf("bind_finding_traffic: finding %q not found in this run", in.FindingID)
			}
			// The evidence must exist in this run and be traffic (http_observation).
			var evKind string
			if err := tx.QueryRow(ctx, `select kind from evidence where id = $1 and run_id = $2`,
				in.EvidenceID, runID).Scan(&evKind); err != nil {
				return tools.ToolResult{}, fmt.Errorf("bind_finding_traffic: evidence %q not found in this run: %w", in.EvidenceID, err)
			}
			if evKind != evidenceKindHTTPObservation {
				return tools.ToolResult{}, fmt.Errorf("bind_finding_traffic: evidence %q is %q, not traffic (http_observation)", in.EvidenceID, evKind)
			}
			// Traceable link row (idempotent).
			linkID := hashID("ftl-", runID, in.FindingID, in.EvidenceID)
			if _, err := tx.Exec(ctx, `
				insert into finding_traffic_links (id, run_id, finding_id, evidence_id, note)
				values ($1, $2, $3, $4, $5)
				on conflict (finding_id, evidence_id) do update set note = excluded.note`,
				linkID, runID, in.FindingID, in.EvidenceID, in.Note); err != nil {
				return tools.ToolResult{}, fmt.Errorf("bind_finding_traffic: link: %w", err)
			}
			// Also record the citation so the finding's evidence set reflects it.
			if _, err := tx.Exec(ctx, `
				insert into finding_evidence (finding_id, evidence_id, run_id) values ($1, $2, $3)
				on conflict do nothing`, in.FindingID, in.EvidenceID, runID); err != nil {
				return tools.ToolResult{}, fmt.Errorf("bind_finding_traffic: cite: %w", err)
			}
			return jsonResult(map[string]any{"finding_id": in.FindingID, "evidence_id": in.EvidenceID, "bound": true})
		},
	})
}
