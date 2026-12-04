package domain

// list_untested_assets (T7-02): asset-coverage query.
//
// Coverage is computed from the platform's REAL candidate lifecycle records
// (run_events kind='candidate.state'), not from a mock or a guess:
//
//   - a candidate is TESTED when its latest state is a terminal probe state
//     (PROBED / EVIDENCE_RECORDED / EVIDENCE_CONSISTENT / VERIFIED / SKIPPED / ...);
//   - a candidate is UNTESTED when its latest state is still DISCOVERED / SELECTED.
//
// The tool is gated by the coverage feature flag: when coverage is disabled the tool
// is NOT registered at all (see registerToolSystem), so it cannot be called — the
// requirement is "removed from the effective tool list", not "told not to use it".

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/Yvf3s/agentx/internal/store"
	"github.com/Yvf3s/agentx/internal/tools"
)

// ListUntestedAssetsToolID is the tool id.
const ListUntestedAssetsToolID = "list_untested_assets"

// NewListUntestedAssets returns list_untested_assets.
func NewListUntestedAssets(s *store.Store) (tools.ToolDescriptor, tools.ToolHandler) {
	return ReadTool(ReadSpec{
		ID: ListUntestedAssetsToolID,
		Description: "Report asset coverage for the current run: which discovered candidates have been " +
			"tested and which are still untested, with a coverage ratio. Read-only.",
		Schema: json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{
				"limit":{"type":"integer","minimum":1,"maximum":500}
			}
		}`),
		Handler: func(ctx context.Context, runID string, args json.RawMessage) (tools.ToolResult, error) {
			var in struct {
				Limit int `json:"limit"`
			}
			if len(args) > 0 {
				if err := json.Unmarshal(args, &in); err != nil {
					return tools.ToolResult{}, fmt.Errorf("list_untested_assets: %w", err)
				}
			}
			if in.Limit <= 0 {
				in.Limit = 200
			}
			// Latest state per target_id.
			rows, err := s.Pool().Query(ctx, `
				select distinct on (payload->>'target_id')
				       payload->>'target_id' as target_id,
				       payload->>'to' as state
				  from run_events
				 where run_id = $1 and kind = 'candidate.state'
				 order by payload->>'target_id', seq desc`, runID)
			if err != nil {
				return tools.ToolResult{}, fmt.Errorf("list_untested_assets: %w", err)
			}
			defer rows.Close()
			// T7-05 coverage: three buckets — TESTED (a probe/evidence/verify happened),
			// SKIPPED (a conscious disposition), UNTESTED (still discovered/selected).
			// Coverage = tested / (tested + untested); skipped is reported separately and
			// is NOT counted as tested (a skipped candidate was not actually probed).
			testedStates := map[string]bool{"PROBED": true, "EVIDENCE_RECORDED": true, "EVIDENCE_CONSISTENT": true, "VERIFIED": true}
			skippedStates := map[string]bool{"SKIPPED": true, "BUDGET_EXHAUSTED": true, "OUT_OF_SCOPE": true, "FAILED": true}
			tested := make([]map[string]any, 0)
			untested := make([]map[string]any, 0)
			skipped := make([]map[string]any, 0)
			verified := 0
			for rows.Next() {
				var targetID, state string
				if err := rows.Scan(&targetID, &state); err != nil {
					return tools.ToolResult{}, fmt.Errorf("list_untested_assets: scan: %w", err)
				}
				entry := map[string]any{"target_id": targetID, "state": state}
				switch {
				case testedStates[state]:
					if state == "VERIFIED" {
						verified++
					}
					if len(tested) < in.Limit {
						tested = append(tested, entry)
					}
				case skippedStates[state]:
					if len(skipped) < in.Limit {
						skipped = append(skipped, entry)
					}
				default:
					if len(untested) < in.Limit {
						untested = append(untested, entry)
					}
				}
			}
			if err := rows.Err(); err != nil {
				return tools.ToolResult{}, fmt.Errorf("list_untested_assets: %w", err)
			}
			total := len(tested) + len(untested) + len(skipped)
			ratio := 0.0
			if denom := len(tested) + len(untested); denom > 0 {
				ratio = float64(len(tested)) / float64(denom)
			}
			// T7-06-D: three clearly-defined coverage metrics with explicit denominators.
			//   Surface Coverage    = tested / (tested + untested)   [how much of the
			//                          discovered surface was actually probed]
			//   Validation Coverage = verified / (tested + untested) [how much reached a
			//                          verified state — a probe is NOT a verification]
			//   Verified Findings   = confirmed findings for this run (a finding is only
			//                          "verified" when it reached confirmed confidence)
			denom := len(tested) + len(untested)
			surfaceCov := 0.0
			validationCov := 0.0
			if denom > 0 {
				surfaceCov = float64(len(tested)) / float64(denom)
				validationCov = float64(verified) / float64(denom)
			}
			var verifiedFindings int
			_ = s.Pool().QueryRow(ctx, `select count(*) from findings where run_id=$1 and confidence='confirmed'`, runID).Scan(&verifiedFindings)
			return jsonResult(map[string]any{
				"tested_count":        len(tested),
				"untested_count":      len(untested),
				"skipped_count":       len(skipped),
				"verified_count":      verified,
				"total":               total,
				"surface_coverage":    surfaceCov,
				"validation_coverage": validationCov,
				"verified_findings":   verifiedFindings,
				"coverage_ratio":      ratio, // legacy alias of surface_coverage
				"skipped":             skipped,
				"untested":            untested,
			})
		},
	})
}
