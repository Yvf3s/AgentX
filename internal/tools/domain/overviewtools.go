package domain

// graph_overview (T7-02): the distilled exploration posture the Planner reads
// BEFORE planning. It is a read-only aggregation over real database rows, scoped to
// the run's project and the run itself:
//
//   - asset counts by kind (project scope)
//   - the current Frontier: candidates discovered but not yet resolved (run scope)
//   - findings recorded so far (run scope)
//   - strategic hints (run scope, task_hints)
//   - task exploration progress (run scope)
//
// No mock, no hard-coded summary: every number comes from a query. It is safe for
// concurrent use (read-only, no shared mutable state).

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/Yvf3s/agentx/internal/store"
	"github.com/Yvf3s/agentx/internal/tools"
)

// GraphOverviewToolID is the tool id.
const GraphOverviewToolID = "graph_overview"

// NewGraphOverview returns graph_overview.
func NewGraphOverview(s *store.Store) (tools.ToolDescriptor, tools.ToolHandler) {
	return ReadTool(ReadSpec{
		ID: GraphOverviewToolID,
		Description: "Get a distilled summary of the current exploration posture before planning: asset " +
			"counts by kind, the current frontier (unresolved candidates), findings so far, strategic " +
			"hints, and task progress. Read-only, scoped to this run's project and run.",
		Schema: json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{
				"frontier_limit":{"type":"integer","minimum":1,"maximum":100}
			}
		}`),
		Handler: func(ctx context.Context, runID string, args json.RawMessage) (tools.ToolResult, error) {
			var in struct {
				FrontierLimit int `json:"frontier_limit"`
			}
			if len(args) > 0 {
				if err := json.Unmarshal(args, &in); err != nil {
					return tools.ToolResult{}, fmt.Errorf("graph_overview: %w", err)
				}
			}
			if in.FrontierLimit <= 0 {
				in.FrontierLimit = 20
			}
			projectID, err := runProject(ctx, s, runID)
			if err != nil {
				return tools.ToolResult{}, err
			}

			// Asset counts by kind (project scope).
			assetCounts := map[string]int{}
			var assetTotal int
			if projectID != "" {
				rows, err := s.Pool().Query(ctx, `
					select kind, count(*) from asset_nodes where project_id = $1 group by kind`, projectID)
				if err != nil {
					return tools.ToolResult{}, fmt.Errorf("graph_overview: assets: %w", err)
				}
				for rows.Next() {
					var kind string
					var n int
					if err := rows.Scan(&kind, &n); err != nil {
						rows.Close()
						return tools.ToolResult{}, fmt.Errorf("graph_overview: assets scan: %w", err)
					}
					assetCounts[kind] = n
					assetTotal += n
				}
				rows.Close()
			}

			// Frontier: candidates whose LATEST state is not terminal (still to probe).
			frontier, err := frontierCandidates(ctx, s, runID, in.FrontierLimit)
			if err != nil {
				return tools.ToolResult{}, fmt.Errorf("graph_overview: frontier: %w", err)
			}

			// Findings so far (run scope).
			var findingCount int
			if err := s.Pool().QueryRow(ctx, `select count(*) from findings where run_id = $1`, runID).Scan(&findingCount); err != nil {
				return tools.ToolResult{}, fmt.Errorf("graph_overview: findings: %w", err)
			}

			// Strategic hints (run scope).
			hints, err := openHints(ctx, s, runID, 10)
			if err != nil {
				return tools.ToolResult{}, fmt.Errorf("graph_overview: hints: %w", err)
			}

			// Task progress (run scope).
			taskProgress := map[string]int{}
			var taskTotal int
			rows, err := s.Pool().Query(ctx, `select status, count(*) from tasks where run_id = $1 group by status`, runID)
			if err != nil {
				return tools.ToolResult{}, fmt.Errorf("graph_overview: tasks: %w", err)
			}
			for rows.Next() {
				var status string
				var n int
				if err := rows.Scan(&status, &n); err != nil {
					rows.Close()
					return tools.ToolResult{}, fmt.Errorf("graph_overview: tasks scan: %w", err)
				}
				taskProgress[status] = n
				taskTotal += n
			}
			rows.Close()

			return jsonResult(map[string]any{
				"assets":        map[string]any{"total": assetTotal, "by_kind": assetCounts},
				"frontier":      frontier,
				"findings":      findingCount,
				"hints":         hints,
				"task_progress": map[string]any{"total": taskTotal, "by_status": taskProgress},
			})
		},
	})
}

// frontierCandidates returns candidates whose latest candidate.state event is not a
// terminal state (i.e. still to be probed). It reads run_events, taking the last
// state per target_id.
func frontierCandidates(ctx context.Context, s *store.Store, runID string, limit int) ([]map[string]any, error) {
	// Latest state per target_id via DISTINCT ON.
	rows, err := s.Pool().Query(ctx, `
		select distinct on (payload->>'target_id')
		       payload->>'target_id' as target_id,
		       payload->>'to' as state
		  from run_events
		 where run_id = $1 and kind = 'candidate.state'
		 order by payload->>'target_id', seq desc`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	terminal := map[string]bool{
		"PROBED": true, "EVIDENCE_RECORDED": true, "EVIDENCE_CONSISTENT": true,
		"VERIFIED": true, "SKIPPED": true, "BUDGET_EXHAUSTED": true,
		"OUT_OF_SCOPE": true, "FAILED": true,
	}
	out := make([]map[string]any, 0, limit)
	for rows.Next() {
		var targetID, state string
		if err := rows.Scan(&targetID, &state); err != nil {
			return nil, err
		}
		if terminal[state] {
			continue
		}
		if len(out) >= limit {
			break
		}
		out = append(out, map[string]any{"target_id": targetID, "state": state})
	}
	return out, rows.Err()
}

// openHints returns OPEN task hints for a run.
func openHints(ctx context.Context, s *store.Store, runID string, limit int) ([]map[string]any, error) {
	rows, err := s.Pool().Query(ctx, `
		select hint, priority, task_key from task_hints
		 where run_id = $1 and status = 'OPEN'
		 order by priority desc, created_at asc limit $2`, runID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]map[string]any, 0, limit)
	for rows.Next() {
		var hint, taskKey string
		var priority int
		if err := rows.Scan(&hint, &priority, &taskKey); err != nil {
			return nil, err
		}
		out = append(out, map[string]any{"hint": hint, "priority": priority, "task_key": taskKey})
	}
	return out, rows.Err()
}
