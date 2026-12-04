package domain

// node_detail (T9 workflow v2): read one exploration node by its NUMERIC id.
//
// The workflow addresses graph nodes by the number a write tool returned
// ("finding recorded: 226", then node_detail(226)). The existing get_task_node_detail
// takes a task-scoped text id and cannot serve that, so this is a separate tool rather
// than a rename: the two answer different questions.
//
// Read-only, run-scoped: a node belonging to another run is not visible, so the tool
// cannot be used to read across runs.

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/Yvf3s/agentx/internal/store"
	"github.com/Yvf3s/agentx/internal/tools"
)

// NodeDetailToolID reads one graph node by numeric id.
const NodeDetailToolID = "node_detail"

// NewNodeDetail returns node_detail: fetch a fact/finding node by its seq.
func NewNodeDetail(s *store.Store) (tools.ToolDescriptor, tools.ToolHandler) {
	return ReadTool(ReadSpec{
		ID: NodeDetailToolID,
		Description: "Read one exploration node by its numeric id (the number a write tool returned, " +
			"e.g. 'finding recorded: 226'). Returns the node kind, label, properties and payload. " +
			"Only nodes of THIS run are visible.",
		Schema: json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{
				"id":{"type":"integer","minimum":1}
			},
			"required":["id"]
		}`),
		Handler: func(ctx context.Context, runID string, args json.RawMessage) (tools.ToolResult, error) {
			var in struct {
				ID int64 `json:"id"`
			}
			if err := json.Unmarshal(args, &in); err != nil {
				return tools.ToolResult{}, fmt.Errorf("node_detail: %w", err)
			}
			var (
				kind, label, refID string
				props              []byte
			)
			err := s.Pool().QueryRow(ctx, `
				select kind, label, ref_id, properties::text
				  from exploration_nodes
				 where run_id = $1 and seq = $2`, runID, in.ID).
				Scan(&kind, &label, &refID, &props)
			if err != nil {
				return tools.ToolResult{}, fmt.Errorf("node_detail: node %d not found in this run: %w", in.ID, err)
			}

			var properties any = map[string]any{}
			if len(props) > 0 {
				_ = json.Unmarshal(props, &properties)
			}

			out := map[string]any{
				"id":         in.ID,
				"kind":       kind,
				"label":      label,
				"ref_id":     refID,
				"properties": properties,
			}

			// A finding node points at a findings row; include its summary so the caller can
			// decide whether it is strong enough evidence to prove a goal.
			if kind == "finding" && refID != "" {
				var title, detail, severity, confidence string
				if err := s.Pool().QueryRow(ctx, `
					select title, coalesce(detail,''), severity, confidence
					  from findings where id = $1 and run_id = $2`, refID, runID).
					Scan(&title, &detail, &severity, &confidence); err == nil {
					out["finding"] = map[string]any{
						"id": refID, "title": title, "detail": detail,
						"severity": severity, "confidence": confidence,
					}
				}
			}
			return jsonResult(out)
		},
	})
}
