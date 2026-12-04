package domain

// add_intent (T9 workflow v2): the Planner's only way to create work.
//
// The workflow's planning turn reads real state, then either dispatches an intent or
// proves a goal. An intent is a DIRECTION with a summary and the assets it touches —
// deliberately not a fixed tool sequence. The Worker decides how.
//
// The returned id is the numeric `seq`, because that is what the workflow prints
// ("intent created: 224") and what the Planner reads back.

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/Yvf3s/agentx/internal/store"
	"github.com/Yvf3s/agentx/internal/tools"
)

// AddIntentToolID dispatches one planning intent.
const AddIntentToolID = "add_intent"

// NewAddIntent returns add_intent: create one intent for the run.
func NewAddIntent(s *store.Store) (tools.ToolDescriptor, tools.ToolHandler) {
	return WriteTool(WriteSpec{
		ID: AddIntentToolID,
		Description: "Dispatch ONE intent: a direction to pursue, not a fixed tool sequence. summary " +
			"states what to achieve and how. asset_ids are the numeric asset ids this intent touches " +
			"(from list_assets / add_task_scope). parent_ids link this intent to what produced it. " +
			"verifications is a checklist of concrete hypotheses the Worker should test — hand over " +
			"your reasoning, not just the goal. Returns the intent's numeric id. Dispatch several " +
			"INDEPENDENT intents in one turn: they run concurrently. Do not duplicate one already open.",
		Schema: json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{
				"summary":{"type":"string","minLength":8,"maxLength":4000},
				"asset_ids":{"type":"array","maxItems":50,"description":"numeric asset ids","items":{"type":"integer","minimum":1}},
				"parent_ids":{"type":"array","maxItems":20,"description":"numeric intent ids this derives from","items":{"type":"integer","minimum":1}},
				"priority":{"type":"integer","minimum":0,"maximum":100},
				"verifications":{"type":"array","maxItems":20,"description":"concrete hypotheses to test","items":{"type":"string","maxLength":500}}
			},
			"required":["summary"]
		}`),
		Store: s,
		Handler: func(ctx context.Context, tx store.Tx, runID string, args json.RawMessage) (tools.ToolResult, error) {
			var in struct {
				Summary       string   `json:"summary"`
				AssetIDs      []int64  `json:"asset_ids"`
				ParentIDs     []int64  `json:"parent_ids"`
				Priority      int      `json:"priority"`
				Verifications []string `json:"verifications"`
			}
			if err := json.Unmarshal(args, &in); err != nil {
				return tools.ToolResult{}, fmt.Errorf("add_intent: %w", err)
			}

			projectID, err := runProjectTx(ctx, tx, runID)
			if err != nil {
				return tools.ToolResult{}, err
			}
			if projectID == "" {
				return tools.ToolResult{}, fmt.Errorf("add_intent: this run has no project; intents must be created under a project")
			}

			// intent_key must be stable for idempotency but unique per intent; the summary
			// hash plus a per-run counter would collide on identical summaries, which are
			// legitimate (retrying the same direction after new facts). Use the seq as the
			// key by inserting with a placeholder then updating it.
			id := hashID("intent-", runID, in.Summary, fmt.Sprint(len(in.ParentIDs)))
			var seq int64
			if err := tx.QueryRow(ctx, `
				insert into intents (id, run_id, intent_key, goal, status)
				values ($1, $2, $3, $4, 'PENDING')
				on conflict (run_id, intent_key) do update set goal = excluded.goal, updated_at = now()
				returning seq`,
				id, runID, id, in.Summary).Scan(&seq); err != nil {
				return tools.ToolResult{}, fmt.Errorf("add_intent: insert: %w", err)
			}

			// Record the intent as a graph node so the Planner can see lineage and the
			// Worker's facts can point back at it.
			nodeID := hashID("node-intent-", runID, fmt.Sprint(seq))
			props, _ := json.Marshal(map[string]any{
				"summary": in.Summary, "priority": in.Priority,
				"asset_ids": in.AssetIDs, "parent_ids": in.ParentIDs,
				"verifications": in.Verifications,
			})
			if _, err := tx.Exec(ctx, `
				insert into exploration_nodes (id, run_id, project_id, kind, ref_id, label, properties)
				values ($1, $2, $3, 'intent', $4, $5, $6::jsonb)
				on conflict (id) do nothing`,
				nodeID, runID, projectID, fmt.Sprint(seq), in.Summary, string(props)); err != nil {
				return tools.ToolResult{}, fmt.Errorf("add_intent: node: %w", err)
			}

			return jsonResult(map[string]any{
				"intent_id": seq, "summary": in.Summary, "status": "PENDING",
			})
		},
	})
}
