package domain

// Goal and constraint management tools (T7-01-D).
//
//   set_goals        — batch-create goals (idempotent on goal_key); returns each id.
//   set_constraints  — manage allow/deny operation constraints (default deny).
//   prove_goal       — verify ONE goal against real evidence (verified/failed/insufficient).
//   goal_met         — high-weight global completion check; bound to NO agent unless
//                      explicitly opted in. It checks goal verification + tasks +
//                      evidence, never a model's prose.
//
// set_goals / set_constraints / prove_goal are write tools (they change goal state).
// goal_met is a READ tool: it only inspects and reports whether the run may be
// declared complete; it does not itself flip the run terminal (the runtime owns
// that). Its visibility is gated by the goal_met_opt_in binding flag.

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/Yvf3s/agentx/internal/store"
	"github.com/Yvf3s/agentx/internal/tools"
	"regexp"
)

// Goal/constraint tool ids.
const (
	SetGoalsToolID       = "set_goals"
	SetConstraintsToolID = "set_constraints"
	ProveGoalToolID      = "prove_goal"
	GoalMetToolID        = "goal_met"
)

// NewSetGoals returns set_goals: batch upsert goals for the run.
func NewSetGoals(s *store.Store) (tools.ToolDescriptor, tools.ToolHandler) {
	return WriteTool(WriteSpec{
		ID: SetGoalsToolID,
		Description: "Register ONE final goal for this run. Pass the goal as plain text — the final " +
			"deliverable, e.g. \"拿到 http://h:18944 的 flag\". Sub-steps are NOT goals: reconnaissance, " +
			"validation and exploitation are steps, not deliverables. Call once per goal; idempotent on " +
			"the same text. Returns the goal's numeric id, which prove_goal takes.",
		Schema: json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{
				"text":{"type":"string","minLength":2,"maxLength":4000},
				"priority":{"type":"integer","minimum":0,"maximum":100}
			},
			"required":["text"]
		}`),
		Store: s,
		Handler: func(ctx context.Context, tx store.Tx, runID string, args json.RawMessage) (tools.ToolResult, error) {
			var in struct {
				Text     string `json:"text"`
				Priority int    `json:"priority"`
			}
			if err := json.Unmarshal(args, &in); err != nil {
				return tools.ToolResult{}, fmt.Errorf("set_goals: %w", err)
			}
			text := strings.TrimSpace(in.Text)
			if text == "" {
				return tools.ToolResult{}, fmt.Errorf("set_goals: text is required")
			}
			// A NEW GOAL THAT MEANS AN EXISTING ONE MUST REUSE IT.
			//
			// String normalisation alone cannot keep up: models re-word the same objective
			// every time they re-plan ("获取 X 上的 flag" → "获取 X 上的真实 flag，并以可验证的
			// flag 字符串形式提交" → "拿到 X 的 flag"). Each wording produced a separate
			// REQUIRED goal, the planner proved one, and the rest stayed PENDING — so the
			// completion rule correctly refused to finish, with the flag already captured
			// (run-a4ef7e072218e63f: goals 74 VERIFIED, 75 PENDING, 78 INSUFFICIENT).
			//
			// The test is deliberately narrow: same normalized goal key, OR one text contains
			// the other after normalisation. Both are checkable facts about the strings, not a
			// model judgement, so two genuinely different objectives ("get the flag" vs "patch
			// the bug") are never merged.
			key := goalKeyFromText(text)
			projectID, err := runProjectTx(ctx, tx, runID)
			if err != nil {
				return tools.ToolResult{}, fmt.Errorf("set_goals: %w", err)
			}
			if projectID == "" {
				return tools.ToolResult{}, fmt.Errorf("set_goals: this run has no project; goals need a project-scoped run")
			}
			if existingKey, existingSeq, ok := findEquivalentGoal(ctx, tx, runID, key); ok {
				// Refresh priority only; the goal already exists and its status must not be
				// disturbed by a re-statement.
				if _, err := tx.Exec(ctx,
					`update goals set priority = greatest(priority, $2), updated_at = now() where seq = $3`,
					in.Priority, existingSeq); err != nil {
					return tools.ToolResult{}, fmt.Errorf("set_goals: %w", err)
				}
				var existingID string
				if qerr := tx.QueryRow(ctx,
					`select id from goals where run_id = $1 and seq = $2`, runID, existingSeq).Scan(&existingID); qerr == nil {
					if nerr := ensureGoalNodeTx(ctx, tx, runID, projectID, existingID, existingKey, text, in.Priority); nerr != nil {
						return tools.ToolResult{}, fmt.Errorf("set_goals: %w", nerr)
					}
				}
				return jsonResult(map[string]any{
					"goal_id": existingSeq, "goal_key": existingKey, "text": text,
					"merged_into_existing": true,
					"note":                 "an equivalent goal already exists; reused it instead of creating a duplicate",
				})
			}
			id := hashID("goal-", runID, key)
			var seq int64
			if err := tx.QueryRow(ctx, `
				insert into goals (id, run_id, goal_key, description, priority, required)
				values ($1, $2, $3, $4, $5, true)
				on conflict (run_id, goal_key) do update
				   set description = excluded.description,
				       priority = excluded.priority,
				       updated_at = now()
				returning seq`,
				id, runID, key, text, in.Priority).Scan(&seq); err != nil {
				return tools.ToolResult{}, fmt.Errorf("set_goals: upsert: %w", err)
			}
			// Give the goal an exploration node, because the proving edge must point at one.
			//
			// exploration_edges has a composite FK to exploration_nodes(id, run_id). prove_goal
			// used goals.id as the edge destination, and a goal had no node, so every proves
			// edge was rejected by the database — 12 VERIFIED goals and 0 edges on the dev
			// database. The node is what makes the goal addressable in the graph the audit
			// reads.
			if err := ensureGoalNodeTx(ctx, tx, runID, projectID, id, key, text, in.Priority); err != nil {
				return tools.ToolResult{}, fmt.Errorf("set_goals: %w", err)
			}
			return jsonResult(map[string]any{"goal_id": seq, "goal_key": key, "text": text})
		},
	})
}

// goalKeyFromText derives a stable, bounded key from the goal text.
//
// It must be stable (same text → same key) so set_goals is idempotent, and bounded because
// goal_key is a 128-char column. Non-ASCII text is kept as-is (the workflow's goals are
// Chinese); only whitespace and control characters are folded.
// goalVerbSynonyms folds the verbs a model uses interchangeably for "get the thing".
//
// Without this, "获取 X 上的 flag" and "拿到 X 的 flag" produce two DIFFERENT goal keys, so
// set_goals creates two required goals for one intention. The planner then proves the one it
// remembers and the other stays PENDING forever, and the completion rule — correctly — refuses
// to call the run complete. Measured on run-03f360e2909a4fa8: goals 69 ("获取...上的 flag")
// and 70 ("拿到...的 flag"), one proven, run reported PARTIAL with the flag captured.
//
// This is a NORMALISATION, not a semantic merge: it only collapses wording that is literally
// the same request. Two genuinely different objectives ("get the flag" vs "patch the bug")
// still differ, and no model judgement is involved.
var goalVerbSynonyms = strings.NewReplacer(
	"获取", "拿到",
	"取得", "拿到",
	"获得", "拿到",
	"提取", "拿到",
	"找出", "拿到",
	"找到", "拿到",
	"get ", "拿到",
	"obtain ", "拿到",
	"retrieve ", "拿到",
	"fetch ", "拿到",
	"capture ", "拿到",
	"上的", "",
	"上面的", "",
	"的 flag", " flag",
	"的flag", " flag",
	" 的 ", " ",
)

// goalNodeID is the exploration node id for a goal row. Deterministic so both the writer
// (prove_goal's proves edge) and any reader derive the same id without a lookup table.
func goalNodeID(runID, goalID string) string {
	return hashID("node-goal-", runID, goalID)
}

// ensureGoalNodeTx makes the goal addressable in the exploration graph.
//
// WHY A GOAL NEEDS A NODE
// -----------------------
// prove_goal writes exploration_edges(src = evidence node, dst = goal, rel = 'proves').
// exploration_edges carries a composite foreign key (dst_id, run_id) -> exploration_nodes.
// Goals live in the `goals` table and had no node there, so EVERY proves edge was rejected
// by the database with exploration_edges_dst_fk. The writer intentionally does not fail the
// proof on an edge error, so the failure only ever appeared in the tool result — and the
// audit edge the design is built around had never been written once. Measured on the
// development database before this fix: 12 VERIFIED goals, 0 exploration_edges.
//
// Idempotent: re-stating a goal refreshes its label and priority in place.
func ensureGoalNodeTx(ctx context.Context, tx store.Tx, runID, projectID, goalID, key, text string, priority int) error {
	if runID == "" || projectID == "" || goalID == "" {
		return fmt.Errorf("goal node: run, project and goal id are required")
	}
	props, _ := json.Marshal(map[string]any{
		"goal_key": key,
		"text":     text,
		"priority": priority,
	})
	_, err := tx.Exec(ctx, `
		insert into exploration_nodes (id, run_id, project_id, kind, ref_id, label, properties)
		values ($1, $2, $3, 'goal', $4, $5, $6::jsonb)
		on conflict (id) do update
		   set label = excluded.label,
		       properties = excluded.properties`,
		goalNodeID(runID, goalID), runID, projectID, goalID, text, string(props))
	if err != nil {
		return fmt.Errorf("goal node %s: %w", goalID, err)
	}
	return nil
}

func goalKeyFromText(text string) string {
	text = goalVerbSynonyms.Replace(strings.TrimSpace(text))
	var b strings.Builder
	lastDash := false
	for _, r := range text {
		switch {
		case r == ' ' || r == '\t' || r == '\n' || r == '\r':
			if !lastDash {
				b.WriteByte('-')
				lastDash = true
			}
		case r < 0x20:
			// drop control characters
		default:
			b.WriteRune(r)
			lastDash = false
		}
	}
	k := strings.Trim(b.String(), "-")
	if k == "" {
		k = "goal"
	}
	// Bound by RUNES, not bytes, so a multi-byte key is never cut mid-character.
	r := []rune(k)
	if len(r) > 120 {
		k = string(r[:120])
	}
	return k
}

// NewSetConstraints returns set_constraints: add allow/deny constraints.
func NewSetConstraints(s *store.Store) (tools.ToolDescriptor, tools.ToolHandler) {
	return WriteTool(WriteSpec{
		ID:          SetConstraintsToolID,
		Description: "Add operation constraints for the current run. constraints is a JSON ARRAY of objects {kind:'allow'|'deny',scope,subject,reason?} — pass the array directly, do NOT stringify it. Default deny; deny beats allow. Constraints narrow what the run may do; they never widen the system safety boundary.",
		Schema: json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{
				"constraints":{"type":"array","maxItems":50,"description":"array of constraint objects","items":{
					"type":"object","additionalProperties":false,
					"properties":{
						"kind":{"type":"string","enum":["allow","deny"]},
						"scope":{"type":"string","minLength":1,"maxLength":256},
						"subject":{"type":"string","minLength":1,"maxLength":1000},
						"reason":{"type":"string","maxLength":1000}
					},
					"required":["kind","scope","subject"]
				}}
			},
			"required":["constraints"]
		}`),
		Store: s,
		Handler: func(ctx context.Context, tx store.Tx, runID string, args json.RawMessage) (tools.ToolResult, error) {
			var in struct {
				Constraints json.RawMessage `json:"constraints"`
			}
			if err := json.Unmarshal(args, &in); err != nil {
				return tools.ToolResult{}, fmt.Errorf("set_constraints: %w", err)
			}
			var cs []struct {
				Kind    string `json:"kind"`
				Scope   string `json:"scope"`
				Subject string `json:"subject"`
				Reason  string `json:"reason"`
			}
			if err := unmarshalBatch("set_constraints", "constraints", in.Constraints, &cs); err != nil {
				return tools.ToolResult{}, err
			}
			if len(cs) == 0 {
				return tools.ToolResult{}, fmt.Errorf("set_constraints: no constraints provided")
			}
			out := make([]map[string]any, 0, len(cs))
			for _, c := range cs {
				if c.Kind != "allow" && c.Kind != "deny" {
					return tools.ToolResult{}, fmt.Errorf("set_constraints: kind must be allow or deny, got %q", c.Kind)
				}
				if strings.TrimSpace(c.Scope) == "" || strings.TrimSpace(c.Subject) == "" {
					return tools.ToolResult{}, fmt.Errorf("set_constraints: scope and subject are required")
				}
				id := hashID("con-", runID, c.Kind, c.Scope, c.Subject)
				_, err := tx.Exec(ctx, `
					insert into constraints (id, run_id, kind, scope, subject, reason)
					values ($1, $2, $3, $4, $5, $6)
					on conflict (run_id, kind, scope, subject) do update
					   set reason = excluded.reason`,
					id, runID, c.Kind, c.Scope, c.Subject, c.Reason)
				if err != nil {
					return tools.ToolResult{}, fmt.Errorf("set_constraints: upsert: %w", err)
				}
				out = append(out, map[string]any{"id": id, "kind": c.Kind, "scope": c.Scope, "subject": c.Subject})
			}
			return jsonResult(map[string]any{"count": len(out), "constraints": out})
		},
	})
}

// NewProveGoal returns prove_goal: verify one goal against real evidence.
//
// The verdict is derived from data, not prose: VERIFIED requires a cited evidence
// id that exists in this run AND every dependency goal already VERIFIED. Without
// evidence the verdict is INSUFFICIENT; with evidence but a failed dependency it is
// FAILED. The model cannot mark a goal VERIFIED without a real evidence citation.
func NewProveGoal(s *store.Store) (tools.ToolDescriptor, tools.ToolHandler) {
	return WriteTool(WriteSpec{
		ID: ProveGoalToolID,
		Description: "Verify ONE goal against real evidence and, when every required goal is verified, " +
			"finish the run. goal_id is the number set_goals returned. evidence_id must name a fact or " +
			"finding that exists in this run (node_detail shows it). Returns " +
			"verified|insufficient|failed plus whether the whole task is now complete.",
		Schema: json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{
				"goal_id":{"type":"integer","minimum":1},
				"evidence_id":{"type":"integer","minimum":1},
				"reason":{"type":"string","maxLength":2000}
			},
			"required":["goal_id"]
		}`),
		Store: s,
		Handler: func(ctx context.Context, tx store.Tx, runID string, args json.RawMessage) (tools.ToolResult, error) {
			var in struct {
				GoalID     int64  `json:"goal_id"`
				EvidenceID int64  `json:"evidence_id"`
				Reason     string `json:"reason"`
			}
			if err := json.Unmarshal(args, &in); err != nil {
				return tools.ToolResult{}, fmt.Errorf("prove_goal: %w", err)
			}

			var goalID, goalKey, goalStatus string
			var deps []string
			err := tx.QueryRow(ctx, `
				select id, goal_key, status, depends_on from goals where run_id = $1 and seq = $2`,
				runID, in.GoalID).Scan(&goalID, &goalKey, &goalStatus, &deps)
			if err != nil {
				// A wrong id is a BOOKKEEPING slip, not a reason to fail the proof.
				//
				// Models re-read their own transcript and cite a position ("goal 1") instead of
				// the returned seq. When the run has exactly ONE open goal there is no
				// ambiguity about which goal the proof is about, so it is used — the evidence
				// still has to satisfy every check below, so this cannot manufacture a verdict.
				// Measured on run-a4ef7e072218e63f: "goal 1 not found in this run", thrown away
				// while the flag was already captured.
				if resolved, rerr := singleOpenGoal(ctx, tx, runID); rerr == nil && resolved > 0 {
					if qerr := tx.QueryRow(ctx, `
						select id, goal_key, status, depends_on from goals where run_id = $1 and seq = $2`,
						runID, resolved).Scan(&goalID, &goalKey, &goalStatus, &deps); qerr == nil {
						in.GoalID = resolved
						err = nil
					}
				}
			}
			if err != nil {
				return tools.ToolResult{}, fmt.Errorf("prove_goal: goal %d not found in this run: %w", in.GoalID, err)
			}

			// A VERIFIED goal cannot be un-verified by a later bad citation.
			//
			// The verdict is monotonic on purpose: once real evidence in THIS run proved the
			// goal, a subsequent call that cites a missing or foreign node is a bad CALL, not
			// new information about the goal. Downgrading it discarded real proof — measured
			// on run-03f360e2909a4fa8, where goal 70 was verified twice (evidence node 89,
			// the fact carrying the captured flag), then a third call cited a node from
			// another run and the goal was reset to INSUFFICIENT. The run ended PARTIAL with
			// the flag in hand.
			if goalStatus == "VERIFIED" {
				var openRequired int
				if err := tx.QueryRow(ctx, `
					select count(*) from goals where run_id = $1 and required and status <> 'VERIFIED'`,
					runID).Scan(&openRequired); err != nil {
					return tools.ToolResult{}, fmt.Errorf("prove_goal: completion check: %w", err)
				}
				return jsonResult(map[string]any{
					"goal_id": in.GoalID, "goal_key": goalKey,
					"verdict": "verified", "already_verified": true,
					"goals_remaining": openRequired, "task_complete": openRequired == 0,
					"reason": "goal was already verified by earlier evidence; this call changed nothing",
				})
			}

			// NO evidence_id -> the PLATFORM looks for the proof.
			//
			// Citing a node by its sequence number is a bookkeeping step the model gets wrong:
			// it re-reads its own transcript and passes a position ("goal 1"), or an id from an
			// earlier round. run-a4ef7e072218e63f failed with "goal 1 not found in this run"
			// while the flag was already captured.
			//
			// The reference design does not ask the model for an id at all: the planner reads
			// the graph and the platform checks whether an observed fact or finding in THIS RUN
			// actually contains the deliverable. So when evidence_id is absent, that check is
			// performed here. The model still cannot assert success — it can only point at a
			// goal, and the rows decide.
			if in.EvidenceID == 0 {
				autoID, autoWhy := findProofForGoal(ctx, tx, runID)
				if autoID == 0 {
					_, _ = tx.Exec(ctx, `update goals set status = 'INSUFFICIENT', updated_at = now() where id = $1`, goalID)
					return jsonResult(map[string]any{
						"goal_id": in.GoalID, "goal_key": goalKey,
						"verdict": "insufficient",
						"reason":  "no evidence cited, and no observed fact or finding in this run contains the deliverable (" + autoWhy + ")",
					})
				}
				in.EvidenceID = autoID
			}

			// The cited node must exist in THIS run. Evidence may be a fact or a finding
			// node (the workflow cites node_detail ids), so resolve through the graph.
			var nodeRun, evidenceNodeID string
			if err := tx.QueryRow(ctx, `
				select run_id, id from exploration_nodes where seq = $1`, in.EvidenceID).Scan(&nodeRun, &evidenceNodeID); err != nil {
				_, _ = tx.Exec(ctx, `update goals set status = 'INSUFFICIENT', updated_at = now() where id = $1`, goalID)
				return jsonResult(map[string]any{
					"goal_id": in.GoalID, "goal_key": goalKey,
					"verdict": "insufficient", "reason": "cited node does not exist",
				})
			}
			if nodeRun != runID {
				_, _ = tx.Exec(ctx, `update goals set status = 'INSUFFICIENT', updated_at = now() where id = $1`, goalID)
				return jsonResult(map[string]any{
					"goal_id": in.GoalID, "goal_key": goalKey,
					"verdict": "insufficient", "reason": "cited node belongs to another run",
				})
			}

			// Every dependency must already be VERIFIED.
			for _, dep := range deps {
				var depStatus string
				if err := tx.QueryRow(ctx, `select status from goals where run_id = $1 and goal_key = $2`,
					runID, dep).Scan(&depStatus); err != nil {
					return jsonResult(map[string]any{
						"goal_id": in.GoalID, "goal_key": goalKey,
						"verdict": "failed", "reason": "dependency " + dep + " not found",
					})
				}
				if depStatus != "VERIFIED" {
					_, _ = tx.Exec(ctx, `update goals set status = 'FAILED', updated_at = now() where id = $1`, goalID)
					return jsonResult(map[string]any{
						"goal_id": in.GoalID, "goal_key": goalKey,
						"verdict": "failed", "reason": "dependency " + dep + " is " + depStatus,
					})
				}
			}

			if _, err := tx.Exec(ctx, `
				update goals set status = 'VERIFIED', verified_evidence = $2, updated_at = now() where id = $1`,
				goalID, fmt.Sprint(in.EvidenceID)); err != nil {
				return tools.ToolResult{}, fmt.Errorf("prove_goal: %w", err)
			}

			// Record WHY, not only THAT.
			//
			// goals.status says "verified"; without this edge an operator auditing a finished
			// run cannot ask which observation proved it. The reference design writes the link
			// explicitly (src=evidence fact/finding, dst=goal, rel='proves'), so the graph
			// answers the question on its own.
			//
			// Idempotent on (src, dst, relation): re-proving the same goal with the same
			// evidence is a no-op, while a second, different proof is recorded as an
			// additional edge (both are true).
			// The edge destination must be an exploration NODE, not the goals row id.
			//
			// exploration_edges has a composite FK (dst_id, run_id) -> exploration_nodes.
			// Writing goals.id here was rejected by the database on EVERY call, so the audit
			// edge never existed. The goal's node is created by set_goals; ensure it again
			// here so a goal that predates the node (or was created by a path that skipped it)
			// still gets a real edge instead of a swallowed error.
			var edgeErr error
			goalNode := goalNodeID(runID, goalID)
			var nodeExists bool
			if qerr := tx.QueryRow(ctx,
				`select exists(select 1 from exploration_nodes where id = $1 and run_id = $2)`,
				goalNode, runID).Scan(&nodeExists); qerr != nil || !nodeExists {
				// Rebuild it from the goal row: the node is a projection of the goal, so it
				// can always be re-derived without inventing information.
				//
				// Inside a SAVEPOINT, because a failed statement would otherwise poison the
				// whole transaction (SQLSTATE 25P02) and the proof — which has already been
				// decided — could no longer be written. The edge is audit data; it must not
				// be able to take the verdict down with it.
				if _, serr := tx.Exec(ctx, `savepoint goal_node`); serr == nil {
					var label, projectID string
					qerr := tx.QueryRow(ctx, `
						select description, project_id from goals g
						  join runs r on r.id = g.run_id
						 where g.run_id = $1 and g.id = $2`, runID, goalID).Scan(&label, &projectID)
					if qerr == nil && projectID != "" {
						if nerr := ensureGoalNodeTx(ctx, tx, runID, projectID, goalID, goalKey, label, 0); nerr != nil {
							_, _ = tx.Exec(ctx, `rollback to savepoint goal_node`)
							edgeErr = nerr
						}
					}
					_, _ = tx.Exec(ctx, `release savepoint goal_node`)
				}
			}
			edgeID := hashID("edge-proves-", runID, evidenceNodeID, goalNode)
			if _, err := tx.Exec(ctx, `
				insert into exploration_edges (id, run_id, src_id, dst_id, relation, properties)
				values ($1, $2, $3, $4, 'proves', $5::jsonb)
				on conflict (id) do nothing`,
				edgeID, runID, evidenceNodeID, goalNode,
				`{"why":"evidence proves goal"}`); err != nil {
				// The edge is AUDIT data: failing to write it must not fail the proof, which
				// already landed. It is surfaced in the RESULT so the caller can see the gap.
				edgeErr = err
			}

			// Completion is DATA, not prose: every required goal must be VERIFIED. This is
			// what "达到目标则停" means — the run ends because the rows say so, not because the
			// model claimed success.
			var openRequired int
			if err := tx.QueryRow(ctx, `
				select count(*) from goals where run_id = $1 and required and status <> 'VERIFIED'`,
				runID).Scan(&openRequired); err != nil {
				return tools.ToolResult{}, fmt.Errorf("prove_goal: completion check: %w", err)
			}

			out := map[string]any{
				"goal_id": in.GoalID, "goal_key": goalKey,
				"verdict": "verified", "evidence_id": in.EvidenceID,
				"task_complete": openRequired == 0,
			}
			if openRequired > 0 {
				out["goals_remaining"] = openRequired
			}
			if edgeErr != nil {
				// The proof landed but the audit edge did not. Say so rather than hiding it:
				// a missing proves edge is exactly the gap this change exists to close.
				out["proves_edge_error"] = edgeErr.Error()
			}
			return jsonResult(out)
		},
	})
}

// NewGoalMet returns goal_met: the high-weight global completion check.
//
// It is a READ tool: it inspects goal verification, task completion and evidence,
// and reports whether the run may be declared complete. It does NOT itself change
// the run's terminal status. Visibility is gated by the goal_met_opt_in binding
// flag — it is bound to no agent by default.
func NewGoalMet(s *store.Store) (tools.ToolDescriptor, tools.ToolHandler) {
	return ReadTool(ReadSpec{
		ID:          GoalMetToolID,
		Description: "Check whether the run's required goals are all VERIFIED with real evidence and no required task is unfinished. Returns met=true/false with the blocking reasons. Read-only: it reports, it does not change run status.",
		Schema: json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{}
		}`),
		Handler: func(ctx context.Context, runID string, args json.RawMessage) (tools.ToolResult, error) {
			// Required goals and their statuses.
			rows, err := s.Pool().Query(ctx, `
				select goal_key, status from goals where run_id = $1 and required = true order by goal_key`, runID)
			if err != nil {
				return tools.ToolResult{}, fmt.Errorf("goal_met: %w", err)
			}
			var unmet []string
			var total int
			for rows.Next() {
				var key, status string
				if err := rows.Scan(&key, &status); err != nil {
					rows.Close()
					return tools.ToolResult{}, fmt.Errorf("goal_met: scan: %w", err)
				}
				total++
				if status != "VERIFIED" {
					unmet = append(unmet, key+"="+status)
				}
			}
			rows.Close()
			// Unfinished required tasks.
			var unfinished int
			if err := s.Pool().QueryRow(ctx, `
				select count(*) from tasks where run_id = $1 and status in ('PENDING','RUNNING')`, runID).Scan(&unfinished); err != nil {
				return tools.ToolResult{}, fmt.Errorf("goal_met: tasks: %w", err)
			}
			sort.Strings(unmet)
			met := total > 0 && len(unmet) == 0 && unfinished == 0
			reasons := []string{}
			if total == 0 {
				reasons = append(reasons, "no required goals defined")
			}
			for _, u := range unmet {
				reasons = append(reasons, "goal not verified: "+u)
			}
			if unfinished > 0 {
				reasons = append(reasons, fmt.Sprintf("%d task(s) unfinished", unfinished))
			}
			return jsonResult(map[string]any{
				"met": met, "required_goals": total, "unverified": unmet,
				"unfinished_tasks": unfinished, "reasons": reasons,
			})
		},
	})
}

// findEquivalentGoal looks for an existing goal in this run that means the same thing.
//
// Two tests, both mechanical:
//
//  1. the normalized keys are equal (the synonym table folded the common verbs);
//  2. the CORE of the two goals is the same.
//
// Containment alone does not work: "拿到-x-flag" is not a substring of
// "拿到-x-真实-flag-并以可验证-flag-字符串形式提交" because the extra wording sits in the
// middle. What the two actually share is the deliverable — the same target and the same
// object — so that is what is compared: the URL/host tokens plus the noun tokens, with the
// filler ("真实", "可验证", "字符串", "形式", "提交") dropped.
//
// This is still a fact about the strings, not a model judgement, so two genuinely different
// objectives ("get the flag" vs "patch the bug") keep different cores and are never merged.
func findEquivalentGoal(ctx context.Context, tx store.Tx, runID, key string) (string, int64, bool) {
	rows, err := tx.Query(ctx, `select goal_key, seq from goals where run_id = $1`, runID)
	if err != nil {
		return "", 0, false
	}
	defer rows.Close()
	wantCore := goalCore(key)
	for rows.Next() {
		var k string
		var seq int64
		if rows.Scan(&k, &seq) != nil {
			continue
		}
		if k == key {
			return k, seq, true
		}
		if wantCore != "" && goalCore(k) == wantCore {
			return k, seq, true
		}
		// A goal stated WITHOUT naming the target is the same deliverable as one that names it.
		//
		// "获取该目标上的 flag" carries no host, so its core is just the deliverable noun, while
		// "拿到 http://h:11403/ 的 flag" carries the host too. They are the same goal said twice
		// — measured on run-12c7aefe3beccc82, where the MainAgent wrote the pronoun form before
		// the target was parsed, producing two REQUIRED goals, one proven, the run PARTIAL.
		//
		// The rule is narrow: merge only when one core is a SUBSET of the other AND the shared
		// part is non-trivial. Two goals that differ by a real noun ("flag" vs "SQL 注入") keep
		// different cores and stay separate.
		if coresOverlap(wantCore, goalCore(k)) {
			return k, seq, true
		}
	}
	return "", 0, false
}

// goalFiller are the words a model adds when it restates a goal with more ceremony. They
// carry no deliverable information, so they are dropped before comparing.
var goalFiller = strings.NewReplacer(
	"真实", "", "实际", "", "真正", "",
	"可验证", "", "验证", "", "确认", "",
	"字符串", "", "形式", "", "提交", "", "获取到", "",
	"并且", "", "以及", "", "然后", "", "并以", "", "并", "", "以", "",
	"用", "", "把", "", "将", "", "要", "", "需要", "",
	// Ceremonial additions around the deliverable itself: a model restating a goal adds
	// these without changing what is being asked for.
	"其内容", "", "内容", "", "的值", "", "值", "",
	"完整", "", "全部", "", "所有", "",
	"结果", "", "答案", "", "证据", "",
	"告诉", "", "报告", "", "输出", "", "回显", "", "显示", "",
)

// goalPronouns are the words a model uses to REFER to a target instead of naming it.
//
// "获取该目标上的 flag" and "拿到 http://h:11403/ 的 flag" are the same goal stated twice, once
// with a pronoun. Dropping the pronoun leaves the deliverable noun, which is what decides
// equivalence.
var goalPronouns = strings.NewReplacer(
	"该目标", "", "这个目标", "", "此目标", "", "上述目标", "",
	"授权目标", "", "目标任务", "", "目标站点", "", "目标主机", "",
	"该站点", "", "该主机", "", "该地址", "", "该服务", "", "该域名", "",
)

// goalCore reduces a normalized goal key to the tokens that identify the deliverable: the
// host/URL and the remaining content words.
//
// Tokens shorter than two runes are dropped so punctuation and stray characters cannot make
// two different goals look alike.
func goalCore(key string) string {
	k := goalPronouns.Replace(key)
	k = goalFiller.Replace(k)
	parts := strings.FieldsFunc(k, func(r rune) bool {
		return r == '-' || r == ' ' || r == '/' || r == '，' || r == '。' || r == '、'
	})
	seen := map[string]bool{}
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if len([]rune(p)) < 2 || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	sort.Strings(out)
	return strings.Join(out, "|")
}

// singleOpenGoal returns the seq of the run's only non-VERIFIED goal, or 0.
//
// It exists so a mis-cited goal id does not discard a valid proof. The caller only uses it
// when the id it was given does not exist AND there is exactly one open goal, so the
// resolution is unambiguous; every evidence check still runs afterwards.
func singleOpenGoal(ctx context.Context, tx store.Tx, runID string) (int64, error) {
	rows, err := tx.Query(ctx, `
		select seq from goals where run_id = $1 and status <> 'VERIFIED'`, runID)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var found []int64
	for rows.Next() {
		var seq int64
		if rows.Scan(&seq) == nil {
			found = append(found, seq)
		}
	}
	if len(found) != 1 {
		return 0, nil
	}
	return found[0], nil
}

// coresOverlap reports whether two goal cores describe the same deliverable.
//
// True when one token set is a subset of the other and the shared part has at least two
// tokens. The subset direction is what lets a pronoun-only statement ("该目标 flag" →
// "flag|拿到") merge with a target-naming one ("160.0.0.1:1|flag|http:|拿到"), while a goal
// about a different object keeps a token the other does not have and stays separate.
func coresOverlap(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	as := strings.Split(a, "|")
	bs := strings.Split(b, "|")
	in := func(set []string, tok string) bool {
		for _, v := range set {
			if v == tok {
				return true
			}
		}
		return false
	}
	shared := 0
	for _, t := range as {
		if in(bs, t) {
			shared++
		}
	}
	if shared < 2 {
		return false
	}
	// One side must be fully contained in the other.
	small, large := as, bs
	if len(bs) < len(as) {
		small, large = bs, as
	}
	for _, t := range small {
		if !in(large, t) {
			return false
		}
	}
	return true
}

// deliverableRe matches the shape of a captured deliverable: a short prefix, braces, and a
// body long enough not to be a placeholder.
//
// It is deliberately generic rather than per-CTF: "flag{...}", "CTF2{...}", "HTB{...}" and
// the uuid-style bodies all match, while the placeholder a source listing shows
// ("flag{****}") does not, because its body is under the minimum length.
var deliverableRe = regexp.MustCompile(`[A-Za-z0-9_]{2,}\{[^}\s]{8,}\}`)

// placeholderRe matches the masked form that appears in leaked SOURCE rather than in a
// response: flag{****}, flag{...}, CTF{x}.
var placeholderRe = regexp.MustCompile(`\{[\*\.x]{1,8}\}`)

// findProofForGoal looks for an observed node in this run that carries a real deliverable.
//
// It returns the node's seq (0 when nothing qualifies) and a short explanation for the
// verdict. Only facts and findings count, and only when their text contains a deliverable
// shape that is NOT a masked placeholder — so a worker citing the source listing it read
// cannot be mistaken for one that captured the flag.
func findProofForGoal(ctx context.Context, tx store.Tx, runID string) (int64, string) {
	rows, err := tx.Query(ctx, `
		select seq, kind, coalesce(label,''), coalesce(properties::text,'')
		  from exploration_nodes
		 where run_id = $1 and kind in ('fact','finding')
		 order by seq desc`, runID)
	if err != nil {
		return 0, "could not read the exploration graph"
	}
	defer rows.Close()
	for rows.Next() {
		var seq int64
		var kind, label, props string
		if rows.Scan(&seq, &kind, &label, &props) != nil {
			continue
		}
		text := label + " " + props
		if !deliverableRe.MatchString(text) {
			continue
		}
		// A masked placeholder in the text does not disqualify the node (a fact often quotes
		// the source AND the capture); what matters is that a REAL value also appears.
		if isOnlyPlaceholder(text) {
			continue
		}
		return seq, "auto-cited observed " + kind
	}
	return 0, "no observed fact or finding contains a deliverable value"
}

// isOnlyPlaceholder reports whether every deliverable-shaped token in text is masked.
func isOnlyPlaceholder(text string) bool {
	real := 0
	for _, m := range deliverableRe.FindAllString(text, -1) {
		if !placeholderRe.MatchString(m) {
			real++
		}
	}
	return real == 0
}
