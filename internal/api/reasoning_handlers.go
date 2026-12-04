package api

// Per-agent reasoning endpoints (T9 WebUI completion).
//
// WHAT WAS MISSING
// ----------------
// The cockpit could show a run's execution TRACE (tool calls in per-agent lanes) and the
// planner's periodic assessments, but not what an agent actually REASONED at each step. The
// steps were journaled all along as step.agent events with objective / hypothesis / decision /
// summary — they were simply never exposed as their own view, so an operator had to read the
// raw event stream and filter by hand.
//
// These handlers assemble that view SERVER-side. The client never infers which agent a step
// belongs to, and never has to parse an envelope.

import (
	"encoding/json"
	"net/http"
	"sort"
	"strings"
)

// AgentStepDTO is one journaled step of one agent.
type AgentStepDTO struct {
	Seq        int64    `json:"seq"`
	Round      int      `json:"round,omitempty"`
	Agent      string   `json:"agent"`
	TaskKey    string   `json:"task_key,omitempty"`
	Phase      string   `json:"phase,omitempty"`
	Objective  string   `json:"objective,omitempty"`
	Hypothesis string   `json:"hypothesis,omitempty"`
	Decision   string   `json:"decision,omitempty"`
	Summary    string   `json:"summary,omitempty"`
	NextAction []string `json:"next_action,omitempty"`
	At         string   `json:"at"`
}

// AgentReasoningDTO is one agent's whole reasoning chain in a run.
type AgentReasoningDTO struct {
	Agent string `json:"agent"`
	// Steps are in journal order — the order the agent actually thought.
	Steps []AgentStepDTO `json:"steps"`
	// ModelTurns is how many provider calls this agent made, which is the honest measure of
	// how much reasoning happened (a step can span several turns).
	ModelTurns int `json:"model_turns"`
	// ToolCalls is how many tool dispatches this agent made.
	ToolCalls int `json:"tool_calls"`
}

// handleGetReasoning returns every agent's reasoning chain for one run.
//
// It reads the SAME journal the trace does, filtered to step.agent and model.turn, so the two
// views can never disagree about what happened.
func (s *Server) handleGetReasoning(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("id")
	if _, err := s.getRun(r.Context(), runID); err != nil {
		writeError(w, r, CodeNotFound, "run not found")
		return
	}

	rows, err := s.deps.Store.Pool().Query(r.Context(), `
		select seq, kind, payload, created_at
		  from run_events
		 where run_id = $1 and kind in ('step.agent','model.turn','tool.call')
		 order by seq`, runID)
	if err != nil {
		writeError(w, r, CodeInternal, "cannot read run events")
		return
	}
	defer rows.Close()

	byAgent := map[string]*AgentReasoningDTO{}
	order := make([]string, 0, 3)
	touch := func(agent string) *AgentReasoningDTO {
		if a, ok := byAgent[agent]; ok {
			return a
		}
		a := &AgentReasoningDTO{Agent: agent, Steps: []AgentStepDTO{}}
		byAgent[agent] = a
		order = append(order, agent)
		return a
	}

	for rows.Next() {
		var seq int64
		var kind string
		var payload json.RawMessage
		var at any
		if err := rows.Scan(&seq, &kind, &payload, &at); err != nil {
			continue
		}
		var p map[string]any
		if json.Unmarshal(payload, &p) != nil {
			continue
		}
		agent := str(p["agent"])
		if agent == "" {
			// model.turn and tool.call carry the role under different keys across producers.
			agent = str(p["role"])
		}
		if agent == "" {
			agent = str(p["party"])
		}
		if agent == "" {
			continue
		}
		a := touch(agent)

		switch kind {
		case "model.turn":
			a.ModelTurns++
		case "tool.call":
			a.ToolCalls++
		case "step.agent":
			a.Steps = append(a.Steps, AgentStepDTO{
				Seq:        seq,
				Round:      intOf(p["round"]),
				Agent:      agent,
				TaskKey:    str(p["task_key"]),
				Phase:      str(p["phase"]),
				Objective:  str(p["objective"]),
				Hypothesis: str(p["hypothesis"]),
				Decision:   str(p["decision"]),
				Summary:    str(p["summary"]),
				NextAction: strSlice(p["next_action"]),
				At:         str(at),
			})
		}
	}

	out := make([]AgentReasoningDTO, 0, len(order))
	// Stable, meaningful order: main → planner → workers.
	rank := map[string]int{"main": 0, "planner": 1, "worker": 2}
	sort.SliceStable(order, func(i, j int) bool {
		ri, rj := rank[order[i]], rank[order[j]]
		if ri != rj {
			return ri < rj
		}
		return order[i] < order[j]
	})
	for _, name := range order {
		out = append(out, *byAgent[name])
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"agents": out})
}

// SituationDTO is the planner's current situational awareness: what it has established, what
// is still open, and what it decided last.
//
// It is assembled from records the platform owns — the exploration graph, the candidate
// ledger, the goal rows and the planner's own decisions — never from a model's prose. That is
// what makes it a situation report rather than a summary.
type SituationDTO struct {
	// Facts are the confirmed observations, newest first.
	Facts []SituationNode `json:"facts"`
	// Findings are the confirmed vulnerabilities.
	Findings []SituationNode `json:"findings"`
	// Goals are the run's targets and their verified state.
	Goals []SituationGoal `json:"goals"`
	// Decisions are the planner's last N assessments, oldest first.
	Decisions []PlannerReviewDTO `json:"decisions"`
	// UntestedAssets is how many known assets have no probe yet.
	UntestedAssets int `json:"untested_assets"`
	// LastDecision is the most recent thing the planner concluded, for the headline.
	LastDecision string `json:"last_decision,omitempty"`
}

type SituationNode struct {
	Seq        int64  `json:"seq"`
	Kind       string `json:"kind"`
	Label      string `json:"label"`
	Confidence string `json:"confidence,omitempty"`
	At         string `json:"at"`
}

type SituationGoal struct {
	Seq      int64  `json:"seq"`
	Key      string `json:"key"`
	Status   string `json:"status"`
	Required bool   `json:"required"`
}

// handleGetSituation returns the planner's situational awareness for one run.
func (s *Server) handleGetSituation(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("id")
	if _, err := s.getRun(r.Context(), runID); err != nil {
		writeError(w, r, CodeNotFound, "run not found")
		return
	}
	ctx := r.Context()
	var out SituationDTO
	out.Facts = []SituationNode{}
	out.Findings = []SituationNode{}
	out.Goals = []SituationGoal{}
	out.Decisions = []PlannerReviewDTO{}

	// Graph nodes: facts and findings the planner reasons over.
	rows, err := s.deps.Store.Pool().Query(ctx, `
		select seq, kind, coalesce(label,''), coalesce(properties->>'confidence',''), created_at
		  from exploration_nodes
		 where run_id = $1 and kind in ('fact','finding')
		 order by seq desc limit 60`, runID)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var n SituationNode
			var at any
			if rows.Scan(&n.Seq, &n.Kind, &n.Label, &n.Confidence, &at) == nil {
				n.At = str(at)
				if n.Kind == "finding" {
					out.Findings = append(out.Findings, n)
				} else {
					out.Facts = append(out.Facts, n)
				}
			}
		}
	}

	// Goals.
	grows, gerr := s.deps.Store.Pool().Query(ctx, `
		select seq, goal_key, status, required from goals where run_id = $1 order by seq`, runID)
	if gerr == nil {
		defer grows.Close()
		for grows.Next() {
			var g SituationGoal
			if grows.Scan(&g.Seq, &g.Key, &g.Status, &g.Required) == nil {
				out.Goals = append(out.Goals, g)
			}
		}
	}

	// The planner's own decisions, oldest first, capped so the panel stays readable.
	drows, derr := s.deps.Store.Pool().Query(ctx, `
		select payload from run_events
		 where run_id = $1 and kind = 'planner.decision'
		 order by seq desc limit 12`, runID)
	if derr == nil {
		defer drows.Close()
		var revs []PlannerReviewDTO
		for drows.Next() {
			var payload json.RawMessage
			if drows.Scan(&payload) != nil {
				continue
			}
			var p map[string]any
			if json.Unmarshal(payload, &p) != nil {
				continue
			}
			revs = append(revs, PlannerReviewDTO{
				Round:      intOf(p["round"]),
				Action:     str(p["action"]),
				Assessment: str(p["assessment"]),
				Reason:     str(p["reason"]),
			})
		}
		// Reverse: the query read newest-first.
		for i := len(revs) - 1; i >= 0; i-- {
			out.Decisions = append(out.Decisions, revs[i])
		}
		if len(out.Decisions) > 0 {
			last := out.Decisions[len(out.Decisions)-1]
			out.LastDecision = strings.TrimSpace(last.Assessment + " " + last.Reason)
		}
	}

	// Untested assets: known assets with no tool call that touched them.
	//
	// The candidate ledger lives in process memory, not in a table, so it cannot be read from
	// here. What IS in the database is the asset list and the journal, so the gap is counted
	// as "assets this run knows about whose key never appears in a tool call". That is the
	// same question the planner asks, answered from durable rows.
	if err := s.deps.Store.Pool().QueryRow(ctx, `
		select count(*)
		  from asset_nodes a
		 where a.project_id = (select project_id from runs where id = $1)
		   and not exists (
		       select 1 from run_events e
		        where e.run_id = $1 and e.kind = 'tool.call'
		          and coalesce(e.payload->>'args_redacted','') like '%' || a.key || '%'
		   )`, runID).Scan(&out.UntestedAssets); err != nil {
		out.UntestedAssets = 0
	}

	writeJSON(w, r, http.StatusOK, out)
}

// --- small payload helpers -------------------------------------------------

func str(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case nil:
		return ""
	default:
		return ""
	}
}

func intOf(v any) int {
	if f, ok := v.(float64); ok {
		return int(f)
	}
	return 0
}

func strSlice(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, e := range arr {
		if s, ok := e.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
