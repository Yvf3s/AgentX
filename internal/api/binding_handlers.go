package api

// Agent tool-binding endpoints (T7-01-I).
//
//   GET /api/v1/agents/{agent}/tools?run=<runID>
//       Returns the agent's effective visible tool set (SDK + managed + specials)
//       for the given run (or the default scope when run is absent).
//   PUT /api/v1/agents/{agent}/tools
//       Replaces the agent's binding for a scope. Body: {scope?, tools:[...],
//       goal_met_opt_in?, interactive_shell?}. scope defaults to "default".
//
// These edit VISIBILITY only. The Guard still authorizes every call, so a binding
// can never grant execution the platform would refuse.

import (
	"encoding/json"
	"net/http"
	"sort"
	"strings"
)

type agentToolsResponse struct {
	Agent            string   `json:"agent"`
	Scope            string   `json:"scope"`
	SDK              []string `json:"sdk"`
	Managed          []string `json:"managed"`
	GoalMet          bool     `json:"goal_met"`
	InteractiveShell bool     `json:"interactive_shell"`
	Visible          []string `json:"visible"`
}

// handleGetAgentTools returns an agent's effective tool set.
func (s *Server) handleGetAgentTools(w http.ResponseWriter, r *http.Request) {
	if s.deps.Bindings == nil {
		writeError(w, r, CodeUnavailable, "tool bindings not configured")
		return
	}
	agent := strings.TrimSpace(r.PathValue("agent"))
	if agent == "" {
		writeError(w, r, CodeUnprocessable, "agent is required")
		return
	}
	runID := strings.TrimSpace(r.URL.Query().Get("run"))
	eff, err := s.deps.Bindings.Resolve(r.Context(), runID, agent)
	if err != nil {
		writeError(w, r, CodeInternal, "cannot resolve binding")
		return
	}
	vis := eff.VisibleIDs()
	visible := make([]string, 0, len(vis))
	for id := range vis {
		visible = append(visible, id)
	}
	sort.Strings(visible)
	writeJSON(w, r, http.StatusOK, agentToolsResponse{
		Agent: agent, Scope: scopeOf(runID), SDK: eff.SDK, Managed: eff.Managed,
		GoalMet: eff.GoalMet, InteractiveShell: eff.InteractiveShell, Visible: visible,
	})
}

type setAgentToolsRequest struct {
	Scope            string   `json:"scope,omitempty"`
	Tools            []string `json:"tools"`
	GoalMetOptIn     bool     `json:"goal_met_opt_in"`
	InteractiveShell bool     `json:"interactive_shell"`
}

// handleSetAgentTools replaces an agent's binding for a scope.
func (s *Server) handleSetAgentTools(w http.ResponseWriter, r *http.Request) {
	if s.deps.Bindings == nil {
		writeError(w, r, CodeUnavailable, "tool bindings not configured")
		return
	}
	agent := strings.TrimSpace(r.PathValue("agent"))
	if agent == "" {
		writeError(w, r, CodeUnprocessable, "agent is required")
		return
	}
	var req setAgentToolsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, r, CodeBadRequest, "invalid JSON body")
		return
	}
	scope := strings.TrimSpace(req.Scope)
	if scope == "" {
		scope = "default"
	}
	// A run-scoped binding must name a real run id.
	if strings.HasPrefix(scope, "run:") && len(scope) <= len("run:") {
		writeError(w, r, CodeUnprocessable, "run scope needs a run id")
		return
	}
	if err := s.deps.Bindings.SetBinding(r.Context(), scope, agent, req.Tools, req.GoalMetOptIn, req.InteractiveShell); err != nil {
		writeError(w, r, CodeInternal, "cannot save binding")
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"agent": agent, "scope": scope, "saved": true})
}

func scopeOf(runID string) string {
	if runID == "" {
		return "default"
	}
	return "run:" + runID
}
