package main

// Test-only journal recorder for the E2E harness.
//
// ## Why this exists
//
// Some UI states cannot be produced by the fake provider: a DENIED tool call, a FAILED
// worker, a finding with evidence. A browser test for those states must still assert on
// REAL journal rows, so the harness needs a way to append a row with the exact payload the
// production producer writes.
//
// ## Why it cannot reach production
//
// The route is registered only when `AGENTX_E2E_FIXTURES=1` AND `APP_ENV != prod`. Both
// conditions are required: the flag alone would let a misconfigured container expose it.
// When absent the path simply does not exist (404), and no handler is compiled into the
// serving mux. This is a test seam, not an API.

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"

	"github.com/Yvf3s/agentx/internal/engine"
	"github.com/Yvf3s/agentx/internal/store"
)

// e2eFixturesEnabled reports whether the test-only routes may be mounted.
func e2eFixturesEnabled(getenv func(string) string) bool {
	if getenv("AGENTX_E2E_FIXTURES") != "1" {
		return false
	}
	// The prod guard is explicit: a test seam must never be reachable in production even if
	// someone sets the flag by mistake.
	return strings.ToLower(strings.TrimSpace(getenv("APP_ENV"))) != "prod"
}

// e2eAppendHandler journals one row for a run.
//
// It validates the kind against the closed vocabulary the engine defines, so a test cannot
// invent an event type the runtime does not know — the point of the fixture is to reproduce
// REAL rows, not arbitrary ones.
func e2eAppendHandler(s *store.Store) http.HandlerFunc {
	allowed := map[string]bool{
		string(engine.KindRunCreated):      true,
		string(engine.KindRunStarted):      true,
		string(engine.KindRunFinished):     true,
		string(engine.KindModelTurn):       true,
		string(engine.KindToolCall):        true,
		string(engine.KindToolResult):      true,
		string(engine.KindBudgetSpend):     true,
		string(engine.KindIntentConfirmed): true,
		string(engine.KindPlannerDecision): true,
		string(engine.KindWorkerReport):    true,
		string(engine.KindWorkerBudget):    true,
		string(engine.KindOperatorMessage): true,
		string(engine.KindStepAgent):       true,
	}

	return func(w http.ResponseWriter, r *http.Request) {
		runID := r.PathValue("id")
		var body struct {
			Kind    string          `json:"kind"`
			Payload json.RawMessage `json:"payload"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		if !allowed[body.Kind] {
			http.Error(w, "kind is not in the engine vocabulary: "+body.Kind, http.StatusBadRequest)
			return
		}
		repo := engine.NewRepository(s)
		seq, err := repo.AppendEvent(context.Background(), runID, engine.EventKind(body.Kind), body.Payload, engine.Counters{})
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]int{"seq": seq})
	}
}

// e2eHandlerIfEnabled returns the test-only recorder, or nil.
//
// serve() passes a non-nil value into api.Deps, which mounts it inside the /api/v1 mux
// behind requireSession. Registering it on the root mux earlier left it UNAUTHENTICATED:
// any local process could append journal rows whenever the flag was on. A seam that writes
// must authenticate exactly like every other writer.
func e2eHandlerIfEnabled(s *store.Store) http.HandlerFunc {
	if !e2eFixturesEnabled(os.Getenv) {
		return nil
	}
	return e2eAppendHandler(s)
}

// e2eMount is kept for the guard tests; it never mounts without a guard.
//
// guard is the API's own session middleware, passed in by serve(). It is REQUIRED: an
// earlier version registered this handler directly on the root mux, so it ran with no
// authentication at all — while the enabled build is a test build, "no session required"
// is still the wrong shape for a route that writes to the journal. The seam is now exactly
// as authenticated as every other mutating endpoint.
func e2eMount(mux *http.ServeMux, s *store.Store, guard func(http.Handler) http.Handler) bool {
	if !e2eFixturesEnabled(os.Getenv) {
		return false
	}
	if guard == nil {
		// Refuse to mount an unauthenticated writer.
		return false
	}
	mux.Handle("POST /api/v1/_e2e/runs/{id}/events", guard(http.HandlerFunc(e2eAppendHandler(s))))
	return true
}
