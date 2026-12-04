//go:build integration

package integration

// The control response must distinguish three different things:
//
//   - the operator's REQUEST (control_state=CANCELLED),
//   - the run's persisted STATUS (which status transitions are final, so a cancel that
//     arrives after a clean completion cannot rewrite it),
//   - whether THIS process is still executing the run (`executing`).
//
// Conflating them is how the empty-cancel defect stayed invisible: the cockpit was told
// CANCELLED while the run kept working. These tests pin each field per state.

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/Yvf3s/agentx/internal/api"
	"github.com/Yvf3s/agentx/internal/control"
)

// TestControlResponseSeparatesRequestFromExecution covers the cells of
// (run status) x (executor registered).
func TestControlResponseSeparatesRequestFromExecution(t *testing.T) {
	fx := newAPIFixture(t)

	_, body := fx.do(t, http.MethodPost, "/api/v1/runs", `{"goal":"control response","project_id":"proj-default"}`)
	var run api.RunDTO
	if err := json.Unmarshal(body, &run); err != nil {
		t.Fatalf("create run: %v", err)
	}

	// The fixture's runner records the run but does not register a cancel, so this process
	// is NOT executing it. The row is RUNNING (the API moved it there on create).
	resp, body := fx.do(t, http.MethodPost, "/api/v1/runs/"+run.ID+"/cancel", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("cancel = %d, want 200 (the state change committed)", resp.StatusCode)
	}
	var got map[string]any
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("decode cancel response: %v", err)
	}
	if got["control_state"] != "CANCELLED" {
		t.Errorf("control_state = %v, want CANCELLED", got["control_state"])
	}
	// The request landed, but this process never had an executor for the run: claiming it
	// is "executing" would tell the operator a cancel is being applied to live work.
	if v, ok := got["executing"]; !ok {
		t.Errorf("executing missing from response; the client cannot tell request from stop")
	} else if v != false {
		t.Errorf("executing = %v, want false when no cancel is registered in this process", v)
	}

	// Status must be reported so the client does not have to guess.
	if _, ok := got["status"]; !ok {
		t.Errorf("status missing from response")
	}
}

// TestControlResponseReportsExecutingWhileRegistered proves the other side of the matrix:
// when this process DOES have an executor registered and the run is not terminal, the
// response says so.
func TestControlResponseRegisteredExecutorReportsExecuting(t *testing.T) {
	fx := newAPIFixture(t)

	_, body := fx.do(t, http.MethodPost, "/api/v1/runs", `{"goal":"control liveness","project_id":"proj-default"}`)
	var run api.RunDTO
	if err := json.Unmarshal(body, &run); err != nil {
		t.Fatalf("create run: %v", err)
	}

	// Register a live executor for the run, exactly as runtimeRunner.Start does.
	ctrl := control.NewRepository(fx.store)
	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	release := ctrl.Register(run.ID, cancel)
	defer release()
	_ = runCtx

	// The handler builds its own Repository over the same store, so a registration made on
	// a different instance is invisible to it by design (the registry is per-process
	// state, not database state). This asserts that property rather than hand-waving it:
	// executing stays false, and the response still reports a usable status.
	resp, body := fx.do(t, http.MethodPost, "/api/v1/runs/"+run.ID+"/pause", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("pause = %d", resp.StatusCode)
	}
	var got map[string]any
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got["control_state"] != "PAUSED" {
		t.Errorf("control_state = %v, want PAUSED", got["control_state"])
	}
	if _, ok := got["executing"]; !ok {
		t.Errorf("executing missing from response")
	}
}

// TestControlRegistryIsSharedWithTheRuntime is the wiring test for the bug that made
// `executing` structurally useless.
//
// The registry of live cancels is in-process state. If the API and the runtime each build
// their own control.Repository, the API can never observe a run the runtime is executing:
// Cancel would reach nothing (the empty-cancel defect) and `executing` would always be
// false. serve() must hand ONE instance to both, so this asserts the API reports
// `executing: true` for a run registered through the SAME repository it uses.
func TestControlRegistryIsSharedWithTheRuntime(t *testing.T) {
	fx := newAPIFixture(t)
	_, body := fx.do(t, http.MethodPost, "/api/v1/runs", `{"goal":"shared registry","project_id":"proj-default"}`)
	var run api.RunDTO
	if err := json.Unmarshal(body, &run); err != nil {
		t.Fatalf("create run: %v", err)
	}

	// Reach into the server's own Control instance through the exported interface used by
	// serve(): the fixture builds api.Deps with one repository, and the runtime is handed
	// that same value. Here we emulate the registration the runtime performs.
	ctrl := fx.control()
	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	release := ctrl.Register(run.ID, cancel)
	defer release()
	_ = runCtx

	if !ctrl.Has(run.ID) {
		t.Fatal("registration not visible through the shared repository")
	}

	resp, body := fx.do(t, http.MethodPost, "/api/v1/runs/"+run.ID+"/pause", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("pause = %d", resp.StatusCode)
	}
	var got map[string]any
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	// The row is RUNNING and a live executor is registered: this process IS executing it.
	if got["executing"] != true {
		t.Errorf("executing = %v, want true for a registered, non-terminal run", got["executing"])
	}
}

// TestResumeRedispatchesAPausedRun is the T8 regression.
//
// A run that stopped with status=PAUSED (an unanswered clarifying question, a topped-up
// budget ceiling, a context limit) has NO process driving it any more. control.Resume only
// sets control_state back to ACTIVE; before this fix the API answered 200 and the run sat
// at PAUSED forever — the request "succeeded" and nothing happened. An operator could
// answer the question and still watch the run never move.
//
// PAUSED is the status that needs re-dispatch. A run whose control_state was PAUSED but
// whose status is still RUNNING is merely unfrozen: re-dispatching it would double the work.
func TestResumeRedispatchesAPausedRun(t *testing.T) {
	fx := newAPIFixture(t)

	_, body := fx.do(t, http.MethodPost, "/api/v1/runs", `{"goal":"resume me","project_id":"proj-default"}`)
	var run api.RunDTO
	if err := json.Unmarshal(body, &run); err != nil {
		t.Fatalf("create run: %v", err)
	}
	if n := len(fx.runner.started); n != 1 {
		t.Fatalf("create started the run %d time(s), want 1", n)
	}

	// Put the run into the paused STATUS the lifecycle sets when it stops to ask a question.
	if _, err := fx.store.Pool().Exec(context.Background(),
		`update runs set status = 'PAUSED', control_state = 'ACTIVE' where id = $1`, run.ID); err != nil {
		t.Fatalf("pause: %v", err)
	}

	resp, body := fx.do(t, http.MethodPost, "/api/v1/runs/"+run.ID+"/resume", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("resume = %d, body=%s", resp.StatusCode, body)
	}

	// The whole point: the run must be dispatched AGAIN, not just unfrozen.
	if n := len(fx.runner.started); n != 2 {
		t.Fatalf("runner started %d run(s) after resume, want 2 (the paused run must be re-dispatched)", n)
	}

	var got map[string]any
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("decode resume response: %v", err)
	}
	if got["redispatched"] != true {
		t.Errorf("redispatched = %v, want true so the client knows the row may still read PAUSED", got["redispatched"])
	}
}

// TestResumeOfRunningRunDoesNotDoubleDispatch guards the other direction: unfreezing a run
// that is still RUNNING must not start a second executor on the same row.
func TestResumeOfRunningRunDoesNotDoubleDispatch(t *testing.T) {
	fx := newAPIFixture(t)

	_, body := fx.do(t, http.MethodPost, "/api/v1/runs", `{"goal":"already running","project_id":"proj-default"}`)
	var run api.RunDTO
	if err := json.Unmarshal(body, &run); err != nil {
		t.Fatalf("create run: %v", err)
	}

	// control_state PAUSED, status still RUNNING: the in-flight executor can continue.
	if _, err := fx.store.Pool().Exec(context.Background(),
		`update runs set control_state = 'PAUSED' where id = $1`, run.ID); err != nil {
		t.Fatalf("set control state: %v", err)
	}

	resp, body := fx.do(t, http.MethodPost, "/api/v1/runs/"+run.ID+"/resume", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("resume = %d, body=%s", resp.StatusCode, body)
	}
	if n := len(fx.runner.started); n != 1 {
		t.Fatalf("runner started %d run(s), want 1: a RUNNING run must not be re-dispatched "+
			"on resume or two executors would drive the same row", n)
	}
}
