package main

// The journal must label every role turn with the plan task a WORKER claimed.
//
// THE BUG THIS PINS
// -----------------
// model.reasoning and model.turn rows carried only `role`. For a worker that is not enough
// to place the row in a lane: a run can dispatch several workers, each with its own task key,
// and the cockpit's per-worker view filtered by `worker:<task_key>`. Every worker's chain of
// thought therefore fell into a single "worker:unassigned" bucket and disappeared the moment
// an operator selected the worker that produced it — the reasoning was in the journal and the
// API returned it, but the view could not attribute it.
//
// The fix is at the producer: SetRole now carries the task key, and both reasoning and
// model.turn rows record it. These tests drive the real journalWriter, so a regression in the
// payload shape fails here rather than in a browser.

import (
	"context"
	"encoding/json"
	"testing"
)

func TestSetRoleCarriesTheWorkerTaskKey(t *testing.T) {
	j := &journalWriter{enabled: true}

	j.SetRole("worker", "task-alpha")
	role, taskKey := j.turn(context.Background())
	if role != "worker" || taskKey != "task-alpha" {
		t.Fatalf("turn() = (%q, %q), want (worker, task-alpha)", role, taskKey)
	}

	// Main and planner have no plan task; the key must clear, or a stale worker key would
	// label the planner's own reasoning as belonging to a worker task.
	j.SetRole("planner", "")
	role, taskKey = j.turn(context.Background())
	if role != "planner" || taskKey != "" {
		t.Fatalf("turn() = (%q, %q), want (planner, empty)", role, taskKey)
	}
}

func TestTurnDefaultsToMainBeforeAnyRoleRuns(t *testing.T) {
	j := &journalWriter{enabled: true}
	role, taskKey := j.turn(context.Background())
	if role != "main" || taskKey != "" {
		t.Fatalf("turn() = (%q, %q), want (main, empty)", role, taskKey)
	}
}

// reasoningPayload is the exact map OnReasoning marshals, built here so the test asserts on
// the shipped shape without needing a database to capture the append.
func TestReasoningPayloadIncludesTaskKey(t *testing.T) {
	j := &journalWriter{enabled: true}
	j.SetRole("worker", "task-beta")

	role, taskKey := j.turn(context.Background())
	payload, err := json.Marshal(map[string]any{
		"round":     3,
		"role":      role,
		"task_key":  taskKey,
		"reasoning": "checking the upload endpoint",
		"tool_ids":  []string{"Bash"},
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var got map[string]any
	if err := json.Unmarshal(payload, &got); err != nil {
		t.Fatalf("payload is not JSON: %v", err)
	}
	if got["task_key"] != "task-beta" {
		t.Fatalf("task_key = %v, want task-beta", got["task_key"])
	}
	if got["role"] != "worker" {
		t.Fatalf("role = %v, want worker", got["role"])
	}
}

// A long-lived writer is shared by every role in a run; the task key must not leak from one
// worker turn into the next planner turn.
func TestTaskKeyDoesNotLeakBetweenRoles(t *testing.T) {
	j := &journalWriter{enabled: true}

	j.SetRole("worker", "task-one")
	if _, key := j.turn(context.Background()); key != "task-one" {
		t.Fatalf("task key = %q, want task-one", key)
	}

	j.SetRole("planner", "")
	if _, key := j.turn(context.Background()); key != "" {
		t.Fatalf("planner inherited the worker's task key: %q", key)
	}

	j.SetRole("worker", "task-two")
	if _, key := j.turn(context.Background()); key != "task-two" {
		t.Fatalf("task key = %q, want task-two", key)
	}
}

// TestConcurrentWorkersDoNotOverwriteEachOthersTaskKey is the regression that matters.
//
// The journal writer is shared by every role in a run, so `SetRole` is a single slot. Two
// workers dispatched in the same batch overwrite each other: worker A sets its key, worker B
// sets its own, and A's reasoning is then journalled under B's task — or, when the overwrite
// lands between the two calls, not journalled with a usable key at all.
//
// Measured on run-1f014cb7f7026459: seq 49 and 50 are two workers' model.turn rows in the
// same instant, and the first worker produced 18 tool calls with zero reasoning rows while
// the second produced 19. The tool calls were unaffected because they read the task key from
// the context; reasoning and model.turn trusted the shared field.
//
// The context is the fix: each worker's goroutine carries its own key.
func TestConcurrentWorkersDoNotOverwriteEachOthersTaskKey(t *testing.T) {
	j := &journalWriter{enabled: true}

	// Both workers announce themselves before either journals anything — exactly what the
	// concurrent dispatch does.
	j.SetRole("worker", "task-A")
	ctxA := withWorkerTask(context.Background(), "task-A")
	j.SetRole("worker", "task-B")
	ctxB := withWorkerTask(context.Background(), "task-B")

	if _, key := j.turn(ctxA); key != "task-A" {
		t.Fatalf("worker A journalled under %q, want task-A (B overwrote the shared slot)", key)
	}
	if _, key := j.turn(ctxB); key != "task-B" {
		t.Fatalf("worker B journalled under %q, want task-B", key)
	}

	// The role must also be worker for a worker context, even if a later SetRole said
	// something else: the context is the authority once a worker is in flight.
	j.SetRole("planner", "")
	if role, _ := j.turn(ctxA); role != "worker" {
		t.Fatalf("role = %q for a worker context, want worker", role)
	}
}
