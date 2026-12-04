package runbudget_test

// T9 regression: a Worker's own calls must not be blocked by its own reservation.
//
// The defect (run-78c3132239d34059): the run had spent $0.11 of an $8 ceiling and had granted
// its Worker $7.92. The Worker's FIRST provider call was refused with
//   llmbudget: request budget exhausted: run budget exhausted: reached the 8.00 USD ceiling
// because TryBeginCall counted spent + RESERVED + inFlight as committed: 0.11 + 7.92 + 0.03
// crosses 8. A reservation is capacity promised to the Worker, so the Worker's calls spend it
// rather than compete with it.

import (
	"context"
	"testing"

	"github.com/Yvf3s/agentx/internal/llm/runbudget"
)

func TestWorkerCallIsNotBlockedByItsOwnReservation(t *testing.T) {
	run := runbudget.New("run-res", 8.0)
	ctx := context.Background()

	// Spend a little as a non-worker role would.
	if ok, err := run.TryBeginCall(ctx, 0.11); err != nil || !ok {
		t.Fatalf("seed call: ok=%v err=%v", ok, err)
	}
	run.SettleCall(0.11, 0.11)

	// Grant the worker nearly the whole remaining ceiling.
	al, err := run.Reserve(runbudget.Limits{MaxCostUSD: 7.9})
	if err != nil {
		t.Fatalf("reserve: %v", err)
	}
	defer al.Close()

	// The worker's own call must be affordable: it spends the reservation.
	ok, err := run.TryBeginCallForWorker(ctx, 0.03)
	if err != nil || !ok {
		t.Fatalf("worker call refused: ok=%v err=%v — the reservation must fund it", ok, err)
	}
}

func TestNonWorkerCallStillCountsTheReservation(t *testing.T) {
	// The strict path must stay strict: a Planner drawing straight from the run may not
	// spend capacity that has already been promised to a worker.
	run := runbudget.New("run-strict", 8.0)
	ctx := context.Background()

	if _, err := run.Reserve(runbudget.Limits{MaxCostUSD: 7.95}); err != nil {
		t.Fatalf("reserve: %v", err)
	}
	ok, err := run.TryBeginCall(ctx, 0.2)
	if ok && err == nil {
		t.Fatal("a non-worker call must not exceed the ceiling once the worker's share is reserved")
	}
}
