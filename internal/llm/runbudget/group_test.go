package runbudget

// Tests for the Run GROUP budget (T6-02-A). These MUST pass before any real API call:
// the group is the hard global ceiling for a multi-run pilot, so its atomicity and
// failure semantics are the safety boundary.

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
)

// TestGroupSharedAcrossRuns pins that two runs draw from ONE global counter: spending in
// run A reduces what run B can reserve.
func TestGroupSharedAcrossRuns(t *testing.T) {
	g := NewGroup(1.00)
	a := NewInGroup("a", 1.00, g)
	b := NewInGroup("b", 1.00, g)

	// A reserves 0.60 of the global 1.00.
	ok, err := a.TryBeginCall(context.Background(), 0.60)
	if err != nil || !ok {
		t.Fatalf("A reserve: ok=%v err=%v", ok, err)
	}
	a.SettleCall(0.60, 0.60)

	// B may reserve at most 0.40 now; 0.50 must be refused.
	if ok, _ := b.TryBeginCall(context.Background(), 0.50); ok {
		t.Fatal("B reserved 0.50 but only 0.40 remains globally")
	}
	if ok, _ := b.TryBeginCall(context.Background(), 0.40); !ok {
		t.Fatal("B should be able to reserve the remaining 0.40")
	}
	if got := g.Report().SpentUSD; got < 0.60 {
		t.Fatalf("group spent = %v, want >= 0.60", got)
	}
}

// TestGroupWorstCaseReservation pins that the ESTIMATE is reserved before settlement, so
// concurrent callers contend for the same capacity (no overshoot).
func TestGroupWorstCaseReservation(t *testing.T) {
	g := NewGroup(0.10)
	r := NewInGroup("r", 0.10, g)
	// Reserve 0.10 (the whole ceiling) but do not settle.
	if ok, _ := r.TryBeginCall(context.Background(), 0.10); !ok {
		t.Fatal("first 0.10 reservation should fit")
	}
	// A second call cannot fit: the first estimate is still in flight.
	if ok, _ := r.TryBeginCall(context.Background(), 0.01); ok {
		t.Fatal("second reservation must be refused: the first estimate is in flight")
	}
	// After settling the first at its real (smaller) cost, room returns.
	r.SettleCall(0.10, 0.02)
	if ok, _ := r.TryBeginCall(context.Background(), 0.05); !ok {
		t.Fatal("after settling, 0.05 should fit (spent 0.02 of 0.10)")
	}
}

// TestGroupConcurrentNoOvershoot is the core safety test: many goroutines across several
// runs hammer TryBeginCall/SettleCall concurrently; the group's spent total must NEVER
// exceed the ceiling.
func TestGroupConcurrentNoOvershoot(t *testing.T) {
	const ceiling = 1.00
	const estimate = 0.01
	const perRun = 40
	const runs = 5
	g := NewGroup(ceiling)

	var wg sync.WaitGroup
	var granted int64
	for i := 0; i < runs; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			r := NewInGroup("run", ceiling, g)
			for j := 0; j < perRun; j++ {
				ok, err := r.TryBeginCall(context.Background(), estimate)
				if err != nil {
					continue
				}
				if ok {
					atomic.AddInt64(&granted, 1)
					r.SettleCall(estimate, estimate)
				}
			}
		}(i)
	}
	wg.Wait()

	rep := g.Report()
	if rep.SpentUSD > ceiling+1e-9 {
		t.Fatalf("group spent %v exceeded ceiling %v", rep.SpentUSD, ceiling)
	}
	// granted * estimate must equal spent (each granted call settled at its estimate).
	if got := float64(granted) * estimate; got > ceiling+1e-9 {
		t.Fatalf("granted cost %v exceeded ceiling %v", got, ceiling)
	}
}

// TestGroupUnknownCostKeepsReservation pins that a call whose cost is unknown keeps its
// reservation as spent (conservative), so the budget is not falsely returned.
func TestGroupUnknownCostKeepsReservation(t *testing.T) {
	g := NewGroup(1.00)
	r := NewInGroup("r", 1.00, g)
	if ok, _ := r.TryBeginCall(context.Background(), 0.20); !ok {
		t.Fatal("reserve 0.20")
	}
	r.SettleCallUnknown(0.20)
	rep := g.Report()
	if rep.SpentUSD < 0.20-1e-9 {
		t.Fatalf("unknown-cost call did not keep its reservation: spent=%v, want >= 0.20", rep.SpentUSD)
	}
	if rep.InFlightUSD != 0 {
		t.Fatalf("in-flight should be 0 after settle-unknown, got %v", rep.InFlightUSD)
	}
}

// TestGroupExhaustionRefuses pins that once the ceiling is reached, further reservations
// are refused (the provider turns this into an error, never a fake fallback).
func TestGroupExhaustionRefuses(t *testing.T) {
	g := NewGroup(0.05)
	r := NewInGroup("r", 1.00, g)
	if ok, _ := r.TryBeginCall(context.Background(), 0.05); !ok {
		t.Fatal("first 0.05 fits")
	}
	r.SettleCall(0.05, 0.05)
	if g.Report().Exhausted != true {
		t.Fatal("group should report exhausted at the ceiling")
	}
	if ok, _ := r.TryBeginCall(context.Background(), 0.01); ok {
		t.Fatal("reservation past an exhausted ceiling must be refused")
	}
}

// TestGroupRecoveryFromPersistedSpent pins the recovery contract: a fresh group seeded
// from a persisted spent total never allows more than (ceiling - persisted).
func TestGroupRecoveryFromPersistedSpent(t *testing.T) {
	// Simulate recovery: the operator restarts with 0.80 already spent of 1.00.
	g := NewGroup(1.00)
	// Seed the spent total the way a recovery would (settle an unknown-cost call of 0.80).
	seed := NewInGroup("seed", 1.00, g)
	seed.TryBeginCall(context.Background(), 0.80)
	seed.SettleCallUnknown(0.80)

	r := NewInGroup("r", 1.00, g)
	if ok, _ := r.TryBeginCall(context.Background(), 0.30); ok {
		t.Fatal("after 0.80 spent, 0.30 must be refused (only 0.20 remains)")
	}
	if ok, _ := r.TryBeginCall(context.Background(), 0.20); !ok {
		t.Fatal("0.20 should fit after 0.80 spent")
	}
}

// TestGroupUnlimited pins that a zero ceiling means unlimited (not used in the pilot, but
// the type must not silently block).
func TestGroupUnlimited(t *testing.T) {
	g := NewGroup(0)
	r := NewInGroup("r", 0, g)
	if ok, _ := r.TryBeginCall(context.Background(), 100.0); !ok {
		t.Fatal("unlimited group must allow any reservation")
	}
}

// TestRunRequestCeiling pins that SetMaxRequests actually caps provider calls — the
// LLM_MAX_REQUESTS_PER_RUN setting that was previously dead config.
// TestRunRequestWarningDoesNotStopTheRun pins T6-04 P0-3: reaching the request threshold fires
// a ONE-TIME warning and the run CONTINUES while it can afford the next call. The old behaviour
// (hard stop at the threshold) made a cost signal decide task completion, which P0-3 removes.
func TestRunRequestWarningDoesNotStopTheRun(t *testing.T) {
	r := New("r", 0) // unlimited USD: nothing but the warning is in play
	r.SetMaxRequests(3)
	var warnings int
	r.SetRequestWarning(func(string, int, int) { warnings++ })

	granted := 0
	for i := 0; i < 10; i++ {
		ok, err := r.TryBeginCall(context.Background(), 0.001)
		if err != nil {
			t.Fatalf("err: %v", err)
		}
		if ok {
			granted++
			r.SettleCall(0.001, 0.001)
		}
	}
	if granted != 10 {
		t.Fatalf("granted %d calls, want 10 (the threshold must not stop the run)", granted)
	}
	if warnings != 1 {
		t.Fatalf("warnings = %d, want exactly 1 (fires once at the threshold)", warnings)
	}
}

// TestRunRequestWarningFiresOnceUnderConcurrency pins that the warning is not re-fired by every
// concurrent caller crossing the threshold together.
func TestRunRequestWarningFiresOnceUnderConcurrency(t *testing.T) {
	r := New("r", 0)
	r.SetMaxRequests(5)
	var warnings int64
	r.SetRequestWarning(func(string, int, int) { atomic.AddInt64(&warnings, 1) })

	var wg sync.WaitGroup
	var granted int64
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, _ := r.TryBeginCall(context.Background(), 0.001)
			if ok {
				atomic.AddInt64(&granted, 1)
				r.SettleCall(0.001, 0.001)
			}
		}()
	}
	wg.Wait()
	if granted != 20 {
		t.Fatalf("granted %d calls, want 20 (no hard stop)", granted)
	}
	if warnings != 1 {
		t.Fatalf("warnings = %d, want exactly 1", warnings)
	}
}

// TestGroupUnknownCostKeepsReservation pins that a call whose cost is unknown keeps its
// reservation as spent (conservative), so the budget is not falsely returned.
