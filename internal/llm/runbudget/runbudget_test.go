package runbudget_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Yvf3s/agentx/internal/llm/runbudget"
)

// TestUnlimitedRunStillHasWorkerLimits is acceptance case 1: a Run with no ceiling
// still gives every Worker an allowance it cannot exceed.
func TestUnlimitedRunStillHasWorkerLimits(t *testing.T) {
	run := runbudget.New("run-1", 0)
	if run.Ceiling() != 0 {
		t.Fatalf("ceiling = %v, want 0 (unlimited)", run.Ceiling())
	}
	rep := run.Report()
	if !rep.Unlimited || rep.Exhausted {
		t.Fatalf("report = %+v, want unlimited and not exhausted", rep)
	}

	al, err := run.Reserve(runbudget.Limits{MaxRequests: 2, MaxToolCalls: 1})
	if err != nil {
		t.Fatalf("reserve: %v", err)
	}
	defer al.Close()

	if err := al.ChargeLLM(0.001); err != nil {
		t.Fatalf("first charge: %v", err)
	}
	if err := al.ChargeLLM(0.001); err != nil {
		t.Fatalf("second charge: %v", err)
	}
	if err := al.ChargeLLM(0.001); !errors.Is(err, runbudget.ErrReservationExhausted) {
		t.Fatalf("third charge = %v, want ErrReservationExhausted: the Worker limit must hold with no Run ceiling", err)
	}

	if err := al.ChargeTool(); err != nil {
		t.Fatalf("first tool: %v", err)
	}
	if err := al.ChargeTool(); !errors.Is(err, runbudget.ErrReservationExhausted) {
		t.Fatalf("second tool = %v, want ErrReservationExhausted", err)
	}
}

// TestWorkerAllowancesAreIndependent is the "cannot be borrowed" requirement.
func TestWorkerAllowancesAreIndependent(t *testing.T) {
	run := runbudget.New("run-2", 0)
	a, err := run.Reserve(runbudget.Limits{MaxRequests: 1})
	if err != nil {
		t.Fatalf("reserve a: %v", err)
	}
	b, err := run.Reserve(runbudget.Limits{MaxRequests: 1})
	if err != nil {
		t.Fatalf("reserve b: %v", err)
	}
	defer a.Close()
	defer b.Close()

	if err := a.ChargeLLM(0); err != nil {
		t.Fatalf("a1: %v", err)
	}
	if err := a.ChargeLLM(0); !errors.Is(err, runbudget.ErrReservationExhausted) {
		t.Fatalf("a2 = %v, want exhausted", err)
	}
	// b still has its own allowance: a's exhaustion must not touch it.
	if err := b.ChargeLLM(0); err != nil {
		t.Fatalf("b1 must still work after a is exhausted: %v", err)
	}
}

// TestRunCeilingIsSharedByEveryRole is acceptance case 5: once the user sets a ceiling,
// every role draws from the same pool.
func TestRunCeilingIsSharedByEveryRole(t *testing.T) {
	run := runbudget.New("run-3", 0.10)

	// The Run-level provider check is what every role passes through.
	if _, _, ok := run.Spend(); !ok {
		t.Fatal("a fresh run must be affordable")
	}
	run.Charge(1, 0.06) // MainAgent + Planner spending
	if _, _, ok := run.Spend(); !ok {
		t.Fatal("0.06 of 0.10 is still affordable")
	}
	run.Charge(1, 0.05) // a Worker pushes it over
	if _, ceiling, ok := run.Spend(); ok {
		t.Fatalf("spend after crossing the ceiling must refuse the next call (ceiling %v)", ceiling)
	}
	if rep := run.Report(); !rep.Exhausted {
		t.Fatalf("report = %+v, want exhausted", rep)
	}
}

// TestReserveIsClampedToWhatTheRunCanAfford proves a Worker cannot be handed more than
// the Run has left.
func TestReserveIsClampedToWhatTheRunCanAfford(t *testing.T) {
	run := runbudget.New("run-4", 0.10)
	run.Charge(1, 0.08)

	al, err := run.Reserve(runbudget.Limits{MaxCostUSD: 1.0})
	if err != nil {
		t.Fatalf("reserve: %v", err)
	}
	defer al.Close()
	if got := al.Limits().MaxCostUSD; got > 0.0201 {
		t.Fatalf("worker allowance = %v USD, want it clamped to the ~0.02 left", got)
	}

	run.Charge(1, 0.02) // the pool is now empty
	if _, err := run.Reserve(runbudget.Limits{MaxCostUSD: 0.5}); !errors.Is(err, runbudget.ErrRunCeiling) {
		t.Fatalf("reserve on an empty pool = %v, want ErrRunCeiling", err)
	}
}

// TestAllocationsAreClampedToHardLimits proves the planner cannot exceed the code's
// ceilings by asking for more.
func TestAllocationsAreClampedToHardLimits(t *testing.T) {
	run := runbudget.New("run-5", 0)
	// Every field must EXCEED its hard cap or the clamp is not exercised. The caps were
	// raised 10x in T9 (worker cost 2->200, requests 1000->10000, tool calls 100->1000),
	// so the probe values move above them.
	al, err := run.Reserve(runbudget.Limits{
		MaxRequests:  10_000_000,
		MaxCostUSD:   99_999,
		MaxToolCalls: 10_000_000,
		MaxDuration:  5 * time.Hour,
	})
	if err != nil {
		t.Fatalf("reserve: %v", err)
	}
	defer al.Close()

	got := al.Limits()
	if got.MaxRequests != runbudget.HardMaxWorkerRequests {
		t.Errorf("MaxRequests = %d, want the hard cap %d", got.MaxRequests, runbudget.HardMaxWorkerRequests)
	}
	if got.MaxCostUSD != runbudget.HardMaxWorkerCostUSD {
		t.Errorf("MaxCostUSD = %v, want %v", got.MaxCostUSD, runbudget.HardMaxWorkerCostUSD)
	}
	if got.MaxToolCalls != runbudget.HardMaxWorkerToolCalls {
		t.Errorf("MaxToolCalls = %d, want %d", got.MaxToolCalls, runbudget.HardMaxWorkerToolCalls)
	}
	if got.MaxDuration != runbudget.HardMaxWorkerDuration {
		t.Errorf("MaxDuration = %v, want %v", got.MaxDuration, runbudget.HardMaxWorkerDuration)
	}
}

// TestRunCeilingIsClampedUnlimited proves a user-supplied ceiling above the hard cap is
// clamped, so a configuration error cannot raise the ceiling.
func TestRunCeilingIsClampedToHardLimit(t *testing.T) {
	run := runbudget.New("run-6", 1e9)
	if got := run.Ceiling(); got != runbudget.HardMaxCostUSD {
		t.Fatalf("ceiling = %v, want the hard cap %v", got, runbudget.HardMaxCostUSD)
	}
}

// TestConcurrentWorkersCannotOversellTheRun is acceptance case 4, with -race.
func TestConcurrentWorkersCannotOversellTheRun(t *testing.T) {
	const ceiling = 0.10
	run := runbudget.New("run-7", ceiling)

	// Track the PEAK concurrently-held reservation: capacity returned by Close() is
	// legitimately reusable, so the invariant is about what is promised at one moment,
	// not the sum of everything ever granted.
	var (
		wg        sync.WaitGroup
		held      float64
		peak      float64
		mu        sync.Mutex
		granted   atomic.Int64
		releaseAt = make(chan struct{})
	)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			al, err := run.Reserve(runbudget.Limits{MaxCostUSD: 0.05})
			if err != nil {
				return
			}
			granted.Add(1)
			mu.Lock()
			held += al.Limits().MaxCostUSD
			if held > peak {
				peak = held
			}
			mu.Unlock()

			<-releaseAt // hold the reservation so concurrency is real

			mu.Lock()
			held -= al.Limits().MaxCostUSD
			mu.Unlock()
			al.Close()
		}()
	}
	// Give every goroutine time to reserve, then release them together.
	for i := 0; i < 50; i++ {
		mu.Lock()
		n := granted.Load()
		mu.Unlock()
		if n > 0 && float64(n)*0.05 >= ceiling {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	close(releaseAt)
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	if peak > ceiling+1e-9 {
		t.Fatalf("concurrently-held reservations peaked at %v USD against a %v ceiling", peak, ceiling)
	}
	if granted.Load() == 0 {
		t.Fatal("no reservation succeeded")
	}
}

// TestConcurrentChargesAreAtomic proves the pool counter does not lose updates.
func TestConcurrentChargesAreAtomic(t *testing.T) {
	run := runbudget.New("run-8", 0)
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			run.Charge(1, 0.001)
		}()
	}
	wg.Wait()

	rep := run.Report()
	if rep.Requests != 100 {
		t.Fatalf("requests = %d, want 100", rep.Requests)
	}
	if rep.SpentUSD < 0.0999 || rep.SpentUSD > 0.1001 {
		t.Fatalf("spent = %v, want ~0.1", rep.SpentUSD)
	}
}

// TestCloseReturnsUnusedReservation proves unused capacity goes back to the pool.
func TestCloseReturnsUnusedReservation(t *testing.T) {
	run := runbudget.New("run-9", 0)
	al, err := run.Reserve(runbudget.Limits{MaxCostUSD: 0.05})
	if err != nil {
		t.Fatalf("reserve: %v", err)
	}
	if rep := run.Report(); rep.ReservedUSD != 0.05 || rep.OpenWorkers != 1 {
		t.Fatalf("report = %+v, want 0.05 reserved and 1 open worker", rep)
	}
	al.Close()
	al.Close() // idempotent

	if rep := run.Report(); rep.ReservedUSD != 0 || rep.OpenWorkers != 0 {
		t.Fatalf("after Close: %+v, want the reservation returned exactly once", rep)
	}
}

// TestWorkerDurationIsReportedNotEnforcedHere documents the boundary: this package
// measures the Worker's elapsed time, but the CANCELLATION is the caller's
// context.WithTimeout. A test that expected enforcement here would be testing nothing.
func TestWorkerDurationIsReportedNotEnforcedHere(t *testing.T) {
	run := runbudget.New("run-10", 0)
	al, err := run.Reserve(runbudget.Limits{MaxDuration: 30 * time.Second})
	if err != nil {
		t.Fatalf("reserve: %v", err)
	}
	defer al.Close()
	al.SetElapsed(29 * time.Second)
	if got := al.Remaining().MaxDuration; got != time.Second {
		t.Fatalf("remaining duration = %v, want 1s", got)
	}
	// The caller is expected to cancel at MaxDuration; this asserts the reported
	// budget the caller must honour.
	ctx, cancel := context.WithTimeout(context.Background(), al.Remaining().MaxDuration)
	defer cancel()
	select {
	case <-ctx.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("a 1s remaining budget must expire")
	}
}

// TestConcurrentCallsCannotOvershootTheRunCeiling pins the check-before-network seam.
//
// Checking the ceiling and charging afterwards is check-then-act: 25 concurrent calls
// of 0.01 against a 0.10 ceiling spent 0.11 (review finding F2). TryBeginCall reserves
// the estimate so concurrent callers contend for the same capacity.
func TestConcurrentCallsCannotOvershootTheRunCeiling(t *testing.T) {
	pool := runbudget.New("run-overshoot", 0.10)

	var (
		wg     sync.WaitGroup
		mu     sync.Mutex
		passed int
	)
	for i := 0; i < 25; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, err := pool.TryBeginCall(context.Background(), 0.01); err == nil && ok {
				mu.Lock()
				passed++
				mu.Unlock()
				pool.SettleCall(0.01, 0.01)
			}
		}()
	}
	wg.Wait()

	rep := pool.Report()
	if rep.SpentUSD > 0.1001 {
		t.Fatalf("spent %v over a %v ceiling: concurrent calls overshot", rep.SpentUSD, rep.CeilingUSD)
	}
	if passed != 10 {
		t.Fatalf("admitted %d calls of 0.01 into a 0.10 ceiling, want exactly 10", passed)
	}
	if rep.InFlightUSD != 0 {
		t.Fatalf("in-flight estimate left at %v after every call settled", rep.InFlightUSD)
	}
}

// TestFailedCallSettlesAtZero proves a call that errors returns its estimate.
func TestFailedCallSettlesAtZero(t *testing.T) {
	pool := runbudget.New("run-fail", 0.10)
	if ok, _ := pool.TryBeginCall(context.Background(), 0.05); !ok {
		t.Fatal("first call refused")
	}
	pool.SettleCall(0.05, 0) // the provider failed: no cost
	if rep := pool.Report(); rep.SpentUSD != 0 || rep.InFlightUSD != 0 || rep.Requests != 1 {
		t.Fatalf("report = %+v, want 0 spent, 0 in flight, 1 request", rep)
	}
}
