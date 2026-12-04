package runbudget

import (
	"context"
	"sync"
)

// Group is a Run GROUP budget: ONE global spending counter shared by every Run in a
// benchmark round (or any multi-run operation), enforced atomically across all of them.
//
// # Why a group on top of per-Run pools
//
// A per-Run pool answers "may THIS run spend more?". A pilot that runs six scenarios must
// answer "may the WHOLE ROUND spend more?" — a single USD ceiling the operator authorized
// for the experiment. Without a shared counter, six runs each with their own ceiling can
// together spend six times the authorized amount. Group is that shared ceiling.
//
// # Semantics
//
//   - The group owns the global ceiling and the global spent/in-flight totals.
//   - A Run created with NewInGroup consults the group in TryBeginCall (reserving the
//     worst-case estimate against the GROUP) and settles against it in SettleCall.
//   - The per-Run ceiling still applies independently; a call must fit BOTH.
//   - Reservation is worst-case: the estimate is reserved BEFORE the call, and the real
//     cost replaces it on settle. Concurrent callers across runs contend for the same
//     group capacity, so the global ceiling cannot be overshot.
//   - A call whose real cost is UNKNOWN (timeout / no usage) keeps its reservation in the
//     group's spent total (conservative): the money may have been spent, so it is counted.
//     This is SettleCallUnknown.
//
// # Concurrency and recovery
//
// All methods take the group mutex, so the check-and-reserve is atomic across goroutines
// and runs. There is no partial state that survives a crash: the operator-facing report is
// derived from spent + in-flight, and in-flight is only non-zero while calls are running.
// A crashed process loses in-flight reservations (they were never settled), which is the
// safe direction: a fresh process starts from the persisted spent total, never lower than
// what was actually charged.
type Group struct {
	mu sync.Mutex
	// maxUSD is the global ceiling. 0 means unlimited (not used in a controlled pilot).
	maxUSD float64
	// spentUSD is the settled cost across all runs.
	spentUSD float64
	// inFlightUSD is the estimated cost of calls started but not settled.
	inFlightUSD float64
	// requests is the total number of settled calls across all runs.
	requests int
	// runs is how many runs joined this group.
	runs int
	// open tracks reservations by callID so Settle is IDEMPOTENT per call, matching the
	// durable backend's primary-key guarantee.
	open map[string]float64
	// settled records callIDs already settled, in case a settle arrives after the
	// reservation was removed.
	settled map[string]bool
}

// TryReserve implements GroupBackend for the in-memory group.
func (g *Group) TryReserve(_ context.Context, callID string, estimateUSD float64) (bool, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.open == nil {
		g.open = map[string]float64{}
	}
	// A repeated reserve for the same call must not double-charge: it is a no-op.
	if _, ok := g.open[callID]; ok {
		return true, nil
	}
	if g.settled[callID] {
		return true, nil
	}
	if estimateUSD < 0 {
		estimateUSD = 0
	}
	if g.maxUSD > 0 && g.spentUSD+g.inFlightUSD+estimateUSD > g.maxUSD {
		return false, nil
	}
	g.inFlightUSD += estimateUSD
	g.open[callID] = estimateUSD
	return true, nil
}

// Settle implements GroupBackend for the in-memory group.
func (g *Group) Settle(_ context.Context, callID string, actualUSD float64) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	estimate, ok := g.open[callID]
	if !ok {
		return nil // idempotent: already settled, or never reserved here
	}
	g.closeCall(callID, estimate, actualUSD)
	return nil
}

// SettleUnknown implements GroupBackend for the in-memory group.
func (g *Group) SettleUnknown(_ context.Context, callID string, estimateUSD float64) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	estimate, ok := g.open[callID]
	if !ok {
		return nil
	}
	if estimateUSD > estimate {
		estimate = estimateUSD
	}
	g.closeCall(callID, estimate, estimate) // charge the estimate: worst case
	return nil
}

// closeCall releases a reservation and books it as spent. Caller holds the mutex.
func (g *Group) closeCall(callID string, estimate, actual float64) {
	delete(g.open, callID)
	if g.settled == nil {
		g.settled = map[string]bool{}
	}
	g.settled[callID] = true
	g.inFlightUSD -= estimate
	if g.inFlightUSD < 0 {
		g.inFlightUSD = 0
	}
	g.spentUSD += actual
	g.requests++
}

// NewGroup builds a group with a global ceiling. maxUSD <= 0 means unlimited; a value
// above HardMaxCostUSD is clamped so a configuration error cannot raise the hard ceiling.
func NewGroup(maxUSD float64) *Group {
	if maxUSD < 0 {
		maxUSD = 0
	}
	if maxUSD > HardMaxCostUSD {
		maxUSD = HardMaxCostUSD
	}
	return &Group{maxUSD: maxUSD}
}

// Ceiling returns the group's global ceiling (0 = unlimited).
func (g *Group) Ceiling() float64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.maxUSD
}

// join registers a run with the group.
func (g *Group) join() {
	g.mu.Lock()
	g.runs++
	g.mu.Unlock()
}

// tryReserve atomically reserves estimateUSD of the group's capacity.
//
// Room means: settled + in-flight + estimate must not cross the ceiling. This is the
// worst-case reservation: the estimate is held until settled, so concurrent callers (in
// this run or any other run in the group) contend for the same capacity.
func (g *Group) tryReserve(estimateUSD float64) bool {
	if estimateUSD < 0 {
		estimateUSD = 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.maxUSD > 0 {
		committed := g.spentUSD + g.inFlightUSD
		if committed+estimateUSD > g.maxUSD {
			return false
		}
	}
	g.inFlightUSD += estimateUSD
	return true
}

// settle replaces a reserved estimate with the real cost.
func (g *Group) settle(estimateUSD, actualUSD float64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.inFlightUSD -= estimateUSD
	if g.inFlightUSD < 0 {
		g.inFlightUSD = 0
	}
	g.spentUSD += actualUSD
	g.requests++
}

// settleUnknown keeps the reservation as spent (conservative) when the real cost is
// unknown — e.g. a request that timed out after being sent. The money may have been
// spent, so the reservation is NOT released; it is charged at its estimate.
func (g *Group) settleUnknown(estimateUSD float64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.inFlightUSD -= estimateUSD
	if g.inFlightUSD < 0 {
		g.inFlightUSD = 0
	}
	// Charge the estimate: the worst case is that the call did cost that much.
	g.spentUSD += estimateUSD
	g.requests++
}

// GroupReport is a point-in-time view of the group's global budget.
type GroupReport struct {
	CeilingUSD   float64 `json:"ceiling_usd"`
	SpentUSD     float64 `json:"spent_usd"`
	InFlightUSD  float64 `json:"in_flight_usd"`
	RemainingUSD float64 `json:"remaining_usd"`
	Requests     int     `json:"requests"`
	Runs         int     `json:"runs"`
	Exhausted    bool    `json:"exhausted"`
	Unlimited    bool    `json:"unlimited"`
}

// Report returns the group's current global state.
func (g *Group) Report() GroupReport {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := GroupReport{
		CeilingUSD:  g.maxUSD,
		SpentUSD:    g.spentUSD,
		InFlightUSD: g.inFlightUSD,
		Requests:    g.requests,
		Runs:        g.runs,
		Unlimited:   g.maxUSD <= 0,
	}
	if g.maxUSD > 0 {
		out.RemainingUSD = g.maxUSD - g.spentUSD
		if out.RemainingUSD < 0 {
			out.RemainingUSD = 0
		}
		out.Exhausted = g.spentUSD >= g.maxUSD
	}
	return out
}

// NewInGroup builds a Run pool that ALSO draws from a shared group budget.
//
// A call must fit BOTH the run's own ceiling and the group's global ceiling; the group is
// the hard outer bound for a multi-run round.
func NewInGroup(runID string, maxUSD float64, group GroupBackend) *Run {
	r := New(runID, maxUSD)
	r.group = group
	if mem, ok := group.(*Group); ok && mem != nil {
		mem.join()
	}
	return r
}
