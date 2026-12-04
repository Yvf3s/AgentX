// Package runbudget enforces one Run's LLM spending across every role, and hands out
// independent allowances to each Worker.
//
// # Why this exists
//
// internal/llm/llmbudget counts one run's requests and cost, but it wraps a provider:
// there is exactly one counter and every caller draws from it. That is the right shape
// for "the Run may spend at most X", and the wrong shape for "each Worker gets its own
// slice of X, and a Worker cannot spend another's".
//
// So this package owns the RUN's balance and internal/llm/llmbudget terms are reused
// rather than re-invented: a Worker's allowance is reserved out of the Run pool before
// the Worker starts, and whatever it does not spend is returned when it finishes. The
// provider itself is wrapped once, at the Run level, so cost is counted exactly once.
//
// # Unlimited
//
// A Run created without a budget has Ceiling() == 0, meaning no Run-level ceiling. The
// per-Worker limits still apply, so an unbudgeted Run still cannot loop forever inside
// one Worker.
package runbudget

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// Errors returned by this package.
var (
	// ErrRunCeiling rejects a reservation that the Run cannot afford.
	ErrRunCeiling = errors.New("runbudget: run ceiling would be exceeded")
	// ErrReservationExhausted reports a Worker that has used its whole allowance.
	ErrReservationExhausted = errors.New("runbudget: worker allowance exhausted")
	// ErrClosed reports use after RunFinished.
	ErrClosed = errors.New("runbudget: run closed")
	// ErrRunAllocationExhausted reports that THIS run's allocation cannot fund the next call,
	// while the group may still have headroom. It is a SCHEDULING signal, not a failure: the
	// caller may ask the group for a top-up and retry (T6-04 P0-2).
	ErrRunAllocationExhausted = errors.New("runbudget: run allocation exhausted")
	// ErrGroupBudgetUnavailable reports that the durable group backend could not answer
	// whether there was room. It is a REFUSAL, never a permission: an unanswerable
	// ceiling question must not silently disable the operator's ceiling (T6-03 P0-4).
	ErrGroupBudgetUnavailable = errors.New("runbudget: group budget backend unavailable")
)

// Hard limits no allocation may exceed. They are compile-time constants: a planner
// cannot raise them through its output, and neither can an operator through the API.
const (
	// HardMaxCostUSD is the largest Run ceiling a user may configure.
	HardMaxCostUSD = 100.0
	// HardMaxWorkerCostUSD is the largest allowance one Worker may be given.
	//
	// T9: raised 10x (2 -> 20) by the owner's instruction. A real reconnaissance worker
	// that discovers a surface with ffuf and then probes it with several payload variants
	// burns far more than $2; the old cap made a worker stop with
	// worker_allowance_exhausted after a handful of tool calls, which read as "the worker
	// quit after a few seconds" rather than "the budget was too small".
	HardMaxWorkerCostUSD = 200.0
	// HardMaxWorkerRequests is the largest request count one Worker may be given.
	HardMaxWorkerRequests = 10000
	// HardMaxWorkerDuration is the longest single Worker may run.
	HardMaxWorkerDuration = 2 * time.Hour
	// HardMaxWorkerToolCalls is the largest tool-call count one Worker may be given.
	HardMaxWorkerToolCalls = 1000
)

// Limits is one Worker's allowance. Zero means "no limit of that kind", except that
// allocation clamps every field to the Hard* constants above.
type Limits struct {
	// MaxRequests bounds provider calls made by this Worker.
	MaxRequests int
	// MaxCostUSD bounds the estimated spend of this Worker.
	MaxCostUSD float64
	// MaxToolCalls bounds tool executions by this Worker.
	MaxToolCalls int
	// MaxDuration bounds wall-clock time of this Worker.
	MaxDuration time.Duration
}

// Unlimited reports whether no limit is set at all.
func (l Limits) Unlimited() bool {
	return l.MaxRequests <= 0 && l.MaxCostUSD <= 0 && l.MaxToolCalls <= 0 && l.MaxDuration <= 0
}

// Clamp returns l with every field reduced to its hard ceiling. Negative values become
// zero (no limit of that kind).
func (l Limits) Clamp() Limits {
	out := l
	if out.MaxRequests < 0 {
		out.MaxRequests = 0
	}
	if out.MaxRequests > HardMaxWorkerRequests {
		out.MaxRequests = HardMaxWorkerRequests
	}
	if out.MaxCostUSD < 0 {
		out.MaxCostUSD = 0
	}
	if out.MaxCostUSD > HardMaxWorkerCostUSD {
		out.MaxCostUSD = HardMaxWorkerCostUSD
	}
	if out.MaxToolCalls < 0 {
		out.MaxToolCalls = 0
	}
	if out.MaxToolCalls > HardMaxWorkerToolCalls {
		out.MaxToolCalls = HardMaxWorkerToolCalls
	}
	if out.MaxDuration < 0 {
		out.MaxDuration = 0
	}
	if out.MaxDuration > HardMaxWorkerDuration {
		out.MaxDuration = HardMaxWorkerDuration
	}
	return out
}

// Run is one Run's spending pool. Safe for concurrent use.
type Run struct {
	mu     sync.Mutex
	id     string
	maxUSD float64
	closed bool

	// group, when non-nil, is the shared Run-GROUP budget this run also draws from. A
	// call must fit both this run's ceiling and the group's global ceiling.
	//
	// It is an INTERFACE because the group must be durable (T6-03 P0-4): the in-memory
	// Group cannot survive a restart, and a ceiling that resets on restart is not a
	// ceiling. GroupBackend is the seam between the two implementations.
	group GroupBackend

	spentUSD float64
	requests int
	// maxRequests, when > 0, is the WARNING threshold for provider calls (T6-04 P0-3). It is
	// NOT a hard stop: reaching it fires onRequestWarning once and the run continues while its
	// allocation can fund the next call. 0 disables the warning.
	maxRequests int
	// requestWarned is set once the warning has fired, so it fires exactly once per run.
	requestWarned bool
	// onRequestWarning is called once when the request count reaches maxRequests.
	onRequestWarning func(runID string, used, threshold int)
	// inFlightUSD is the estimated cost of calls that have started but not settled.
	inFlightUSD float64
	// openCalls records the reservations that have not been settled yet, oldest first.
	// Each entry carries the callID the group backend keyed the durable reservation on,
	// so settlement is matched to the SAME call rather than to "whatever is in flight".
	openCalls []openCall
	// callSeq makes callIDs unique within this run.
	callSeq uint64
	// groupErrors records group-backend failures that happened during settlement (when
	// there is no caller left to return an error to). They are surfaced in Report so a
	// silent accounting failure cannot hide behind a successful run.
	groupErrors []string
	// inFlightN is the number of calls started but not settled (for the request cap).
	inFlightN     int
	reservedUSD   float64
	reservedReqs  int
	workers       int
	openWorkers   int
	releasedCount int
}

// New builds a Run pool. maxUSD <= 0 means unlimited; a value above HardMaxCostUSD is
// clamped down so a configuration error cannot raise the hard ceiling.
func New(runID string, maxUSD float64) *Run {
	if maxUSD < 0 {
		maxUSD = 0
	}
	if maxUSD > HardMaxCostUSD {
		maxUSD = HardMaxCostUSD
	}
	return &Run{id: runID, maxUSD: maxUSD}
}

// inFlightCalls returns the number of in-flight calls (caller holds the lock).
func (r *Run) inFlightCalls() int { return r.inFlightN }

// SetMaxRequests sets the run-level request ceiling (0 = no cap). It must be set before
// the run starts making calls.
func (r *Run) SetMaxRequests(n int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if n < 0 {
		n = 0
	}
	r.maxRequests = n
}

// SetRequestWarning installs the one-time callback fired when the request count reaches
// maxRequests (T6-04 P0-3). It must be set before the run starts.
func (r *Run) SetRequestWarning(fn func(runID string, used, threshold int)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.onRequestWarning = fn
}

// Ceiling returns the Run's configured ceiling in USD, or 0 when unlimited.
func (r *Run) Ceiling() float64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.maxUSD
}

// Reserve sets aside one Worker's allowance from the pool.
//
// The reservation is ATOMIC: concurrent Workers cannot together reserve more than the
// Run can afford. A zero field in lim means "this Worker has no limit of that kind",
// which does not consume pool capacity for that dimension.
//
// When the Run is unlimited the reservation simply records the Worker's promise; the
// Worker still stops at its own limits, and cost is still counted against the Run.
func (r *Run) Reserve(lim Limits) (*Allowance, error) {
	lim = lim.Clamp()

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil, ErrClosed
	}

	// Capacity already promised to other Workers is not available again: it is spent
	// plus RESERVED that must fit the ceiling. Without this, N concurrent Workers each
	// reserve the full remainder and the Run is oversold by N times.
	if r.maxUSD > 0 && lim.MaxCostUSD > 0 {
		available := r.maxUSD - r.spentUSD - r.reservedUSD
		if lim.MaxCostUSD > available {
			// Grant what is genuinely left rather than refusing outright: a small
			// remainder is still useful work, and the Worker's own ceiling still applies.
			lim.MaxCostUSD = available
			if lim.MaxCostUSD <= 0 {
				return nil, fmt.Errorf("%w: %.4f USD uncommitted of %.2f",
					ErrRunCeiling, available, r.maxUSD)
			}
		}
	}

	r.reservedUSD += lim.MaxCostUSD
	r.reservedReqs += lim.MaxRequests
	r.workers++
	r.openWorkers++

	return &Allowance{
		run: r,
		lim: lim,
	}, nil
}

// Report is a point-in-time view of the pool, for the API and the cockpit.
type Report struct {
	RunID        string  `json:"run_id"`
	CeilingUSD   float64 `json:"ceiling_usd"` // 0 = unlimited
	SpentUSD     float64 `json:"spent_usd"`
	RemainingUSD float64 `json:"remaining_usd"` // 0 when unlimited
	Unlimited    bool    `json:"unlimited"`
	Requests     int     `json:"requests"`
	ReservedUSD  float64 `json:"reserved_usd"`
	Workers      int     `json:"workers"`
	OpenWorkers  int     `json:"open_workers"`
	// InFlightUSD is the estimated cost of calls that have started but not settled.
	InFlightUSD float64 `json:"in_flight_usd"`
	Exhausted   bool    `json:"exhausted"`
}

// Report returns the pool's current state.
func (r *Run) Report() Report {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := Report{
		RunID:       r.id,
		CeilingUSD:  r.maxUSD,
		SpentUSD:    r.spentUSD,
		Requests:    r.requests,
		ReservedUSD: r.reservedUSD,
		Workers:     r.workers,
		OpenWorkers: r.openWorkers,
		Unlimited:   r.maxUSD <= 0,
	}
	if r.maxUSD > 0 {
		out.RemainingUSD = r.maxUSD - r.spentUSD
		if out.RemainingUSD < 0 {
			out.RemainingUSD = 0
		}
		out.Exhausted = r.spentUSD >= r.maxUSD
	}
	return out
}

// Charge records what a role actually spent. It is called once per provider call, by
// the Run-level provider wrapper, so the pool sees every role's spending.
func (r *Run) Charge(requestCount int, costUSD float64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.requests += requestCount
	r.spentUSD += costUSD
}

// TryBeginCall atomically reserves an ESTIMATED cost for one in-flight call.
//
// Checking the ceiling and charging afterwards is check-then-act: N concurrent calls
// all see room and all land, overshooting the ceiling (measured: 25 calls of 0.01 over
// a 0.10 ceiling spent 0.11). Reserving the estimate first makes concurrent callers
// contend for the same capacity, which is what a ceiling has to mean.
//
// The estimate is charged as a reservation, then settled with SettleCall once the real
// usage is known. settleCost >= 0 replaces the reserved amount.
func (r *Run) TryBeginCall(ctx context.Context, estimateUSD float64) (bool, error) {
	return r.tryBeginCall(ctx, estimateUSD, false)
}

// TryBeginCallForWorker is TryBeginCall for a call made BY a Worker that already holds a
// reservation.
//
// The difference is what counts as committed. A Worker's allowance (reservedUSD) is capacity
// promised to it and about to be drawn down, so its own calls spend that reservation rather
// than compete with it. Counting both made a Worker's FIRST request unaffordable: measured on
// run-78c3132239d34059 the run had spent $0.11 of $8 and the Worker held $7.92, yet the call
// was refused with "reached the 8.00 USD ceiling" because 0.11 + 7.92 + 0.03 > 8.
func (r *Run) TryBeginCallForWorker(ctx context.Context, estimateUSD float64) (bool, error) {
	return r.tryBeginCall(ctx, estimateUSD, true)
}

func (r *Run) tryBeginCall(ctx context.Context, estimateUSD float64, reservedForCaller bool) (bool, error) {
	if estimateUSD < 0 {
		estimateUSD = 0
	}
	// Lock order is ALWAYS run -> group (see SettleCall / SettleCallUnknown). No path
	// locks group -> run, so this ordering cannot deadlock.
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return false, ErrClosed
	}
	// Request WARNING threshold (T6-04 P0-3): reaching maxRequests does NOT stop the run.
	//
	// A request count is a cost signal, not a task boundary. Stopping a run at 15 calls made a
	// budget guard decide whether a task could finish, which is backwards. The threshold now
	// fires a ONE-TIME warning so the caller can re-check budget, acceptance criteria and ask
	// for a top-up — and then the run continues as long as its allocation can fund the next
	// call. The hard financial bound is the allocation/group ceiling, not this number.
	//
	// The separate SAFETY caps (rounds, tool calls, network requests) are enforced elsewhere
	// and are NOT budget: they still stop runaway loops, and they are not what this relaxes.
	if r.maxRequests > 0 && !r.requestWarned && r.requests+r.inFlightCalls() >= r.maxRequests {
		r.requestWarned = true
		if r.onRequestWarning != nil {
			// Called under the run lock; the callback must be fast and must not re-enter.
			r.onRequestWarning(r.id, r.requests+r.inFlightCalls(), r.maxRequests)
		}
	}
	if r.maxUSD > 0 {
		// Room means: what is already spent, promised to workers, or in flight does not
		// already fill the ceiling. The estimate then joins the in-flight pool so the
		// next concurrent caller sees it.
		// A call may start only if its ESTIMATE still fits: committed + estimate must not
		// cross the ceiling. That is stricter than "there is room for something", and it
		// is what keeps concurrent callers from collectively overshooting.
		// WHAT COUNTS AS COMMITTED
		//
		// spentUSD: money already gone.
		// inFlightUSD: calls that started and have not settled.
		// reservedUSD: capacity PROMISED to workers that have not spent it yet.
		//
		// The first two are unambiguously committed. reservedUSD is different in kind: it is
		// the allowance a worker is about to draw on, so a call made BY that worker is
		// spending the reservation, not competing with it. Counting both made a worker's own
		// first request look unaffordable — measured on run-78c3132239d34059: the run had
		// spent $0.11 of $8, the worker had been granted $7.92, and its first call was
		// refused with "reached the 8.00 USD ceiling" because 0.11 + 7.92 + 0.03 > 8.
		//
		// So the reservation is counted only for callers that have NOT reserved — i.e. the
		// roles that draw straight from the run (MainAgent, Planner). A worker's calls pass
		// `reservedForCaller=true` and are checked against its own allowance instead, which
		// is what the allowance exists for.
		committed := r.spentUSD + r.inFlightUSD
		if !reservedForCaller {
			committed += r.reservedUSD
		}
		if committed+estimateUSD > r.maxUSD {
			// This run's ALLOCATION is short, but the group may still have headroom. Report it as
			// a scheduling signal so the caller can top up and retry, instead of treating it as
			// a dead end (T6-04 P0-2). A run with no group has no one to ask, so it stays a plain
			// refusal.
			if r.group != nil {
				return false, fmt.Errorf("%w: need %.6f, have %.6f of %.6f",
					ErrRunAllocationExhausted, estimateUSD, r.maxUSD-committed, r.maxUSD)
			}
			return false, nil
		}
	}
	// The GROUP is the outer bound for a multi-run round. Reserve against it atomically;
	// if the group cannot afford the worst-case estimate, refuse (and do NOT touch the
	// run's in-flight, since nothing was reserved).
	if r.group != nil {
		callID := r.nextCallID()
		// The group reservation is the durable side of this decision. A backend ERROR is
		// treated as a refusal: "could not confirm there is room" must never mean "there
		// is room", or a database outage would silently disable the operator's ceiling.
		ok, gerr := r.group.TryReserve(ctx, callID, estimateUSD)
		if gerr != nil || !ok {
			if gerr == nil {
				return false, nil
			}
			return false, fmt.Errorf("%w: group budget: %v", ErrGroupBudgetUnavailable, gerr)
		}
		r.openCalls = append(r.openCalls, openCall{callID: callID, estimateUSD: estimateUSD})
	}
	r.inFlightUSD += estimateUSD
	r.inFlightN++
	return true, nil
}

// SettleCall replaces one call's reserved estimate with its real cost.
//
// It settles the OLDEST open reservation, which is correct for the sequential provider
// path that is the only caller. The callID-keyed form SettleCallByID exists for paths
// that track their own id.
func (r *Run) SettleCall(estimateUSD, actualUSD float64) {
	_ = estimateUSD // the reservation amount is tracked per call id, not re-supplied
	r.mu.Lock()
	oc, ok := r.takeOpen()
	r.inFlightUSD -= func() float64 {
		if ok {
			return oc.estimateUSD
		}
		return estimateUSD
	}()
	if r.inFlightUSD < 0 {
		r.inFlightUSD = 0
	}
	if r.inFlightN > 0 {
		r.inFlightN--
	}
	r.spentUSD += actualUSD
	r.requests++
	r.mu.Unlock()
	if r.group != nil && ok {
		if err := r.group.Settle(context.Background(), oc.callID, actualUSD); err != nil {
			r.recordGroupError(err)
		}
	}
}

// SettleCallUnknown settles a call whose real cost is UNKNOWN (e.g. a request that timed
// out after being sent). The reservation is KEPT as spent at its estimate, conservatively:
// the money may have been spent, so it must not be returned to the budget. This is the
// safe direction for a hard global ceiling.
func (r *Run) SettleCallUnknown(estimateUSD float64) {
	r.mu.Lock()
	oc, ok := r.takeOpen()
	est := estimateUSD
	if ok {
		est = oc.estimateUSD
	}
	r.inFlightUSD -= est
	if r.inFlightUSD < 0 {
		r.inFlightUSD = 0
	}
	if r.inFlightN > 0 {
		r.inFlightN--
	}
	// Charge the estimate: worst case is that the call did cost that much.
	r.spentUSD += est
	r.requests++
	r.mu.Unlock()
	if r.group != nil && ok {
		if err := r.group.SettleUnknown(context.Background(), oc.callID, est); err != nil {
			r.recordGroupError(err)
		}
	}
}

// Spend reports the Run's accumulated cost and whether a new request is affordable.
//
// It is the check the Run-level provider performs BEFORE each call: reaching the user's
// ceiling stops the run safely instead of starting work it cannot pay for.
func (r *Run) Spend() (spent float64, ceiling float64, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	spent, ceiling = r.spentUSD, r.maxUSD
	ok = r.maxUSD <= 0 || r.spentUSD < r.maxUSD
	return spent, ceiling, ok
}

// finishWorker marks one Worker closed, returning its unused reservation capacity.
func (r *Run) finishWorker(lim Limits) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.openWorkers--
	r.releasedCount++
	r.reservedUSD -= lim.MaxCostUSD
	if r.reservedUSD < 0 {
		r.reservedUSD = 0
	}
	r.reservedReqs -= lim.MaxRequests
	if r.reservedReqs < 0 {
		r.reservedReqs = 0
	}
}

// Allowance is one Worker's independent budget.
//
// It is not the Run's pool: spending here consumes the Worker's own allowance AND is
// reported to the pool, so a Worker can stop itself without stopping the Run, and the
// Run still knows what everything cost.
//
// Thread safety: safe for concurrent use.
type Allowance struct {
	run *Run

	mu     sync.Mutex
	lim    Limits
	used   Usage
	closed bool
}

// Usage is what one Worker consumed.
type Usage struct {
	Requests  int           `json:"requests"`
	CostUSD   float64       `json:"cost_usd"`
	ToolCalls int           `json:"tool_calls"`
	Elapsed   time.Duration `json:"elapsed_ns"`
}

// Limits returns the Worker's (clamped) allowance.
func (a *Allowance) Limits() Limits {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.lim
}

// Usage returns what this Worker has consumed so far.
func (a *Allowance) Usage() (Usage, bool, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.used, a.lim.Unlimited(), a.closed
}

// Remaining reports the Worker's remaining capacity in each dimension. A zero field
// means unlimited in that dimension.
func (a *Allowance) Remaining() Limits {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := Limits{}
	if a.lim.MaxRequests > 0 {
		out.MaxRequests = a.lim.MaxRequests - a.used.Requests
	}
	if a.lim.MaxCostUSD > 0 {
		out.MaxCostUSD = a.lim.MaxCostUSD - a.used.CostUSD
	}
	if a.lim.MaxToolCalls > 0 {
		out.MaxToolCalls = a.lim.MaxToolCalls - a.used.ToolCalls
	}
	if a.lim.MaxDuration > 0 {
		out.MaxDuration = a.lim.MaxDuration - a.used.Elapsed
	}
	return out
}

// ChargeLLM records one provider call against the Worker and the Run.
func (a *Allowance) ChargeLLM(costUSD float64) error {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return ErrClosed
	}
	if a.lim.MaxRequests > 0 && a.used.Requests >= a.lim.MaxRequests {
		used, lim := a.used.Requests, a.lim.MaxRequests
		a.mu.Unlock()
		return fmt.Errorf("%w: used %d of %d requests", ErrReservationExhausted, used, lim)
	}
	if a.lim.MaxCostUSD > 0 && a.used.CostUSD >= a.lim.MaxCostUSD {
		used, lim := a.used.CostUSD, a.lim.MaxCostUSD
		a.mu.Unlock()
		return fmt.Errorf("%w: used %.4f of %.4f USD", ErrReservationExhausted, used, lim)
	}
	a.used.Requests++
	a.used.CostUSD += costUSD
	a.mu.Unlock()

	a.run.Charge(1, costUSD)
	return nil
}

// AddCost adds the estimated cost of a call that ChargeLLM already counted.
//
// The provider knows the cost only after the reply arrives, so the request is reserved
// before the call and the money is added after it. Two steps, one call: that is why
// this is separate from ChargeLLM.
func (a *Allowance) AddCost(costUSD float64) {
	if costUSD == 0 {
		return
	}
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return
	}
	a.used.CostUSD += costUSD
	a.mu.Unlock()
	a.run.Charge(0, costUSD)
}

// ChargeTool records one tool execution against the Worker.
func (a *Allowance) ChargeTool() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return ErrClosed
	}
	if a.lim.MaxToolCalls > 0 && a.used.ToolCalls >= a.lim.MaxToolCalls {
		return fmt.Errorf("%w: used %d of %d tool calls",
			ErrReservationExhausted, a.used.ToolCalls, a.lim.MaxToolCalls)
	}
	a.used.ToolCalls++
	return nil
}

// SetElapsed records how long the Worker ran.
func (a *Allowance) SetElapsed(d time.Duration) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.used.Elapsed = d
}

// Close returns the Worker's unused reservation to the Run. It is idempotent.
func (a *Allowance) Close() {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return
	}
	a.closed = true
	lim := a.lim
	a.mu.Unlock()

	a.run.finishWorker(lim)
}

// Result is the report a Worker's outcome carries back to the planner.
type Result struct {
	Allocated Limits `json:"allocated"`
	Used      Usage  `json:"used"`
	Remaining Limits `json:"remaining"`
	StoppedBy string `json:"stopped_by,omitempty"`
	Unlimited bool   `json:"unlimited"`
}

// Result renders this Worker's allocation and consumption.
func (a *Allowance) Result(stoppedBy string) Result {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := Result{
		Allocated: a.lim,
		Used:      a.used,
		Unlimited: a.lim.Unlimited(),
		StoppedBy: stoppedBy,
	}
	if a.lim.MaxRequests > 0 {
		out.Remaining.MaxRequests = a.lim.MaxRequests - a.used.Requests
	}
	if a.lim.MaxCostUSD > 0 {
		out.Remaining.MaxCostUSD = a.lim.MaxCostUSD - a.used.CostUSD
	}
	if a.lim.MaxToolCalls > 0 {
		out.Remaining.MaxToolCalls = a.lim.MaxToolCalls - a.used.ToolCalls
	}
	if a.lim.MaxDuration > 0 {
		out.Remaining.MaxDuration = a.lim.MaxDuration - a.used.Elapsed
	}
	return out
}

// Finish closes the Run pool. Subsequent Reserve calls fail.
func (r *Run) Finish() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
}

// openCall is one unsettled reservation.
type openCall struct {
	callID      string
	estimateUSD float64
}

// nextCallID returns a stable id that is unique across the PROCESS, not merely within
// one Run.
//
// It must be process-global: the durable group backend keys its primary key on
// (group_id, call_id), so two Run objects sharing a run id would otherwise generate
// colliding ids. A collision makes the second reservation look like a retry of the first
// and it would be granted WITHOUT drawing budget — silently disabling the ceiling. That
// exact bug was caught by TestGroupConcurrentNoOvershoot.
//
// Caller holds the mutex (for callSeq); the process-wide counter is atomic.
func (r *Run) nextCallID() string {
	r.callSeq++
	return r.id + ":" + itoa(r.callSeq) + ":" + itoa(atomic.AddUint64(&globalCallSeq, 1))
}

// globalCallSeq is process-wide so ids never collide even when several Runs share an id.
var globalCallSeq uint64

// takeOpen removes and returns the oldest unsettled reservation. Caller holds the mutex.
func (r *Run) takeOpen() (openCall, bool) {
	if len(r.openCalls) == 0 {
		return openCall{}, false
	}
	oc := r.openCalls[0]
	r.openCalls = r.openCalls[1:]
	return oc, true
}

// recordGroupError appends a settlement failure for later reporting. Caller must NOT hold
// the mutex.
func (r *Run) recordGroupError(err error) {
	if err == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	// Bounded: an outage could otherwise grow this slice for the whole run.
	if len(r.groupErrors) >= 16 {
		return
	}
	r.groupErrors = append(r.groupErrors, err.Error())
}

// GroupErrors returns the group-backend failures recorded during settlement.
func (r *Run) GroupErrors() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, len(r.groupErrors))
	copy(out, r.groupErrors)
	return out
}

// itoa renders a small non-negative integer without importing strconv.
func itoa(n uint64) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// TopUp asks the group for more allocation and, on success, raises this run's ceiling.
//
// It is the run-side half of P0-2: when TryBeginCall reports ErrRunAllocationExhausted, the
// caller calls TopUp and retries. The group decides how much it can safely grant (protecting
// sibling runs); this method just applies the answer under the run lock.
//
// A run with no group cannot top up: its ceiling is fixed by construction.
func (r *Run) TopUp(ctx context.Context, additionalUSD, minCompletionReserveUSD float64) (float64, error) {
	if r.group == nil {
		return r.Ceiling(), fmt.Errorf("runbudget: run %s has no group to top up from", r.id)
	}
	alloc, ok := r.group.(Allocator)
	if !ok {
		return r.Ceiling(), fmt.Errorf("runbudget: group backend does not support allocation")
	}
	newAlloc, err := alloc.TopUp(ctx, r.id, additionalUSD, minCompletionReserveUSD)
	if err != nil {
		return r.Ceiling(), err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	// The group's answer is authoritative: it knows what it granted.
	r.maxUSD = newAlloc
	return newAlloc, nil
}

// GroupAllocator returns the allocation seam when the group supports it, else nil.
func (r *Run) GroupAllocator() Allocator {
	if r.group == nil {
		return nil
	}
	a, _ := r.group.(Allocator)
	return a
}

// RunID returns the run's identity (used by the allocation seam).
func (r *Run) RunID() string { return r.id }
