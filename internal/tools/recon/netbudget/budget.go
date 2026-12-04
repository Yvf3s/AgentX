// Package netbudget enforces the three-tier network budget for reconnaissance tools.
//
// Tiers:
//
//	Default  — what a run gets when the operator says nothing.
//	Run      — a per-run adjustment the operator asked for (via MainAgent).
//	Hard     — the absolute ceiling the code never exceeds.
//
// The model can request a Run tier change; it can never exceed Hard, and it can
// never change Default. Every check happens in Go, before the network call, so no
// combination of retries, extra Workers, or split tasks can exceed the budget.
//
// This covers NETWORK resources only. LLM spending is handled separately by
// internal/llm/llmbudget; the two are deliberately not merged, because they bound
// different things and are adjusted by different operators.
package netbudget

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Errors returned by this package.
var (
	// ErrRequestBudgetExhausted reports that the run used all its network requests.
	ErrRequestBudgetExhausted = errors.New("netbudget: network request budget exhausted")
	// ErrConcurrencyExhausted reports that the concurrency slots are all busy.
	ErrConcurrencyExhausted = errors.New("netbudget: concurrency slots exhausted")
	// ErrOverHardLimit reports a requested budget above the hard ceiling.
	ErrOverHardLimit = errors.New("netbudget: request exceeds hard limit")
	// ErrInvalidBudget reports an out-of-range or malformed budget value.
	ErrInvalidBudget = errors.New("netbudget: invalid budget value")
	// ErrRateLimited reports that the per-host rate was exceeded.
	ErrRateLimited = errors.New("netbudget: per-host rate limit exceeded")
	// ErrPhaseBudgetExhausted reports that a PHASE used its own sub-budget while the
	// run's global budget may still have room. It is DISTINCT from
	// ErrRequestBudgetExhausted so a caller can tell "this phase is done" from "the whole
	// run is out of network requests".
	ErrPhaseBudgetExhausted = errors.New("netbudget: phase request budget exhausted")
)

// Phase is a stage of a run's network work. Each phase has its own sub-budget so a
// greedy phase (e.g. discovery) cannot starve the others (exploration, verification),
// while all phases still share the run's single hard ceiling.
type Phase string

const (
	// PhaseDiscovery is endpoint/attack-surface discovery.
	PhaseDiscovery Phase = "discovery"
	// PhaseExploration is active probing/exploitation of discovered endpoints.
	PhaseExploration Phase = "exploration"
	// PhaseVerification is re-probing to confirm a candidate finding.
	PhaseVerification Phase = "verification"
)

// PhaseCaps bounds each phase's network requests. Zero means "no per-phase cap" (only the
// run ceiling applies). The SUM of caps may exceed the run ceiling on purpose: the run
// ceiling is the hard outer bound, and a phase that finishes early frees its unused share
// for other phases — but no phase can push the run past its global ceiling.
type PhaseCaps struct {
	Discovery    int
	Exploration  int
	Verification int
}

// DefaultPhaseCaps is the split after T8 raised the run tier to 80.
//
// Discovery gets 32 (it enumerates the surface: root, robots, sitemap and a wordlist; the
// T6-02-C2b evidence was that even 16 could not reach routes at wordlist positions 10-12 on
// a larger site). Exploration gets 48 — this is the deliberate change of emphasis: on a real
// target the expensive part is not FINDING endpoints but PROBING them with parameter
// variants (LFI needs several payload shapes, SQLi needs a differential pair, IDOR needs
// two object ids). The old 16/4 split starved exactly that step. Verification keeps 0:
// it reads stored evidence and needs no network.
//
// 32+48+0 == the default 80-request run ceiling, so the phases together still cannot exceed
// it. A phase that finishes early frees its unused share (the run ceiling is the outer
// bound, not the sum of caps).
func DefaultPhaseCaps() PhaseCaps {
	return PhaseCaps{Discovery: 32, Exploration: 48, Verification: 0}
}

// PhaseRemaining returns how many requests the phase may still make (0 for an uncapped
// or exhausted phase). It is advisory: the authoritative check is in AcquirePhase.
func (p PhaseCaps) PhaseRemaining(phase Phase, used int) int {
	cap := p.capFor(phase)
	if cap <= 0 {
		return 0
	}
	if used >= cap {
		return 0
	}
	return cap - used
}

// capFor returns the cap for a phase (0 = uncapped).
func (p PhaseCaps) capFor(phase Phase) int {
	switch phase {
	case PhaseDiscovery:
		return p.Discovery
	case PhaseExploration:
		return p.Exploration
	case PhaseVerification:
		return p.Verification
	default:
		return 0
	}
}

// Limits is one concrete budget tier.
type Limits struct {
	// Concurrency is the maximum simultaneous network calls.
	Concurrency int
	// RequestTimeout bounds a single network exchange.
	RequestTimeout time.Duration
	// RequestsPerRun bounds total network requests for the whole run.
	RequestsPerRun int
	// PerHostPerSecond bounds requests to one host per second.
	PerHostPerSecond int
	// MaxResponseBytes bounds a response body.
	MaxResponseBytes int64
}

// Defaults is the tier a run starts with.
//
// T8 raised RequestsPerRun from 20 to 80 after a real-target pilot: 20 was sized for a
// scripted fake run, and an autonomous worker against a real target spent the whole tier
// on discovery plus a handful of probes, then every later http_probe failed with
// "network request budget exhausted: used 20 of 20" and the run died as tool_failed.
// The tier is still a CEILING enforced before any dial, not a target: a run that finishes
// in 6 requests still finishes in 6.
func Defaults() Limits {
	return Limits{
		// Concurrency 4: the Planner now dispatches several intents at once, and each
		// worker probes independently. Two was sized for a single sequential worker.
		Concurrency: 4,
		// RequestTimeout 15s: measured on a real target, the FIRST request to a host
		// (cold DNS + TLS) took 96s wall clock while identical follow-ups took 1-10s. The
		// per-request budget was 5s, so that first call was spending its time being retried
		// rather than being slow once. 15s covers a cold start without letting a dead host
		// stall a run.
		RequestTimeout:   15 * time.Second,
		RequestsPerRun:   80,
		PerHostPerSecond: 1,
		MaxResponseBytes: 1 << 20, // 1 MiB
	}
}

// Hard is the absolute ceiling. No run budget may exceed any field.
//
// Route B ("thinking Kali"): these are THROTTLES, not the security boundary. The boundary
// is the container egress allow-list; a run that can only reach its authorized target has
// no reason to be capped at 200 requests or 5/s. Raised so a real scan (nmap full port,
// ffuf large wordlist, sqlmap tamper sweep) is not cut off. The per-host rate limit is
// kept moderate so the tool does not DoS the one target it IS allowed to reach.
func Hard() Limits {
	return Limits{
		Concurrency:      32,
		RequestTimeout:   60 * time.Second,
		RequestsPerRun:   5000,
		PerHostPerSecond: 50,
		MaxResponseBytes: 50 << 20, // 50 MiB
	}
}

// Field names a single budget dimension, so a change request can be validated
// field by field instead of as an opaque blob.
type Field string

// The adjustable fields.
const (
	FieldConcurrency      Field = "concurrency"
	FieldRequestTimeout   Field = "request_timeout"
	FieldRequestsPerRun   Field = "requests_per_run"
	FieldPerHostPerSecond Field = "per_host_per_second"
	FieldMaxResponseBytes Field = "max_response_bytes"
)

// Change is one requested budget adjustment.
type Change struct {
	// Field is the dimension being changed.
	Field Field
	// Int is the new value for count-like fields.
	Int int
	// Duration is the new value for time-like fields.
	Duration time.Duration
}

// Apply returns a new Limits with the change applied, or an error when the value is
// invalid or above the hard ceiling.
//
// Validation is total: a change that would exceed Hard, go below 1, or is for an
// unknown field is rejected, and the caller gets a message it can show the operator.
func (l Limits) Apply(c Change) (Limits, error) {
	hard := Hard()
	out := l

	switch c.Field {
	case FieldConcurrency:
		if c.Int < 1 {
			return Limits{}, fmt.Errorf("%w: concurrency must be >= 1, got %d", ErrInvalidBudget, c.Int)
		}
		if c.Int > hard.Concurrency {
			return Limits{}, fmt.Errorf("%w: concurrency %d exceeds the hard limit %d",
				ErrOverHardLimit, c.Int, hard.Concurrency)
		}
		out.Concurrency = c.Int

	case FieldRequestsPerRun:
		if c.Int < 1 {
			return Limits{}, fmt.Errorf("%w: requests_per_run must be >= 1, got %d", ErrInvalidBudget, c.Int)
		}
		if c.Int > hard.RequestsPerRun {
			return Limits{}, fmt.Errorf("%w: requests_per_run %d exceeds the hard limit %d",
				ErrOverHardLimit, c.Int, hard.RequestsPerRun)
		}
		out.RequestsPerRun = c.Int

	case FieldPerHostPerSecond:
		if c.Int < 1 {
			return Limits{}, fmt.Errorf("%w: per_host_per_second must be >= 1, got %d", ErrInvalidBudget, c.Int)
		}
		if c.Int > hard.PerHostPerSecond {
			return Limits{}, fmt.Errorf("%w: per_host_per_second %d exceeds the hard limit %d",
				ErrOverHardLimit, c.Int, hard.PerHostPerSecond)
		}
		out.PerHostPerSecond = c.Int

	case FieldRequestTimeout:
		if c.Duration < time.Millisecond {
			return Limits{}, fmt.Errorf("%w: request_timeout must be >= 1ms, got %s", ErrInvalidBudget, c.Duration)
		}
		if c.Duration > hard.RequestTimeout {
			return Limits{}, fmt.Errorf("%w: request_timeout %s exceeds the hard limit %s",
				ErrOverHardLimit, c.Duration, hard.RequestTimeout)
		}
		out.RequestTimeout = c.Duration

	case FieldMaxResponseBytes:
		if c.Int < 1024 {
			return Limits{}, fmt.Errorf("%w: max_response_bytes must be >= 1024, got %d", ErrInvalidBudget, c.Int)
		}
		if int64(c.Int) > hard.MaxResponseBytes {
			return Limits{}, fmt.Errorf("%w: max_response_bytes %d exceeds the hard limit %d",
				ErrOverHardLimit, c.Int, hard.MaxResponseBytes)
		}
		out.MaxResponseBytes = int64(c.Int)

	default:
		return Limits{}, fmt.Errorf("%w: unknown field %q", ErrInvalidBudget, c.Field)
	}
	return out, nil
}

// Report is the observable budget state for one run.
type Report struct {
	RunID       string       `json:"run_id"`
	Effective   Limits       `json:"effective"`
	Hard        Limits       `json:"hard"`
	Requests    int          `json:"requests_used"`
	Adjustments []Adjustment `json:"adjustments,omitempty"`
}

// Adjustment records one applied change for audit.
type Adjustment struct {
	Field Field     `json:"field"`
	Note  string    `json:"note"`
	At    time.Time `json:"at"`
}

// Run is the live budget for one run.
//
// Thread safety: safe for concurrent use; all fields are mutex-protected.
// Ownership: owns no goroutines.
type Run struct {
	runID string
	now   func() time.Time

	mu       sync.Mutex
	limits   Limits
	used     int
	inFlight int
	// phaseCaps bounds each phase; phaseUsed counts requests per phase. Both are
	// guarded by mu. A phase cap of 0 means uncapped (only the run ceiling applies).
	phaseCaps  PhaseCaps
	phaseUsed  map[Phase]int
	lastByHost map[string]time.Time
	adjust     []Adjustment
	// waiters serialize per-host rate limiting without holding the mutex.
	hostLocks map[string]*sync.Mutex
}

// NewRun creates a run budget starting at the Default tier.
func NewRun(runID string) *Run {
	return &Run{
		runID:      runID,
		now:        time.Now,
		limits:     Defaults(),
		phaseCaps:  DefaultPhaseCaps(),
		phaseUsed:  make(map[Phase]int),
		lastByHost: make(map[string]time.Time),
		hostLocks:  make(map[string]*sync.Mutex),
	}
}

// Limits returns the current effective limits.
func (r *Run) Limits() Limits {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.limits
}

// SetPhaseCaps sets the per-phase sub-budgets. It must be called before the run starts.
func (r *Run) SetPhaseCaps(c PhaseCaps) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.phaseCaps = c
}

// PhaseUsage reports how many requests each phase has consumed.
func (r *Run) PhaseUsage() map[Phase]int {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[Phase]int, len(r.phaseUsed))
	for k, v := range r.phaseUsed {
		out[k] = v
	}
	return out
}

// PhaseRemaining returns how many requests this phase may still make, bounded by BOTH the
// phase cap and the run's global remaining budget.
func (r *Run) PhaseRemaining(phase Phase) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	a := r.phaseCaps.PhaseRemaining(phase, r.phaseUsed[phase])
	b := r.limits.RequestsPerRun - r.used
	if b < 0 {
		b = 0
	}
	if a == 0 {
		return b // phase uncapped or exhausted; global limit governs
	}
	if b < a {
		return b
	}
	return a
}

// Adjust applies an operator-requested change to THIS run.
//
// It does not touch the Default tier: a run adjustment must not silently alter what
// the next run starts with.
func (r *Run) Adjust(c Change, note string) (Limits, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	next, err := r.limits.Apply(c)
	if err != nil {
		return r.limits, err
	}
	r.limits = next
	r.adjust = append(r.adjust, Adjustment{Field: c.Field, Note: note, At: r.now()})
	return next, nil
}

// Acquire reserves one network request and one concurrency slot in the EXPLORATION phase.
// It is the backward-compatible default; callers that know their phase should use
// AcquirePhase so the per-phase sub-budget is enforced.
//
// It returns a release function that MUST be called. The request count is consumed
// permanently (a failed call still used a request); the slot is released.
func (r *Run) Acquire(ctx context.Context, host string) (func(), error) {
	return r.AcquirePhase(ctx, host, PhaseExploration)
}

// AcquirePhase reserves one network request for a specific PHASE and one concurrency
// slot. It enforces BOTH the phase's own sub-budget and the run's global ceiling,
// atomically under the run mutex, so concurrent callers cannot overshoot either.
//
// A phase-cap refusal returns ErrPhaseBudgetExhausted (the phase is done; the run may
// still have room for other phases). A global refusal returns ErrRequestBudgetExhausted.
func (r *Run) AcquirePhase(ctx context.Context, host string, phase Phase) (func(), error) {
	// Per-host rate limiting is serialized per host so two concurrent calls to the
	// same host cannot both pass the interval check. The lock is held only for the
	// rate decision and the reservation, NOT for the sleep: holding it across the
	// wait would serialize the whole acquire and make the post-wait re-check dead
	// code.
	hostLock := r.hostLock(host)
	hostLock.Lock()
	// hostHeld tracks whether hostLock is currently held, so every return path
	// releases it exactly once. A leaked host lock wedges that host forever.
	hostHeld := true
	releaseHost := func() {
		if hostHeld {
			hostHeld = false
			hostLock.Unlock()
		}
	}
	defer releaseHost()

	r.mu.Lock()
	if r.used >= r.limits.RequestsPerRun {
		limits := r.limits
		r.mu.Unlock()
		return nil, fmt.Errorf("%w: used %d of %d", ErrRequestBudgetExhausted, r.used, limits.RequestsPerRun)
	}
	if cap := r.phaseCaps.capFor(phase); cap > 0 && r.phaseUsed[phase] >= cap {
		used := r.phaseUsed[phase]
		r.mu.Unlock()
		return nil, fmt.Errorf("%w: phase %s used %d of %d", ErrPhaseBudgetExhausted, phase, used, cap)
	}
	if r.inFlight >= r.limits.Concurrency {
		// Copy before unlocking: fmt.Errorf arguments are evaluated AFTER the
		// Unlock call returns, so reading r.inFlight in the same expression races
		// with a concurrent release.
		inflight, max := r.inFlight, r.limits.Concurrency
		r.mu.Unlock()
		return nil, fmt.Errorf("%w: %d of %d in flight", ErrConcurrencyExhausted, inflight, max)
	}

	// Rate check against the last permitted call to this host.
	interval := time.Second / time.Duration(r.limits.PerHostPerSecond)
	if last, ok := r.lastByHost[host]; ok {
		if wait := interval - r.now().Sub(last); wait > 0 {
			r.mu.Unlock()
			// Release the per-host lock across the sleep so other callers to the same
			// host can queue and contend for the remaining budget.
			releaseHost()
			timer := time.NewTimer(wait)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				// r.mu and hostLock are NOT held here.
				return nil, ctx.Err()
			}
			hostLock.Lock()
			hostHeld = true
			r.mu.Lock()
			// Re-check after waiting: another caller may have consumed the slot.
			if r.used >= r.limits.RequestsPerRun {
				used, max := r.used, r.limits.RequestsPerRun
				r.mu.Unlock()
				return nil, fmt.Errorf("%w: used %d of %d", ErrRequestBudgetExhausted, used, max)
			}
			if cap := r.phaseCaps.capFor(phase); cap > 0 && r.phaseUsed[phase] >= cap {
				used := r.phaseUsed[phase]
				r.mu.Unlock()
				return nil, fmt.Errorf("%w: phase %s used %d of %d", ErrPhaseBudgetExhausted, phase, used, cap)
			}
			if r.inFlight >= r.limits.Concurrency {
				r.mu.Unlock()
				return nil, fmt.Errorf("%w: concurrency full", ErrConcurrencyExhausted)
			}
		}
	}

	r.used++
	r.phaseUsed[phase]++
	r.inFlight++
	r.lastByHost[host] = r.now()
	r.mu.Unlock()
	releaseHost()

	// released is captured per-Acquire so a double release from the same caller is a
	// no-op. It is a plain bool guarded by r.mu: the decrement and the flag flip must
	// be one critical section, otherwise two goroutines can each decrement and the
	// slot count drifts below zero.
	released := false
	release := func() {
		r.mu.Lock()
		if !released {
			released = true
			r.inFlight--
		}
		r.mu.Unlock()
	}
	return release, nil
}

// hostLock returns the per-host mutex, creating it if needed.
func (r *Run) hostLock(host string) *sync.Mutex {
	r.mu.Lock()
	defer r.mu.Unlock()
	l, ok := r.hostLocks[host]
	if !ok {
		l = &sync.Mutex{}
		r.hostLocks[host] = l
	}
	return l
}

// Report returns the current state for audit and the UI.
func (r *Run) Report() Report {
	r.mu.Lock()
	defer r.mu.Unlock()
	return Report{
		RunID:       r.runID,
		Effective:   r.limits,
		Hard:        Hard(),
		Requests:    r.used,
		Adjustments: append([]Adjustment(nil), r.adjust...),
	}
}

// Remaining returns how many requests are left.
func (r *Run) Remaining() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := r.limits.RequestsPerRun - r.used
	if n < 0 {
		return 0
	}
	return n
}

// Registry holds one Run budget per run id.
//
// Thread safety: safe for concurrent use.
//
// Ownership: owns no goroutines. Entries are retained until the run that owns them
// finishes: a long-lived process (the cockpit `serve`) creates a run per operator
// request, so keeping every budget forever would grow without bound. Release is the
// caller's signal that the run ended; forgetting to call it costs memory, never
// correctness, because a released run that starts again simply gets a fresh budget.
type Registry struct {
	mu   sync.Mutex
	runs map[string]*Run
}

// NewRegistry builds an empty registry.
func NewRegistry() *Registry { return &Registry{runs: make(map[string]*Run)} }

// Release drops the budget for a finished run. It is idempotent and safe to call for
// a run that never had a budget.
func (g *Registry) Release(runID string) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.runs, runID)
}

// Len reports how many run budgets are retained, for diagnostics and tests.
func (g *Registry) Len() int {
	if g == nil {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.runs)
}

// Run returns the budget for a run, creating it at the Default tier if absent.
func (g *Registry) Run(runID string) *Run {
	g.mu.Lock()
	defer g.mu.Unlock()
	if r, ok := g.runs[runID]; ok {
		return r
	}
	r := NewRun(runID)
	g.runs[runID] = r
	return r
}
