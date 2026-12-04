// Package limits implements the approved concurrency bounds (ADR-0006 P2-7).
//
// Approved defaults:
//
//	single-run LLM concurrency   3
//	global LLM concurrency       8
//	single-run tool concurrency  5
//	global tool concurrency     12
//	one active Planner per run
//
// Every limit is configurable; the defaults are only what an unconfigured
// process gets. All limits are enforced with bounded semaphores, so a caller
// blocks (with context cancellation) rather than spawning unbounded work.
package limits

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

// Errors returned by this package.
var (
	// ErrPlannerBusy reports that a run already has an active planner.
	ErrPlannerBusy = errors.New("limits: a planner is already active for this run")
	// ErrInvalidConfig reports an unusable configuration.
	ErrInvalidConfig = errors.New("limits: invalid configuration")
)

// Config holds the concurrency bounds. Zero means "use the default".
type Config struct {
	RunLLM       int
	GlobalLLM    int
	RunTool      int
	GlobalTool   int
	AllowPlanner bool // retained for symmetry; planner exclusivity is always on
}

// Defaults are the approved values.
func Defaults() Config {
	return Config{RunLLM: 3, GlobalLLM: 8, RunTool: 5, GlobalTool: 12}
}

// Normalize fills zero fields with defaults and rejects negatives or a per-run
// limit larger than its global counterpart (which would make the global bound
// meaningless).
func (c Config) Normalize() (Config, error) {
	d := Defaults()
	if c.RunLLM == 0 {
		c.RunLLM = d.RunLLM
	}
	if c.GlobalLLM == 0 {
		c.GlobalLLM = d.GlobalLLM
	}
	if c.RunTool == 0 {
		c.RunTool = d.RunTool
	}
	if c.GlobalTool == 0 {
		c.GlobalTool = d.GlobalTool
	}
	switch {
	case c.RunLLM < 1 || c.GlobalLLM < 1 || c.RunTool < 1 || c.GlobalTool < 1:
		return Config{}, fmt.Errorf("%w: all limits must be >= 1", ErrInvalidConfig)
	case c.RunLLM > c.GlobalLLM:
		return Config{}, fmt.Errorf("%w: run LLM limit %d exceeds global %d", ErrInvalidConfig, c.RunLLM, c.GlobalLLM)
	case c.RunTool > c.GlobalTool:
		return Config{}, fmt.Errorf("%w: run tool limit %d exceeds global %d", ErrInvalidConfig, c.RunTool, c.GlobalTool)
	}
	return c, nil
}

// Limiter enforces the bounds. One Limiter is shared by the whole process.
//
// Thread safety: safe for concurrent use.
// Ownership: owns no goroutines; semaphores are released by the caller's defer.
type Limiter struct {
	cfg Config

	globalLLM  chan struct{}
	globalTool chan struct{}

	mu      sync.Mutex
	runLLM  map[string]chan struct{}
	runTool map[string]chan struct{}
	// planners holds the run ids that currently have an active planner.
	planners map[string]struct{}
}

// New builds a Limiter from a configuration.
func New(cfg Config) (*Limiter, error) {
	norm, err := cfg.Normalize()
	if err != nil {
		return nil, err
	}
	return &Limiter{
		cfg:        norm,
		globalLLM:  make(chan struct{}, norm.GlobalLLM),
		globalTool: make(chan struct{}, norm.GlobalTool),
		runLLM:     make(map[string]chan struct{}),
		runTool:    make(map[string]chan struct{}),
		planners:   make(map[string]struct{}),
	}, nil
}

// Config returns the normalized configuration.
func (l *Limiter) Config() Config { return l.cfg }

// AcquireLLM blocks until a global and a per-run LLM slot are available, or ctx
// ends. The returned release must be called exactly once.
//
// Order matters: the per-run slot is taken first, then the global one. Taking the
// global slot first would let one run hold global capacity while waiting for its
// own slot, starving other runs.
func (l *Limiter) AcquireLLM(ctx context.Context, runID string) (func(), error) {
	runSem := l.runSem(runID, l.runLLM, l.cfg.RunLLM)
	if err := acquire(ctx, runSem); err != nil {
		return nil, err
	}
	if err := acquire(ctx, l.globalLLM); err != nil {
		<-runSem
		return nil, err
	}
	return func() {
		<-l.globalLLM
		<-runSem
	}, nil
}

// AcquireTool is the tool-execution counterpart of AcquireLLM.
func (l *Limiter) AcquireTool(ctx context.Context, runID string) (func(), error) {
	runSem := l.runSem(runID, l.runTool, l.cfg.RunTool)
	if err := acquire(ctx, runSem); err != nil {
		return nil, err
	}
	if err := acquire(ctx, l.globalTool); err != nil {
		<-runSem
		return nil, err
	}
	return func() {
		<-l.globalTool
		<-runSem
	}, nil
}

// AcquirePlanner grants the single planner slot for a run. It returns
// ErrPlannerBusy when the run already has an active planner, which is how the
// "one active Planner per run" rule is enforced.
func (l *Limiter) AcquirePlanner(runID string) (func(), error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, busy := l.planners[runID]; busy {
		return nil, fmt.Errorf("%w: %s", ErrPlannerBusy, runID)
	}
	l.planners[runID] = struct{}{}
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			delete(l.planners, runID)
		})
	}, nil
}

// InFlight reports current occupancy, for diagnostics and tests.
type InFlight struct {
	GlobalLLM  int
	GlobalTool int
	RunLLM     map[string]int
	RunTool    map[string]int
	Planners   []string
}

// Snapshot returns the current occupancy.
func (l *Limiter) Snapshot() InFlight {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := InFlight{
		GlobalLLM:  len(l.globalLLM),
		GlobalTool: len(l.globalTool),
		RunLLM:     make(map[string]int, len(l.runLLM)),
		RunTool:    make(map[string]int, len(l.runTool)),
	}
	for id, sem := range l.runLLM {
		out.RunLLM[id] = len(sem)
	}
	for id, sem := range l.runTool {
		out.RunTool[id] = len(sem)
	}
	for id := range l.planners {
		out.Planners = append(out.Planners, id)
	}
	return out
}

// runSem returns (creating on first use) the per-run semaphore.
func (l *Limiter) runSem(runID string, table map[string]chan struct{}, size int) chan struct{} {
	l.mu.Lock()
	defer l.mu.Unlock()
	sem, ok := table[runID]
	if !ok {
		sem = make(chan struct{}, size)
		table[runID] = sem
	}
	return sem
}

// acquire takes one slot or returns ctx.Err().
func acquire(ctx context.Context, sem chan struct{}) error {
	select {
	case sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
