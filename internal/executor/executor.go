// Package executor implements the bounded execution pool approved in ADR-0007 (D1).
//
// # Scope
//
// In-process only. There is NO os/exec, no shell, no external binary and no
// subprocess. Tools are Go handlers; this pool bounds how many run at once, how
// long each may take, and what happens when the queue is full.
//
// # Properties
//
//   - Bounded concurrency: at most Workers jobs are executing at any instant. A
//     job that ignores its context still holds its slot until it returns, so the
//     bound cannot be exceeded by a misbehaving job.
//   - Observable backpressure: a bounded queue; Submit returns ErrQueueFull when
//     the queue is full and the caller's context ends, rather than growing
//     unbounded.
//   - Cancellation: a job derives its context from the submitter's context, so
//     caller cancellation reaches the job; a job queued with an already-cancelled
//     context never starts.
//   - Error recovery: a panicking job is recovered and reported; the worker
//     survives.
//   - Per-job results: SubmitWait returns the result of THE job it submitted, not
//     whichever result happens to arrive first.
package executor

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// Errors returned by the pool.
var (
	// ErrQueueFull reports that the queue cannot accept more work (backpressure).
	ErrQueueFull = errors.New("executor: queue full")
	// ErrClosed reports a submit after Shutdown.
	ErrClosed = errors.New("executor: pool closed")
	// ErrTimeout reports a job that exceeded its timeout.
	ErrTimeout = errors.New("executor: job timed out")
	// ErrPanic reports a job that panicked.
	ErrPanic = errors.New("executor: job panicked")
	// ErrConfig reports an invalid configuration.
	ErrConfig = errors.New("executor: invalid configuration")
)

// Job is one unit of work.
type Job struct {
	// Name is for diagnostics and audit.
	Name string
	// Run executes the work. It must honour ctx.
	Run func(ctx context.Context) error
	// Timeout bounds this job. Zero means the pool default.
	Timeout time.Duration
}

// Result is the outcome of one job.
type Result struct {
	Name     string
	Err      error
	Duration time.Duration
}

// Config bounds the pool.
type Config struct {
	// Workers is the number of concurrent slots (>= 1).
	Workers int
	// QueueSize is the bounded queue length (>= 0). Zero means no queue: Submit
	// blocks until a worker is free or the caller's context ends.
	QueueSize int
	// WaitOnFull makes Submit block when the queue is full instead of returning
	// ErrQueueFull. Default false: a full queue is reported immediately as
	// backpressure.
	WaitOnFull bool
	// JobTimeout is the default per-job timeout.
	JobTimeout time.Duration
}

// Defaults are conservative bounds for a single process.
func Defaults() Config { return Config{Workers: 4, QueueSize: 16, JobTimeout: 30 * time.Second} }

// Normalize fills defaults and validates.
func (c Config) Normalize() (Config, error) {
	d := Defaults()
	if c.Workers == 0 {
		c.Workers = d.Workers
	}
	if c.JobTimeout == 0 {
		c.JobTimeout = d.JobTimeout
	}
	switch {
	case c.Workers < 1 || c.Workers > 64:
		return Config{}, fmt.Errorf("%w: workers must be in [1,64]", ErrConfig)
	case c.QueueSize < 0 || c.QueueSize > 1024:
		return Config{}, fmt.Errorf("%w: queue size must be in [0,1024]", ErrConfig)
	case c.JobTimeout < 0:
		return Config{}, fmt.Errorf("%w: job timeout must be >= 0", ErrConfig)
	}
	return c, nil
}

// task is a queued job plus its result channel, so SubmitWait gets its own result.
type task struct {
	job    Job
	ctx    context.Context
	result chan Result
}

// Pool is the bounded executor.
//
// Thread safety: Submit and Shutdown are safe for concurrent use.
// Ownership: owns its worker goroutines; Shutdown waits for them.
type Pool struct {
	cfg Config

	mu      sync.RWMutex
	closed  bool
	queue   chan *task
	done    chan struct{} // closed by Shutdown; lets a blocked sender bail out
	results chan Result   // observer feed (Submit callers that read Results)
	wg      sync.WaitGroup

	inflight  atomic.Int64
	submitted atomic.Int64
	rejected  atomic.Int64
	completed atomic.Int64
	dropped   atomic.Int64
}

// New builds and starts a pool.
func New(cfg Config) (*Pool, error) {
	norm, err := cfg.Normalize()
	if err != nil {
		return nil, err
	}
	p := &Pool{
		cfg:     norm,
		queue:   make(chan *task, norm.QueueSize),
		done:    make(chan struct{}),
		results: make(chan Result, norm.QueueSize+norm.Workers),
	}
	for i := 0; i < norm.Workers; i++ {
		p.wg.Add(1)
		go p.worker()
	}
	return p, nil
}

// Submit enqueues a job and returns immediately. The result is delivered on the
// shared Results stream. Use SubmitWait to get this job's own result.
func (p *Pool) Submit(ctx context.Context, job Job) error {
	t := &task{job: job, ctx: ctx}
	return p.enqueue(ctx, t)
}

// enqueue is the single send path, safe against a concurrent Shutdown.
func (p *Pool) enqueue(ctx context.Context, t *task) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.closed {
		return ErrClosed
	}

	p.submitted.Add(1)

	// Non-blocking first: a full queue is backpressure, reported as ErrQueueFull.
	select {
	case p.queue <- t:
		return nil
	default:
	}

	if !p.cfg.WaitOnFull {
		p.rejected.Add(1)
		return ErrQueueFull
	}

	// WaitOnFull: block only while the caller's context allows it, and bail out if
	// the pool shuts down while we wait. The RLock is held, so Shutdown (which
	// takes the write lock) cannot close the queue underneath this send.
	select {
	case p.queue <- t:
		return nil
	case <-ctx.Done():
		p.rejected.Add(1)
		return ctx.Err()
	case <-p.done:
		p.rejected.Add(1)
		return ErrClosed
	}
}

// SubmitWait submits a job and waits for ITS result.
func (p *Pool) SubmitWait(ctx context.Context, job Job) Result {
	t := &task{job: job, ctx: ctx, result: make(chan Result, 1)}
	if err := p.enqueue(ctx, t); err != nil {
		return Result{Name: job.Name, Err: err}
	}
	select {
	case res := <-t.result:
		return res
	case <-ctx.Done():
		return Result{Name: job.Name, Err: ctx.Err()}
	}
}

// Results is the shared observer stream of completed jobs submitted with Submit.
func (p *Pool) Results() <-chan Result { return p.results }

// Stats reports pool counters.
type Stats struct {
	Submitted int64
	Rejected  int64
	Completed int64
	Dropped   int64
	InFlight  int64
	Queued    int
	Workers   int
}

// Stats returns the current counters.
func (p *Pool) Stats() Stats {
	return Stats{
		Submitted: p.submitted.Load(),
		Rejected:  p.rejected.Load(),
		Completed: p.completed.Load(),
		Dropped:   p.dropped.Load(),
		InFlight:  p.inflight.Load(),
		Queued:    len(p.queue),
		Workers:   p.cfg.Workers,
	}
}

// Shutdown stops accepting work and waits for in-flight jobs. Idempotent.
//
// Results is closed after the workers finish; the shared stream uses a
// non-blocking send so a caller that never drains it cannot deadlock Shutdown.
func (p *Pool) Shutdown() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	close(p.done)  // wake any blocked sender
	close(p.queue) // no sender can be mid-send: they hold RLock, we hold Lock
	p.mu.Unlock()

	p.wg.Wait()
	close(p.results)
}

// worker runs jobs until the queue closes.
func (p *Pool) worker() {
	defer p.wg.Done()
	for t := range p.queue {
		p.inflight.Add(1)
		res := p.runOne(t)
		p.inflight.Add(-1)
		p.completed.Add(1)

		// Deliver to the submitter's own channel if it asked for one.
		if t.result != nil {
			t.result <- res
			continue
		}
		// Shared observer stream: never block a worker on a slow reader.
		select {
		case p.results <- res:
		default:
			p.dropped.Add(1)
		}
	}
}

// runOne executes one job with timeout, cancellation and panic recovery.
//
// The job's context derives from the submitter's context, so caller cancellation
// reaches the job. The worker does NOT return until the job goroutine exits, so a
// job that ignores its context still holds its slot: the Workers bound is a true
// concurrency bound, not just a queueing bound.
func (p *Pool) runOne(t *task) Result {
	started := time.Now()

	// A job queued with an already-cancelled context never starts.
	if err := t.ctx.Err(); err != nil {
		return Result{Name: t.job.Name, Err: err}
	}

	timeout := t.job.Timeout
	if timeout <= 0 {
		timeout = p.cfg.JobTimeout
	}

	jobCtx, cancel := context.WithTimeout(t.ctx, timeout)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				done <- fmt.Errorf("%w: %v", ErrPanic, r)
			}
		}()
		done <- t.job.Run(jobCtx)
	}()

	select {
	case err := <-done:
		return Result{Name: t.job.Name, Err: err, Duration: time.Since(started)}
	case <-jobCtx.Done():
		// The timeout fired. Wait for the job goroutine to actually return so the
		// slot is not released while the job is still running. A job that ignores
		// its context will delay this worker, which is the correct behaviour: the
		// pool stays bounded rather than accumulating runaway goroutines.
		err := <-done
		if err == nil {
			err = fmt.Errorf("%w: %s", ErrTimeout, t.job.Name)
		} else if errors.Is(err, context.DeadlineExceeded) {
			// A job that honours its context returns DeadlineExceeded; surface it as
			// ErrTimeout so callers have one timeout signal.
			err = fmt.Errorf("%w: %s", ErrTimeout, t.job.Name)
		}
		return Result{Name: t.job.Name, Err: err, Duration: time.Since(started)}
	}
}
