package main

// Process-level run-control state for the Planner tools (T7-01-E):
//
//   - workerCancels: per (run, taskKey) cancel funcs, so kill_work can stop ONE
//     worker without touching the rest of the run.
//   - steerQueue:   per (run, taskKey) pending steering messages, drained by the
//     agent loop at the start of each round (see agent.Options.Steer).
//
// Both are process-wide (the cockpit creates a run per request) and keyed so runs
// never see each other's state. Entries are released when the run ends.

import (
	"context"
	"sync"

	"github.com/Yvf3s/agentx/internal/llm"
	"github.com/Yvf3s/agentx/internal/tools/shell"
)

// processShellManager is the process-wide interactive shell session manager
// (T7-01-F). It is set at registry assembly when a workspace is configured.
var processShellManager *shell.Manager

// workerControlRegistry holds per-run worker cancel funcs and steer queues.
type workerControlRegistry struct {
	mu      sync.Mutex
	cancels map[string]map[string]context.CancelFunc // runID -> taskKey -> cancel
	steers  map[string]map[string][]llm.Message      // runID -> taskKey -> messages
}

func newWorkerControlRegistry() *workerControlRegistry {
	return &workerControlRegistry{
		cancels: make(map[string]map[string]context.CancelFunc),
		steers:  make(map[string]map[string][]llm.Message),
	}
}

// processWorkerControl is the process-wide registry.
var processWorkerControl = newWorkerControlRegistry()

// registerWorker records a worker's cancel func and returns a release func.
func (r *workerControlRegistry) registerWorker(runID, taskKey string, cancel context.CancelFunc) func() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cancels[runID] == nil {
		r.cancels[runID] = make(map[string]context.CancelFunc)
	}
	r.cancels[runID][taskKey] = cancel
	return func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if m := r.cancels[runID]; m != nil {
			delete(m, taskKey)
			if len(m) == 0 {
				delete(r.cancels, runID)
			}
		}
	}
}

// killWorker cancels one worker. Returns true if a live worker was found.
func (r *workerControlRegistry) killWorker(runID, taskKey string) bool {
	r.mu.Lock()
	cancel := r.cancels[runID][taskKey]
	r.mu.Unlock()
	if cancel == nil {
		return false
	}
	cancel()
	return true
}

// killAllWorkers cancels every worker currently running for one run.
//
// WHY THIS EXISTS (T9)
// --------------------
// When the Planner proves the goal, the work is DONE. Any worker still probing is now
// spending the run's budget on a question that has been answered — and, worse, it may keep
// writing facts and findings that describe a target the run has already finished with.
//
// The reference behaviour is explicit about this: on goal-met the task is closed and every
// still-running worker is cancelled, recorded as `stopped` rather than `failed` because
// nothing went wrong. This registry is the only place that holds the cancel funcs, so the
// sweep belongs here.
//
// It returns how many workers it stopped, so the caller can record it.
func (r *workerControlRegistry) killAllWorkers(runID string) int {
	r.mu.Lock()
	cancels := make([]context.CancelFunc, 0, len(r.cancels[runID]))
	for _, c := range r.cancels[runID] {
		if c != nil {
			cancels = append(cancels, c)
		}
	}
	r.mu.Unlock()
	// Cancel OUTSIDE the lock: a cancel func runs the worker's deferred cleanup, which
	// calls back into this registry (unregister) and would deadlock under the lock.
	for _, c := range cancels {
		c()
	}
	return len(cancels)
}

// steerWorker queues a steering message for one worker. It is drained by the loop
// on the next round. Returns false if the worker is not currently registered.
func (r *workerControlRegistry) steerWorker(runID, taskKey, text string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cancels[runID] == nil || r.cancels[runID][taskKey] == nil {
		return false // no live worker to steer
	}
	if r.steers[runID] == nil {
		r.steers[runID] = make(map[string][]llm.Message)
	}
	r.steers[runID][taskKey] = append(r.steers[runID][taskKey], llm.Message{Content: text})
	return true
}

// drainSteer returns and clears the pending steering messages for a worker.
func (r *workerControlRegistry) drainSteer(runID, taskKey string) []llm.Message {
	r.mu.Lock()
	defer r.mu.Unlock()
	m := r.steers[runID][taskKey]
	if len(m) == 0 {
		return nil
	}
	delete(r.steers[runID], taskKey)
	return m
}

// releaseRun drops all state for a finished run.
func (r *workerControlRegistry) releaseRun(runID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.cancels, runID)
	delete(r.steers, runID)
}

// steerSourceFor returns an agent.Options.Steer function bound to one worker's task
// key, so the loop drains only THIS worker's steering messages.
func steerSourceFor(runID, taskKey string) func(string) []llm.Message {
	return func(rid string) []llm.Message {
		if rid != runID {
			return nil
		}
		return processWorkerControl.drainSteer(runID, taskKey)
	}
}
