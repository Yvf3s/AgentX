package main

// Worker recording pressure (T9).
//
// THE PROBLEM IT SOLVES
// ---------------------
// run-0a92eb9da4032782: the worker made 26 probing calls, tried seven glob variants of the
// payload, and learned the decisive fact — "length 15-17 returns an empty body, length 17
// with a letter is rejected" — then wrote NONE of it down. The planner re-planned blind,
// the worker re-probed the same ground, and the run timed out with the answer one character
// away.
//
// WHY A NUDGE AND NOT A FAILURE
// -----------------------------
// The acceptance judge already refuses a task that probed without recording (see
// acceptance.Criteria.Probes / FactsRecorded). But failing the task at the END is a verdict
// on work already wasted. A message DURING the turn lets the worker fix it while it still
// has budget — which is what actually gets the fact recorded.
//
// WHY NOT "TRY N TIMES BEFORE SWITCHING"
// --------------------------------------
// That rule was considered and rejected: in an open environment the planner's hypothesis is
// often wrong, and forcing a worker to hammer it wastes budget, creates target-side noise,
// and misses the finding that comes from looking elsewhere. Recording is the invariant that
// holds in both settings; attempt count is not.

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/Yvf3s/agentx/internal/agent"
	"github.com/Yvf3s/agentx/internal/llm"
)

// workerRecordNudge is how many probing calls a worker may make before it is reminded to
// record what it has established.
//
// Six is deliberately early: by then the worker has usually learned something worth handing
// on, and the reminder still leaves most of its budget to act on the answer.
const workerRecordNudge = 6

// workerRecordState tracks one worker's probes and whether it has recorded anything.
type workerRecordState struct {
	probes atomic.Int64
	facts  atomic.Int64
	nudged atomic.Bool
}

// OnToolCall implements agent.Observer.
func (s *workerRecordState) OnToolCall(_ context.Context, rec agent.ToolRecord) {
	switch rec.ToolID {
	case "Bash", "http_probe", "endpoint_discover", "dns_lookup", "tls_inspect":
		s.probes.Add(1)
	case recordFactToolID:
		if rec.Err == nil {
			s.facts.Add(1)
		}
	}
}

// OnModelTurn implements agent.Observer (no-op).
func (s *workerRecordState) OnModelTurn(_ context.Context, _ int) {}

// OnFinish implements agent.Observer (no-op).
func (s *workerRecordState) OnFinish(_ context.Context, _ agent.AgentOutput) {}

// steer returns the reminder to inject, at most once.
func (s *workerRecordState) steer() []llm.Message {
	if s.facts.Load() > 0 || s.nudged.Load() {
		return nil
	}
	probes := s.probes.Load()
	if probes < workerRecordNudge {
		return nil
	}
	if !s.nudged.CompareAndSwap(false, true) {
		return nil
	}
	return []llm.Message{{
		Role: llm.RoleUser,
		Content: "你已经做了 " + fmt.Sprint(probes) + " 次探测，但还没有用 record_fact 记录任何结论。" +
			"现在先停下来记录：你确认了什么（具体 payload/请求/响应）、排除了什么（以及为什么）。" +
			"这一轮如果不记录，下一轮规划就会从零开始，同样的路要再走一遍——你刚才学到的东西会全部丢掉。",
	}}
}

// workerRecordStates is the process-wide registry, keyed by run and task.
var workerRecordStates = struct {
	mu sync.Mutex
	m  map[string]*workerRecordState
}{m: make(map[string]*workerRecordState)}

func workerRecordKey(runID, taskKey string) string { return runID + "\x00" + taskKey }

// workerRecordStateFor returns (creating if needed) the state for one worker.
func workerRecordStateFor(runID, taskKey string) *workerRecordState {
	k := workerRecordKey(runID, taskKey)
	workerRecordStates.mu.Lock()
	defer workerRecordStates.mu.Unlock()
	s, ok := workerRecordStates.m[k]
	if !ok {
		s = &workerRecordState{}
		workerRecordStates.m[k] = s
	}
	return s
}

// releaseWorkerRecordState drops one worker's state when it ends.
func releaseWorkerRecordState(runID, taskKey string) {
	k := workerRecordKey(runID, taskKey)
	workerRecordStates.mu.Lock()
	delete(workerRecordStates.m, k)
	workerRecordStates.mu.Unlock()
}
