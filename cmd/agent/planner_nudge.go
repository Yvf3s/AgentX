package main

// Planner dispatch pressure (T9).
//
// THE PROBLEM IT SOLVES
// ---------------------
// run-28dd1da07cfadb31: the Planner spent 9 rounds and 13 tool calls writing payload loops
// against a filter (<?=`/???/??? *`, '<?="-"."-"', `?>:-)`) and never dispatched a single
// worker. tasks = 0. That is not reconnaissance, it is the worker's job done by the role
// that is supposed to be planning — and it means the trace shows no delegation at all.
//
// WHY NOT A CAP
// -------------
// A tool-count cap was tried and removed: the owner's rule is that the Planner must not be
// capped, because it plans in rounds and a cap truncates a genuinely hard reconnaissance
// (that mistake cost a debugging round on run-23c8b47db368d407). A cap also cannot tell
// reconnaissance from exploitation — it only counts.
//
// WHAT THIS DOES
// --------------
// It counts tool calls per Planner turn and, once the count crosses plannerDispatchNudge,
// INJECTS A MESSAGE telling the Planner that the looking is done and the next move is a
// worker. It never blocks a call: the tool budget stays unlimited. The correction is to the
// PURPOSE, which is the thing a cap could not express.
//
// The counter resets at the start of each Planner turn, so a Planner that re-plans after a
// worker reports back starts clean.

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Yvf3s/agentx/internal/agent"
	"github.com/Yvf3s/agentx/internal/llm"
)

// plannerTurnCounter counts tool dispatches inside the CURRENT planner turn.
type plannerTurnCounter struct {
	calls atomic.Int64
}

// OnModelTurn implements agent.Observer. It fires before each model request, i.e. at the
// start of a round — that is NOT the start of a turn (a turn spans several rounds), so the
// counter is reset by the caller instead. Kept as a no-op to satisfy the interface.
func (c *plannerTurnCounter) OnModelTurn(_ context.Context, _ int) {}

// OnToolCall implements agent.Observer.
func (c *plannerTurnCounter) OnToolCall(_ context.Context, _ agent.ToolRecord) {
	c.calls.Add(1)
}

// OnFinish implements agent.Observer.
func (c *plannerTurnCounter) OnFinish(_ context.Context, _ agent.AgentOutput) {}

// Count returns how many tools have been dispatched in this turn.
func (c *plannerTurnCounter) Count() int { return int(c.calls.Load()) }

// Reset clears the counter for a new turn.
func (c *plannerTurnCounter) Reset() { c.calls.Store(0) }

// plannerNudges is the process-wide registry of per-run Planner counters.
//
// It is process-wide for the same reason the recon budget and the candidate ledger are:
// the lifecycle is constructed per run, and the Steer closure is fixed at Assembler
// construction, so the counter has to be reachable from both without threading a pointer
// through every layer.
var plannerNudges = struct {
	mu sync.Mutex
	m  map[string]*plannerTurnCounter
}{m: make(map[string]*plannerTurnCounter)}

// plannerWrapUp holds the run ids that have already been told to wrap up.
var plannerWrapUp = struct {
	mu sync.Mutex
	m  map[string]bool
}{m: make(map[string]bool)}

// wrapUpSteer returns the timeout wrap-up message for a planner round, at most once.
//
// THE PROBLEM IT SOLVES
// ---------------------
// When the run's clock runs out, scheduling simply stops. Everything already captured is
// discarded: the flag sits in a fact, the goal is still PENDING, and the run reports PARTIAL.
// The reference design does the opposite — on timeout it tells the planner to make a FINAL
// judgement, prove whatever the evidence already supports, and stop dispatching.
//
// fraction is how much of the run's budget must remain before the notice fires (0.15 = the
// last 15%). A non-positive total means no clock, so no notice.
func wrapUpSteer(runID string, elapsed, total time.Duration) []llm.Message {
	if total <= 0 {
		return nil
	}
	remaining := total - elapsed
	if remaining > total*15/100 {
		return nil
	}
	plannerWrapUp.mu.Lock()
	if plannerWrapUp.m[runID] {
		plannerWrapUp.mu.Unlock()
		return nil
	}
	plannerWrapUp.m[runID] = true
	plannerWrapUp.mu.Unlock()
	return []llm.Message{{
		Role: llm.RoleUser,
		Content: "运行时间即将耗尽（剩余 " + remaining.Round(time.Second).String() + "）。" +
			"现在做最后一次目标判定：对已被图上证据证明达成的目标调用 prove_goal（可以不传 evidence_id，" +
			"平台会自己核对本 run 的 observed fact/finding）；不要再派新的意图。" +
			"已经拿到的成果必须在结束前落库并证明，否则整轮作废。",
	}}
}

// releasePlannerWrapUp drops one run's wrap-up flag when the run ends.
func releasePlannerWrapUp(runID string) {
	plannerWrapUp.mu.Lock()
	delete(plannerWrapUp.m, runID)
	plannerWrapUp.mu.Unlock()
}

// plannerCounter returns (creating if needed) the counter for one run.
func plannerCounter(runID string) *plannerTurnCounter {
	plannerNudges.mu.Lock()
	defer plannerNudges.mu.Unlock()
	c, ok := plannerNudges.m[runID]
	if !ok {
		c = &plannerTurnCounter{}
		plannerNudges.m[runID] = c
	}
	return c
}

// releasePlannerCounter drops one run's counter when the run ends.
func releasePlannerCounter(runID string) {
	plannerNudges.mu.Lock()
	delete(plannerNudges.m, runID)
	plannerNudges.mu.Unlock()
}
