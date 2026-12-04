//go:build integration

package integration

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Yvf3s/agentx/internal/agent"
	"github.com/Yvf3s/agentx/internal/control"
	"github.com/Yvf3s/agentx/internal/engine"
	"github.com/Yvf3s/agentx/internal/limits"
	"github.com/Yvf3s/agentx/internal/llm/fake"
	"github.com/Yvf3s/agentx/internal/roles"
	"github.com/Yvf3s/agentx/internal/store"
	"github.com/Yvf3s/agentx/internal/tools"
	"github.com/Yvf3s/agentx/internal/tools/simulated"
	"github.com/Yvf3s/agentx/internal/work"
)

// ctrlFixture: a migrated database with one run and a control repository.
type ctrlFixture struct {
	ctrl  *control.Repository
	store *store.Store
	dsn   string
	runID string
}

func newCtrlFixture(t *testing.T) *ctrlFixture {
	t.Helper()
	dsn := testDSN(t)
	resetSchema(t, dsn)
	db := testDBConfig(dsn)
	if _, err := store.MigrateUp(context.Background(), db); err != nil {
		t.Fatalf("MigrateUp: %v", err)
	}
	s, err := store.Open(context.Background(), db)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(s.Close)

	runID := "run-ctrl-" + sanitize(t.Name())
	if _, err := engine.NewRepository(s).Create(context.Background(), runID, "control test", nil); err != nil {
		t.Fatalf("create run: %v", err)
	}
	return &ctrlFixture{ctrl: control.NewRepository(s), store: s, dsn: dsn, runID: runID}
}

func TestPauseStopsNewDispatchButKeepsState(t *testing.T) {
	fx := newCtrlFixture(t)
	ctx := context.Background()

	if st, err := fx.ctrl.State(ctx, fx.runID); err != nil || st != control.StateActive {
		t.Fatalf("initial state = %v err=%v, want ACTIVE", st, err)
	}
	if err := fx.ctrl.Allow(ctx, fx.runID); err != nil {
		t.Fatalf("active run refused work: %v", err)
	}

	if _, err := fx.ctrl.Pause(ctx, fx.runID, "operator paused"); err != nil {
		t.Fatalf("pause: %v", err)
	}
	// No new work may start.
	if err := fx.ctrl.Allow(ctx, fx.runID); !errors.Is(err, control.ErrPaused) {
		t.Fatalf("paused run Allow = %v, want ErrPaused", err)
	}
	// Status is untouched: a paused run has not failed.
	var status string
	if err := fx.store.Pool().QueryRow(ctx, `select status from runs where id=$1`, fx.runID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "CREATED" {
		t.Fatalf("status changed to %q on pause", status)
	}
}

func TestCancelIsFinalAndPropagatesToContext(t *testing.T) {
	fx := newCtrlFixture(t)
	ctx := context.Background()

	runCtx, cancel := context.WithCancel(ctx)
	release := fx.ctrl.Register(fx.runID, cancel)
	defer release()

	if _, err := fx.ctrl.Cancel(ctx, fx.runID, "operator cancelled"); err != nil {
		t.Fatalf("cancel: %v", err)
	}

	// The run context must be cancelled: this is the propagation to model/worker.
	select {
	case <-runCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("cancel did not propagate to the run context")
	}

	if err := fx.ctrl.Allow(ctx, fx.runID); !errors.Is(err, control.ErrCancelled) {
		t.Fatalf("cancelled run Allow = %v, want ErrCancelled", err)
	}
	// Cancel is final.
	allow := func(context.Context, string, string) error { return nil }
	if _, err := fx.ctrl.Resume(ctx, fx.runID, allow); !errors.Is(err, control.ErrInvalidTransition) {
		t.Fatalf("resume after cancel = %v, want ErrInvalidTransition", err)
	}
}

func TestResumeFromPausedRestoresActive(t *testing.T) {
	fx := newCtrlFixture(t)
	ctx := context.Background()

	if _, err := fx.ctrl.Pause(ctx, fx.runID, "pause"); err != nil {
		t.Fatalf("pause: %v", err)
	}
	st, err := fx.ctrl.Resume(ctx, fx.runID, func(context.Context, string, string) error { return nil })
	if err != nil {
		t.Fatalf("resume: %v", err)
	}
	if st != control.StateActive {
		t.Fatalf("state after resume = %v, want ACTIVE", st)
	}
	if err := fx.ctrl.Allow(ctx, fx.runID); err != nil {
		t.Fatalf("resumed run refused work: %v", err)
	}
}

// TestResumeRefusedWhenScopeRevoked is the security-critical case: a run whose
// authorization is no longer valid must not be able to resume execution.
func TestResumeRefusedWhenScopeRevoked(t *testing.T) {
	fx := newCtrlFixture(t)
	ctx := context.Background()

	if _, err := fx.ctrl.Pause(ctx, fx.runID, "pause"); err != nil {
		t.Fatalf("pause: %v", err)
	}

	revoked := func(context.Context, string, string) error {
		return errors.New("scope revoked by operator")
	}
	if _, err := fx.ctrl.Resume(ctx, fx.runID, revoked); !errors.Is(err, control.ErrScopeRevoked) {
		t.Fatalf("resume with revoked scope = %v, want ErrScopeRevoked", err)
	}

	// The run must still be paused, not resumed into an unauthorized state.
	st, err := fx.ctrl.State(ctx, fx.runID)
	if err != nil {
		t.Fatalf("state: %v", err)
	}
	if st != control.StatePaused {
		t.Fatalf("state after refused resume = %v, want PAUSED", st)
	}
	if err := fx.ctrl.Allow(ctx, fx.runID); !errors.Is(err, control.ErrPaused) {
		t.Fatalf("Allow after refused resume = %v, want ErrPaused", err)
	}
}

func TestControlTransitionsAreValidatedBySchema(t *testing.T) {
	fx := newCtrlFixture(t)
	ctx := context.Background()

	// ACTIVE -> ACTIVE is an allowed no-op.
	allow := func(context.Context, string, string) error { return nil }
	if _, err := fx.ctrl.Resume(ctx, fx.runID, allow); err != nil {
		t.Fatalf("resume from active should be a no-op: %v", err)
	}

	// Cancel then pause must be refused (cancel is final).
	if _, err := fx.ctrl.Cancel(ctx, fx.runID, "done"); err != nil {
		t.Fatalf("cancel: %v", err)
	}
	if _, err := fx.ctrl.Pause(ctx, fx.runID, "too late"); !errors.Is(err, control.ErrInvalidTransition) {
		t.Fatalf("pause after cancel = %v, want ErrInvalidTransition", err)
	}
}

// TestUnverifiedIsNeverAutoRetried pins the approved P2-6 rule at the work layer.
func TestUnverifiedIsNeverAutoRetried(t *testing.T) {
	fx := newCtrlFixture(t)
	ctx := context.Background()

	repo := work.NewRepository(fx.store)
	if _, err := repo.CreateIntent(ctx, work.Intent{
		ID: "intent-u", RunID: fx.runID, Key: "k", Goal: "g",
	}); err != nil {
		t.Fatalf("intent: %v", err)
	}
	if _, _, err := repo.CreateTask(ctx, work.Task{
		ID: "task-u", IntentID: "intent-u", RunID: fx.runID, Key: "k", Kind: "remote_write",
		RetryPolicy: work.NoRetryOnExpiry,
	}); err != nil {
		t.Fatalf("task: %v", err)
	}

	lease, err := repo.Claim(ctx, work.ClaimOptions{RunID: fx.runID, Owner: "w", LeaseFor: time.Second, Limit: 1})
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	time.Sleep(1100 * time.Millisecond)
	if _, _, err := repo.ReclaimExpired(ctx, 64); err != nil {
		t.Fatalf("reclaim: %v", err)
	}

	task, err := repo.GetTask(ctx, "task-u")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if task.Status != work.TaskUnverified {
		t.Fatalf("non-retryable expired task = %s, want UNVERIFIED", task.Status)
	}
	// Never claimable again.
	if _, err := repo.Claim(ctx, work.ClaimOptions{RunID: fx.runID, Owner: "w", LeaseFor: time.Minute, Limit: 1}); !errors.Is(err, work.ErrNoTaskAvailable) {
		t.Fatalf("claim after unverified = %v, want ErrNoTaskAvailable", err)
	}
	_ = lease
}

// TestOnlyOneActivePlannerPerRun pins the approved planner exclusivity.
func TestOnlyOneActivePlannerPerRun(t *testing.T) {
	lim, err := limits.New(limits.Defaults())
	if err != nil {
		t.Fatalf("limits: %v", err)
	}

	release, err := lim.AcquirePlanner("run-1")
	if err != nil {
		t.Fatalf("first planner: %v", err)
	}
	if _, err := lim.AcquirePlanner("run-1"); !errors.Is(err, limits.ErrPlannerBusy) {
		t.Fatalf("second planner on same run = %v, want ErrPlannerBusy", err)
	}
	// A different run may have its own planner.
	other, err := lim.AcquirePlanner("run-2")
	if err != nil {
		t.Fatalf("planner on another run: %v", err)
	}
	other()

	release()
	// After release the slot is free again.
	again, err := lim.AcquirePlanner("run-1")
	if err != nil {
		t.Fatalf("planner after release: %v", err)
	}
	again()
}

// TestConcurrencyLimitsAreEnforced verifies BOTH the per-run and the global
// bound. Distinct runs are used so the global semaphore is the binding
// constraint; the per-run bound is checked separately.
func TestConcurrencyLimitsAreEnforced(t *testing.T) {
	lim, err := limits.New(limits.Config{RunLLM: 2, GlobalLLM: 3, RunTool: 2, GlobalTool: 3})
	if err != nil {
		t.Fatalf("limits: %v", err)
	}

	ctx := context.Background()

	// Global bound: 12 goroutines across 6 distinct runs, so per-run (2) cannot
	// bind and only the global (3) can.
	var peakGlobal, curGlobal int64
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			runID := "run-" + string(rune('a'+i%6))
			release, err := lim.AcquireLLM(ctx, runID)
			if err != nil {
				t.Errorf("acquire: %v", err)
				return
			}
			n := atomic.AddInt64(&curGlobal, 1)
			bump(&peakGlobal, n)
			time.Sleep(5 * time.Millisecond)
			atomic.AddInt64(&curGlobal, -1)
			release()
		}(i)
	}
	wg.Wait()
	if peakGlobal > 3 {
		t.Fatalf("global LLM concurrency reached %d, limit is 3", peakGlobal)
	}

	// Per-run bound: 10 goroutines on ONE run, so per-run (2) binds.
	var peakRun, curRun int64
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			release, err := lim.AcquireLLM(ctx, "run-solo")
			if err != nil {
				t.Errorf("acquire: %v", err)
				return
			}
			n := atomic.AddInt64(&curRun, 1)
			bump(&peakRun, n)
			time.Sleep(5 * time.Millisecond)
			atomic.AddInt64(&curRun, -1)
			release()
		}()
	}
	wg.Wait()
	if peakRun > 2 {
		t.Fatalf("per-run LLM concurrency reached %d, limit is 2", peakRun)
	}

	// Tool limiter: same shape, global bound of 3 across distinct runs.
	var peakTool, curTool int64
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			release, err := lim.AcquireTool(ctx, "run-"+string(rune('a'+i%6)))
			if err != nil {
				t.Errorf("acquire tool: %v", err)
				return
			}
			n := atomic.AddInt64(&curTool, 1)
			bump(&peakTool, n)
			time.Sleep(5 * time.Millisecond)
			atomic.AddInt64(&curTool, -1)
			release()
		}(i)
	}
	wg.Wait()
	if peakTool > 3 {
		t.Fatalf("global tool concurrency reached %d, limit is 3", peakTool)
	}
}

// bump raises peak to n if n is larger.
func bump(peak *int64, n int64) {
	for {
		old := atomic.LoadInt64(peak)
		if n <= old || atomic.CompareAndSwapInt64(peak, old, n) {
			return
		}
	}
}

func TestLimitsRejectInvalidConfig(t *testing.T) {
	cases := []limits.Config{
		{RunLLM: 5, GlobalLLM: 3},   // per-run exceeds global
		{RunTool: 5, GlobalTool: 3}, // same for tools
		{RunLLM: -1},
	}
	for i, c := range cases {
		if _, err := limits.New(c); err == nil {
			t.Errorf("case %d: invalid config accepted", i)
		}
	}
}

// TestGateStopsLoopMidRun is the P1 regression: pause/cancel must reach a loop
// that is ALREADY running, not only refuse at role start. The fake provider has
// many steps; the run is cancelled from a model-turn observer, and the loop must
// stop well before MaxRounds.
func TestGateStopsLoopMidRun(t *testing.T) {
	fx := newCtrlFixture(t)
	ctx := context.Background()

	lim, err := limits.New(limits.Defaults())
	if err != nil {
		t.Fatalf("limits: %v", err)
	}
	reg := tools.NewToolRegistry()
	interceptor := tools.InterceptorFunc(func(context.Context, tools.ToolRequest, tools.ToolDescriptor) (tools.PolicyDecision, error) {
		return tools.PolicyDecision{Verdict: tools.VerdictAllow}, nil
	})
	gw, err := tools.NewGateway(tools.GatewayOptions{Registry: reg, Interceptor: interceptor})
	if err != nil {
		t.Fatalf("gateway: %v", err)
	}
	defer gw.Close()

	// Each step requests a tool call. The main agent cannot see any tool, so the
	// call is refused and the loop proceeds to the next round: this forces the
	// loop to run multiple rounds, which is what the per-turn gate must interrupt.
	steps := make([]fake.Step, 0, 8)
	for i := 0; i < 8; i++ {
		steps = append(steps, fake.Step{
			Content:   "thinking",
			ToolCalls: []fake.ToolCall{{ID: "c" + string(rune('0'+i)), Name: simulated.EchoToolID, Args: `{"message":"x"}`}},
		})
	}
	provider := fake.New(steps)

	// Cancel the run from the observer on the FIRST model turn, i.e. while the
	// loop is running.
	var turns int
	observer := agent.ObserverFuncs{
		ModelTurn: func(context.Context, int) {
			turns++
			if turns == 1 {
				if _, err := fx.ctrl.Cancel(context.Background(), fx.runID, "cancel mid-run"); err != nil {
					t.Errorf("cancel: %v", err)
				}
			}
		},
	}

	asm, err := roles.New(roles.Options{
		Provider: provider, Executor: gw, Limiter: lim,
		Budgets: roles.Budgets{MaxRounds: 8, MaxToolCalls: 8, RunTimeout: time.Minute,
			LLMTimeout: time.Minute, MaxTokensPerRequest: 64},
		Observer: observer,
		Gate:     fx.ctrl,
	})
	if err != nil {
		t.Fatalf("roles.New: %v", err)
	}

	out, err := asm.Run(ctx, fx.runID, agent.PartyMainAgent, "loop", "")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	// The gate must have stopped the loop: it cannot have consumed all 8 rounds.
	if out.Rounds >= 8 {
		t.Fatalf("loop ran %d rounds after mid-run cancel; the gate did not stop it", out.Rounds)
	}
	if out.Reason != agent.ReasonCancelled && out.Reason != agent.ReasonCompleted {
		t.Fatalf("reason = %q", out.Reason)
	}
	if turns > 2 {
		t.Fatalf("gate consulted %d turns; expected the loop to stop promptly", turns)
	}
}

// TestRolesShareOneLoopAndRespectToolVisibility proves the three roles are the
// same loop with different tool visibility: main and planner see no tools, the
// worker does.
func TestRolesShareOneLoopAndRespectToolVisibility(t *testing.T) {
	fx := newCtrlFixture(t)
	ctx := context.Background()

	lim, err := limits.New(limits.Defaults())
	if err != nil {
		t.Fatalf("limits: %v", err)
	}
	reg := tools.NewToolRegistry()
	echoDesc, echoHandler := simulated.NewEcho()
	if err := reg.Register(echoDesc, echoHandler); err != nil {
		t.Fatalf("register: %v", err)
	}
	interceptor := tools.InterceptorFunc(func(context.Context, tools.ToolRequest, tools.ToolDescriptor) (tools.PolicyDecision, error) {
		return tools.PolicyDecision{Verdict: tools.VerdictAllow}, nil
	})
	gw, err := tools.NewGateway(tools.GatewayOptions{Registry: reg, Interceptor: interceptor})
	if err != nil {
		t.Fatalf("gateway: %v", err)
	}
	defer gw.Close()

	asm, err := roles.New(roles.Options{
		Provider: fake.New([]fake.Step{{Content: "done"}}),
		Executor: gw,
		Limiter:  lim,
		Budgets: roles.Budgets{
			MaxRounds: 2, MaxToolCalls: 2, RunTimeout: time.Minute,
			LLMTimeout: time.Minute, MaxTokensPerRequest: 64,
		},
		Gate: fx.ctrl,
	})
	if err != nil {
		t.Fatalf("roles.New: %v", err)
	}

	// Main agent: the model ASKS for echo, but the role cannot see it, so the call
	// is refused and never reaches the gateway.
	mainProvider := fake.New([]fake.Step{
		{ToolCalls: []fake.ToolCall{{ID: "c1", Name: simulated.EchoToolID, Args: `{"message":"hi"}`}}},
		{Content: "done"},
	})
	mainAsm, err := roles.New(roles.Options{
		Provider: mainProvider, Executor: gw, Limiter: lim,
		Budgets: roles.Budgets{MaxRounds: 3, MaxToolCalls: 3, RunTimeout: time.Minute,
			LLMTimeout: time.Minute, MaxTokensPerRequest: 64},
		Gate: fx.ctrl,
	})
	if err != nil {
		t.Fatalf("roles.New main: %v", err)
	}
	out, err := mainAsm.Run(ctx, fx.runID, agent.PartyMainAgent, "summarise", "")
	if err != nil {
		t.Fatalf("main agent: %v", err)
	}
	if out.Reason != agent.ReasonCompleted {
		t.Fatalf("main agent reason = %q", out.Reason)
	}
	if out.ToolCalls != 1 {
		t.Fatalf("main agent tool attempts = %d, want 1 (the model asked)", out.ToolCalls)
	}
	if stats := gw.Stats(); stats.Executed != 0 {
		t.Fatalf("main agent executed %d tools; it must see none", stats.Executed)
	}

	// Worker: the same request DOES reach the gateway and executes once.
	workerProvider := fake.New([]fake.Step{
		{ToolCalls: []fake.ToolCall{{ID: "c1", Name: simulated.EchoToolID, Args: `{"message":"hi"}`}}},
		{Content: "done"},
	})
	workerAsm, err := roles.New(roles.Options{
		Provider: workerProvider, Executor: gw, Limiter: lim,
		Budgets: roles.Budgets{MaxRounds: 3, MaxToolCalls: 3, RunTimeout: time.Minute,
			LLMTimeout: time.Minute, MaxTokensPerRequest: 64},
		Gate: fx.ctrl,
	})
	if err != nil {
		t.Fatalf("roles.New worker: %v", err)
	}
	if _, err := workerAsm.Run(ctx, fx.runID, agent.PartyWorker, "work", ""); err != nil {
		t.Fatalf("worker: %v", err)
	}
	if stats := gw.Stats(); stats.Executed != 1 {
		t.Fatalf("worker executed %d tools, want 1", stats.Executed)
	}

	// A cancelled run must refuse to start any role.
	if _, err := fx.ctrl.Cancel(ctx, fx.runID, "stop"); err != nil {
		t.Fatalf("cancel: %v", err)
	}
	if _, err := asm.Run(ctx, fx.runID, agent.PartyWorker, "work", ""); !errors.Is(err, roles.ErrRunCancelled) {
		t.Fatalf("role on cancelled run = %v, want ErrRunCancelled", err)
	}
}
