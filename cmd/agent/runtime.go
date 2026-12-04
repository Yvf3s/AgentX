package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/Yvf3s/agentx/internal/agent"
	"github.com/Yvf3s/agentx/internal/approval"
	"github.com/Yvf3s/agentx/internal/config"
	"github.com/Yvf3s/agentx/internal/control"
	"github.com/Yvf3s/agentx/internal/engine"
	"github.com/Yvf3s/agentx/internal/events"
	"github.com/Yvf3s/agentx/internal/journal"
	"github.com/Yvf3s/agentx/internal/limits"
	"github.com/Yvf3s/agentx/internal/llm"
	"github.com/Yvf3s/agentx/internal/llm/runbudget"
	"github.com/Yvf3s/agentx/internal/policy"
	"github.com/Yvf3s/agentx/internal/roles"
	"github.com/Yvf3s/agentx/internal/store"
	"github.com/Yvf3s/agentx/internal/tools"
	"github.com/Yvf3s/agentx/internal/tools/binding"
	"github.com/Yvf3s/agentx/internal/tools/domain"
	"github.com/Yvf3s/agentx/internal/tools/sdk"
	"github.com/Yvf3s/agentx/internal/work"
)

// runtimeRunner executes a run's agent loop in the background, using the same
// shared loop, gateway, guard and journal as the CLI. It is the real runtime the
// WebUI drives; nothing here is a mock.
type runtimeRunner struct {
	cfg    config.Config
	store  *store.Store
	stderr io.Writer

	mu      sync.Mutex
	cancels map[string]context.CancelFunc

	// ctrl is the process-wide control repository, shared with the API.
	//
	// The registry of live cancels is in-process: a second repository would be a second,
	// disjoint map, so the API's Cancel would never find the run's cancel and `executing`
	// would always read false. serve() passes the same instance to both.
	ctrl *control.Repository

	// budgetCeilings holds the operator's ceiling per run, as USD. A run without an
	// entry is unlimited. It is written when the run is created and released when the
	// run ends, so a long-lived cockpit does not accumulate entries.
	budgetMu       sync.Mutex
	budgetCeilings map[string]float64

	// startedAt records when each run began, so the planner can be told how much of its
	// wall clock is left. Written at Start, released at Finish.
	startMu   sync.Mutex
	startedAt map[string]time.Time

	// group, when non-nil, is a shared Run-GROUP budget across every run this runner
	// executes. It is the hard global ceiling for a multi-run benchmark round: each run's
	// pool draws from it in addition to the run's own ceiling. Set once at construction
	// (from the benchmark harness); nil for ordinary operation.
	group runbudget.GroupBackend
}

// SetBudget records the operator's ceiling for a run. maxUSD <= 0 means unlimited.
func (r *runtimeRunner) SetBudget(runID string, maxUSD float64) {
	r.budgetMu.Lock()
	defer r.budgetMu.Unlock()
	if r.budgetCeilings == nil {
		r.budgetCeilings = make(map[string]float64)
	}
	if maxUSD <= 0 {
		delete(r.budgetCeilings, runID)
		return
	}
	r.budgetCeilings[runID] = maxUSD
}

// budgetFor returns the run's ceiling, or 0 when unlimited.
func (r *runtimeRunner) budgetFor(runID string) float64 {
	r.budgetMu.Lock()
	defer r.budgetMu.Unlock()
	return r.budgetCeilings[runID]
}

// BudgetFor reports the run's ceiling for the API.
func (r *runtimeRunner) BudgetFor(runID string) float64 { return r.budgetFor(runID) }

// Start launches a run asynchronously.
func (r *runtimeRunner) Start(ctx context.Context, runID, goal string) error {
	runCtx, cancel := context.WithCancel(context.Background())
	r.mu.Lock()
	if r.cancels == nil {
		r.cancels = make(map[string]context.CancelFunc)
	}
	r.cancels[runID] = cancel
	r.mu.Unlock()

	go func() {
		defer func() {
			r.mu.Lock()
			delete(r.cancels, runID)
			r.mu.Unlock()
			cancel()
		}()
		r.execute(runCtx, runID, goal)
	}()
	return nil
}

// execute runs one run to completion, persisting the terminal state.
// runScope builds the authorization boundary for one run.
//
// Source of truth is the run's OWN persisted target/scope (V1.0). Rules:
//
//   - A run with a target authorizes exactly that origin. This is the normal case: the
//     operator named one target, every agent inherits it.
//   - A run WITHOUT a target (legacy) falls back to the deployment scope, so runs created
//     before this change keep behaving as they did.
//   - The deployment scope, when non-empty, is an ADDITIONAL tightening: the run origin
//     must also be inside it. An empty deployment scope does NOT block a run that has its
//     own target — that was the defect: an empty SCOPE_ALLOWED_TARGETS made every
//     target-bearing run fail.
//
// newRunDeadlineContext bounds the WHOLE run (all roles) by one wall-clock deadline
// (T7-05 P0). Extracted so a test can assert the deadline is real.
func newRunDeadlineContext(parent context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(parent, timeout)
}

// runTarget returns the operator-supplied target persisted on the run, or "" when the
// run has none (legacy/deployment-scope runs). It is read-only and never widens scope:
// the value is the same one runScope parses for the Guard.
func (r *runtimeRunner) runTarget(runID string) string {
	var target *string
	if err := r.store.Pool().QueryRow(context.Background(),
		`select target from runs where id = $1`, runID).Scan(&target); err != nil {
		return ""
	}
	if target == nil {
		return ""
	}
	return *target
}

func (r *runtimeRunner) runScope(runID string, cfg config.Config) (policy.TrustedScope, error) {
	var target, scopeJSON *string
	err := r.store.Pool().QueryRow(context.Background(),
		`select target, scope::text from runs where id = $1`, runID).Scan(&target, &scopeJSON)
	if err != nil {
		return policy.TrustedScope{}, fmt.Errorf("load run scope: %w", err)
	}

	// Deployment-level scope (may be empty). Used as a tightening bound and as the
	// fallback for legacy runs.
	deploy, derr := policy.NewTrustedScope(cfg.Scope.AllowedTargets)
	if derr != nil {
		return policy.TrustedScope{}, derr
	}

	if target == nil || *target == "" {
		// Legacy run: no per-run target. Use the deployment scope as before.
		return deploy, nil
	}

	origin, perr := policy.ParseOrigin(*target)
	if perr != nil {
		return policy.TrustedScope{}, perr
	}
	runSc, oerr := policy.NewOriginScope(origin)
	if oerr != nil {
		return policy.TrustedScope{}, oerr
	}

	// If the deployment scope is configured, the run origin must also be inside it.
	if !deploy.DeploymentAllowsOrigin(origin.Scheme, origin.Host, origin.Port) {
		return policy.TrustedScope{}, fmt.Errorf(
			"target %s://%s:%d is outside the deployment scope", origin.Scheme, origin.Host, origin.Port)
	}
	return runSc, nil
}

func (r *runtimeRunner) execute(ctx context.Context, runID, goal string) {
	r.markRunStart(runID)
	defer r.clearRunStart(runID)

	// Release the run's ceiling when it ends: the map is process-lifetime, and a new
	// run that reuses the id must not inherit a stale budget.
	defer r.SetBudget(runID, 0)
	cfg := r.cfg
	journalRepo := engine.NewRepository(r.store).WithSink(journal.NewRecorder(events.NewRepository(r.store)).RunSink())
	ctrl := r.ctrl
	if ctrl == nil {
		// A standalone runner (tests, CLI paths) still needs a registry of its own.
		ctrl = control.NewRepository(r.store)
	}

	// Register the REAL cancel function.
	//
	// This used to register func(){}. The cockpit recorded control_state=CANCELLED,
	// called that empty function, and the run kept calling the model and tools while
	// burning budget: the operator was told the run stopped when it had not.
	// Registering runCancel makes control.Cancel reach every consumer of ctx:
	//   - the LLM call (http.NewRequestWithContext -> the request is aborted),
	//   - the tool execution (Gateway derives execCtx from this ctx),
	//   - the Worker loops (they derive their own timeouts from it),
	//   - the planner's dispatch loop, which re-checks ctx.Err() every round.
	//
	// Caveat that the UI must not paper over: a handler that ignores ctx cannot be
	// stopped by this. Cancellation is a REQUEST to stop; see the classification below.
	// T7-05 P0: the RunTimeout is the WHOLE RUN's wall-clock deadline, shared by the
	// MainAgent, the Planner and every Worker — not a per-role budget. Before this the
	// only timeout was inside each role's loop, so a run with many roles could run far
	// past its stated limit. Here the whole run is bounded by one deadline; a role that
	// starts after it has passed sees an already-done ctx and stops immediately.
	runCtx, runCancel := newRunDeadlineContext(ctx, cfg.Limit.RunTimeout)
	defer runCancel()
	release := ctrl.Register(runID, runCancel)
	defer release()
	ctx = runCtx

	// Scope + guard.
	//
	// The run's authorization comes from ITS OWN target, persisted at creation, not from
	// a process-wide env list. A run created with a target authorizes exactly that
	// origin; a legacy run (no target) falls back to the deployment scope so old runs
	// keep working. The deployment scope, when present, only TIGHTENS: a run origin must
	// also be inside it, never the reverse.
	sc, serr := r.runScope(runID, cfg)
	if serr != nil {
		fmt.Fprintf(r.stderr, "run %s: scope: %v\n", runID, serr)
		_, _ = engine.NewRepository(r.store).Transition(context.Background(), runID, engine.StatusFailed, "invalid target scope", nil)
		return
	}
	// Explicit scope validation result (P2). A run with NO target and an EMPTY deployment
	// scope authorizes nothing on the network: any http_probe/dns_lookup/tls_inspect call
	// will be refused OUT_OF_SCOPE. That is legitimate for an offline run that only uses
	// non-network tools, so it is not rejected here — but it must be VISIBLE, not silent.
	// The event records the fact; the P1 task-status fix then ensures a network task that
	// is refused ends FAILED, so the run cannot report success with no valid work.
	if sc.Empty() {
		scopeNote, _ := json.Marshal(map[string]any{
			"round":  0,
			"action": "empty_scope",
			"reason": "run has no target and the deployment scope is empty; network tools will be refused OUT_OF_SCOPE",
		})
		if _, aerr := engine.NewRepository(r.store).AppendEvent(context.Background(), runID,
			engine.KindPlannerDecision, scopeNote, engine.Counters{}); aerr != nil {
			fmt.Fprintf(r.stderr, "run %s: scope note: %v\n", runID, aerr)
		}
	}
	appr := approval.NewRepository(r.store)
	// The deny list is built BEFORE the guard because the guard copies it at construction.
	// MCP tools need entries here, so the registry (which discovers them) is built first.
	//
	// This ordering matters: a tool an agent may not use has to be refused by the Guard even
	// when a call is constructed directly, and the Guard is the only place that check lives.
	guard, err := policy.NewGuard(policy.GuardOptions{
		Scope:            sc,
		Permissions:      []string{"evidence.write"},
		TargetKeys:       shippedTargetKeys(),
		Approvals:        appr,
		DenyToolsByAgent: plannerDeniedTools(),
	})
	if err != nil {
		fmt.Fprintf(r.stderr, "run %s: guard: %v\n", runID, err)
		return
	}

	reg, code := buildRegistry(resolveFixtureDir(), r.store, sc, cfg, guard, r.stderr)
	if code != exitOK {
		return
	}

	// MCP: connect the servers this run may use and register their tools.
	//
	// A tool the operator did not assign to an agent must be refused even when a call is
	// constructed directly, and the Guard is the only place that check lives. So the tools
	// are registered here and the Guard is then REPLACED with one that carries the extra
	// denials. Replacing is safe: the gateway and the loop read the guard from this variable
	// after it is set, and nothing has dispatched a call yet.
	mcpDeny := map[string][]string{}
	mcpRT := registerMCPTools(context.Background(), reg, r.store, mcpDeny, r.stderr)
	defer mcpRT.Close()
	if len(mcpDeny) > 0 {
		merged := plannerDeniedTools()
		for agent, ids := range mcpDeny {
			merged[agent] = append(merged[agent], ids...)
		}
		if g2, gerr := policy.NewGuard(policy.GuardOptions{
			Scope:            sc,
			Permissions:      []string{"evidence.write"},
			TargetKeys:       shippedTargetKeys(),
			Approvals:        appr,
			DenyToolsByAgent: merged,
		}); gerr == nil {
			guard = g2
		} else {
			fmt.Fprintf(r.stderr, "run %s: guard with mcp denials: %v\n", runID, gerr)
		}
	}
	// Built before the gateway: the gateway's audit hook writes through it.
	writer := newJournalWriter(r.store, runID, r.stderr)
	// The audit hook is NOT optional: it is the single journal source for tool
	// attempts and observations (the loop reports the same call and writing both
	// would double-count). Without it a cockpit run records no tool.call row, no
	// tool.result row, no tool-call counter and no evidence citation — the run still
	// executes tools, it just leaves no trace that they ran.
	//
	// This is the same wiring runAgentWith uses; it was missing here, which made the
	// cockpit path silently unobservable while the CLI path was correct.
	gw, err := tools.NewGateway(tools.GatewayOptions{
		Registry: reg, Interceptor: guard, DefaultTimeout: cfg.Limit.ToolTimeout,
		Approvals: appr,
		Audit: func(e tools.AuditEvent) {
			writer.toolEvent(ctx, e)
		},
	})
	if err != nil {
		fmt.Fprintf(r.stderr, "run %s: gateway: %v\n", runID, err)
		return
	}
	defer gw.Close()

	// The run's spending pool, seeded with the ceiling the operator set in the cockpit
	// (0 = unlimited). Everything this run spends is charged here exactly once. When a
	// shared group budget is configured, the pool ALSO draws from it, so the group's
	// global ceiling is enforced across every run in the round.
	var pool *runbudget.Run
	if r.group != nil {
		pool = runbudget.NewInGroup(runID, r.budgetFor(runID), r.group)
	} else {
		pool = runbudget.New(runID, r.budgetFor(runID))
	}
	// Register this run's INITIAL allocation with the group (T6-04 P0-2). Idempotent: a
	// re-entered run does not double-grant. A failure here means the group cannot even fund the
	// initial grant, which is a budget pause, not a crash — the run proceeds with what it has
	// and will pause on the first call it cannot afford.
	if alloc := pool.GroupAllocator(); alloc != nil {
		if err := alloc.JoinRun(ctx, runID, r.budgetFor(runID)); err != nil {
			fmt.Fprintf(r.stderr, "run %s: join group allocation: %v\n", runID, err)
		}
		// Release this run's unspent allocation when it ends, so siblings can use it.
		defer func() {
			if ferr := alloc.FinishRun(context.Background(), runID); ferr != nil {
				fmt.Fprintf(r.stderr, "run %s: release allocation: %v\n", runID, ferr)
			}
		}()
	}
	// Request count is a WARNING threshold, not a hard stop (T6-04 P0-3). Reaching it fires a
	// one-time event so the operator/planner can re-check budget; the run continues while its
	// allocation can fund the next call.
	pool.SetMaxRequests(cfg.LLM.MaxRequestsPerRun)
	pool.SetRequestWarning(func(id string, used, threshold int) {
		fmt.Fprintf(r.stderr, "run %s: request warning: %d of %d provider calls used (continuing while budget allows)\n",
			id, used, threshold)
	})
	defer pool.Finish()

	provider, err := buildProvider(cfg, pool, runID)
	if err != nil {
		fmt.Fprintf(r.stderr, "run %s: provider: %v\n", runID, err)
		return
	}
	// Persist each charged call so the cockpit can show spend after a restart.
	if rp, ok := provider.(*runProvider); ok {
		rp.onSpend = func(cost, cumulative float64) {
			payload, _ := json.Marshal(map[string]any{
				"cost_usd": cost, "cumulative_usd": cumulative,
			})
			writer.AppendEventCounted(context.Background(), engine.KindBudgetSpend, payload, engine.Counters{})
		}
	}

	limiter, err := limits.New(limits.Defaults())
	if err != nil {
		fmt.Fprintf(r.stderr, "run %s: limits: %v\n", runID, err)
		return
	}

	// The cockpit's journal writer labels role turns the same way the CLI does.
	var roleSink interface{ SetRole(role, taskKey string) } = writer
	exec := domain.WithRunIDExecutor(gw, runID)

	asm, err := roles.New(roles.Options{
		Provider: provider,
		// withTargetResolution turns a candidate target_id into url+host BEFORE the Gateway,
		// so schema validation, the Guard and the handler all see the same real URL (§3.5).
		Executor: observingExecutorWithJournal(
			// Inside WithRunIDExecutor: the resolver reads the run id from the context.
			stampingExecutor(resolveThenRun(exec, processCandidates)), processCandidates, writer), Limiter: limiter,
		Budgets: roles.Budgets{
			MaxRounds: cfg.Limit.MaxRounds, MaxToolCalls: cfg.Limit.MaxToolCalls,
			RunTimeout: cfg.Limit.RunTimeout, LLMTimeout: cfg.Limit.LLMTimeout,
			MaxTokensPerRequest:      cfg.Limit.MaxOutputToken,
			MaxInputTokensPerRequest: cfg.Limit.MaxInputToken,
		},
		Observer: writer,
		Gate:     ctrl,
		// T7-01: per-agent tool binding. The resolver computes each agent's visible
		// managed-tool set; SDK tools are always visible. The Guard still authorizes
		// every call.
		Bindings: binding.NewResolver(r.store, sdk.AllToolIDs),
		// T7-01-E: steer_work injects messages into a running worker's loop. Only the
		// worker role is steerable, keyed by its plan-local task.
		Steer: func(ctx context.Context, runID, party string) []llm.Message {
			if party == string(agent.PartyPlanner) {
				// T9: dispatch pressure and the timeout wrap-up. Neither blocks a call — see
				// planner_nudge.go.
				out := plannerNudgeSteer(plannerCounter(runID).Count())
				out = append(out, wrapUpSteer(runID, r.elapsed(runID), r.timeout(runID))...)
				return out
			}
			if party != string(agent.PartyWorker) {
				return nil
			}
			// Operator steering first, then the recording reminder. Both are messages into
			// the worker's own context; neither blocks a call.
			out := processWorkerControl.drainSteer(runID, workerTask(ctx))
			if rec := workerRecordStateFor(runID, workerTask(ctx)).steer(); len(rec) > 0 {
				out = append(out, rec...)
			}
			return out
		},
	})
	if err != nil {
		fmt.Fprintf(r.stderr, "run %s: roles: %v\n", runID, err)
		return
	}

	// The SAME lifecycle the CLI runs: MainAgent → Planner → Task board → Worker.
	// The cockpit must never exercise a path the CLI cannot reproduce.
	life := &lifecycle{
		store: r.store, engine: journalRepo,
		tasks: work.NewRepository(r.store).WithJournal(journal.NewRecorder(events.NewRepository(r.store))),
		roles: asm, stderr: r.stderr, budget: processReconBudget, maxToolCalls: cfg.Limit.MaxToolCalls,
		collabOptimized: cfg.CollabOptimized,
		pool:            asPool(pool), workerCost: pricingCost(cfg), authorized: sc.Contains, roleObserver: roleSink,
		snapshots: processSnapshots, candidates: processCandidates,
		// T9: prove_goal is a Planner action that must go through the SAME Gateway as the
		// workers, so the goal proof is validated, authorized and audited like any call.
		toolExec: gw,
		// T9: intent parsing is a platform step that calls the model directly.
		intentProvider: provider, intentTimeout: cfg.Limit.LLMTimeout,
	}
	// The operator's authorized target is persisted on the run (runs.target) and is what
	// the Guard enforces. It must ALSO reach the MainAgent, whose intent extraction reads
	// the goal text: without it the MainAgent cannot see the address the operator already
	// supplied, puts "target not provided" in unknowns, and the run stops before planning.
	// This is platform state appended to the goal, not a prompt change: the target is a
	// fact the operator gave, and the model still cannot widen it (the Guard re-checks).
	if tgt := r.runTarget(runID); tgt != "" {
		goal = goal + "\n\n授权目标（由操作者提供，平台已校验授权）：" + tgt
	}
	// Raise the run's network-request ceiling when the operator configured it, so a real
	// autonomous discovery+verification run is not starved by the scripted default tier.
	configureReconBudget(runID, cfg.Limit.ReconMaxRequests)
	result := life.Execute(ctx, runID, goal)
	// The run is finished: drop its attack-surface state.
	processSnapshots.Release(runID)
	processCandidates.Release(runID)
	processWorkerControl.releaseRun(runID)
	processProbeClaims.releaseRun(runID)
	if processShellManager != nil {
		processShellManager.ReleaseRun(runID)
	}

	// Terminal state, with the control state as the tiebreaker.
	//
	// Two things can be true at once when an operator cancels: the run's own loop may
	// have finished CLEANLY in the same instant the cancel landed. Recording EXECUTION
	// (completed) while the operator ASKED for cancellation is the one outcome that
	// would let the cockpit claim it stopped a run which actually completed. So a
	// cancelled control state always wins for the persisted status, and the execution
	// outcome is kept in the payload rather than thrown away.
	execStatus := engine.StatusForReason(string(result.Reason))
	// Read the control state once: it is what the operator asked for, independent of
	// what the loop managed to do.
	cs, csErr := ctrl.State(context.Background(), runID)
	if csErr != nil {
		// A read failure must not be mistaken for "not cancelled": fall back to the
		// execution outcome and say so, rather than silently reclassifying the run.
		fmt.Fprintf(r.stderr, "run %s: control state unavailable: %v\n", runID, csErr)
	}
	status, cancelled := resolveTerminal(string(result.Reason), cs)
	payload, _ := json.Marshal(map[string]any{
		"reason":     string(result.Reason),
		"rounds":     result.Rounds,
		"tool_calls": result.ToolCalls,
		"tasks":      len(result.Tasks),
		// execution_status is what the agent loop actually reached; status may differ
		// when a cancel raced it. The two are separate facts and the UI shows both.
		"execution_status": string(execStatus),
		"cancelled":        cancelled,
	})
	if _, err := journalRepo.Transition(context.Background(), runID, status, string(result.Reason), payload); err != nil {
		// A refusal here is expected in one race: the run already reached a terminal
		// status (status transitions are final), so a cancel that arrived just after a
		// clean completion cannot rewrite it.
		switch {
		case errors.Is(err, engine.ErrInvalidTransition):
			fmt.Fprintf(r.stderr, "run %s: terminal transition refused (run already terminal): %v\n", runID, err)
			if cancelled {
				// The status could not be changed (terminal), so the operator's request must
				// be recorded as its own fact or it is silently dropped: the cockpit would
				// show COMPLETED with nothing saying anyone pressed Cancel. control_state
				// already reads CANCELLED; this row explains why the status disagrees.
				//
				// It is journalled as a planner decision rather than a second run.finished:
				// a second finish row would make one run look like it ended twice, and
				// AppendEvent never mutates status, so the audit trail stays additive.
				note, _ := json.Marshal(map[string]any{
					"round": 0, "action": "cancel_requested_after_completion",
					"reason": "operator cancelled after the run had already reached " + string(execStatus),
				})
				if _, aerr := journalRepo.AppendEvent(context.Background(), runID,
					engine.KindPlannerDecision, note, engine.Counters{}); aerr != nil {
					fmt.Fprintf(r.stderr, "run %s: cancel request could not be journalled: %v\n", runID, aerr)
				}
			}
		case errors.Is(err, engine.ErrRunNotFound):
			fmt.Fprintf(r.stderr, "run %s: terminal transition skipped (run gone): %v\n", runID, err)
		default:
			fmt.Fprintf(r.stderr, "run %s: terminal transition: %v\n", runID, err)
		}
	}
	if result.Err != nil && !errors.Is(result.Err, roles.ErrRunCancelled) && !errors.Is(result.Err, context.Canceled) {
		fmt.Fprintf(r.stderr, "run %s: %v\n", runID, result.Err)
	}
}

// resolveTerminal decides the persisted status when an operator cancel may have raced the
// agent loop's own outcome.
//
// The rule: a cancelled control state always wins, because the operator asked for the run
// to stop and recording "COMPLETED" would let the cockpit claim work that was requested
// to end. The execution outcome is not lost — the caller journals it separately — so both
// facts survive.
//
// Paused is deliberately NOT a cancel: a pause stops new dispatch but lets the current
// step finish, so a run that completes while paused genuinely completed.
func resolveTerminal(execReason string, cs control.State) (engine.Status, bool) {
	execStatus := engine.StatusForReason(execReason)
	if cs == control.StateCancelled {
		return engine.StatusCancelled, true
	}
	return execStatus, false
}

// markRunStart records when a run began, for the planner's wall-clock notice.
func (r *runtimeRunner) markRunStart(runID string) {
	r.startMu.Lock()
	defer r.startMu.Unlock()
	if r.startedAt == nil {
		r.startedAt = make(map[string]time.Time)
	}
	r.startedAt[runID] = time.Now()
}

// clearRunStart drops one run's start time when it ends.
func (r *runtimeRunner) clearRunStart(runID string) {
	r.startMu.Lock()
	delete(r.startedAt, runID)
	r.startMu.Unlock()
}

// elapsed reports how long the run has been going, or 0 when unknown.
func (r *runtimeRunner) elapsed(runID string) time.Duration {
	r.startMu.Lock()
	defer r.startMu.Unlock()
	start, ok := r.startedAt[runID]
	if !ok {
		return 0
	}
	return time.Since(start)
}

// timeout reports the run's wall-clock budget, or 0 when unlimited.
func (r *runtimeRunner) timeout(string) time.Duration { return r.cfg.Limit.RunTimeout }
