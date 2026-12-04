package main

// Run-level LLM provider wrapper: enforce the user's Run ceiling and account cost.
//
// Why not internal/llm/llmbudget: that Budget wraps a provider and owns ONE counter,
// which is the right shape for "the run may spend X" but it cannot give each Worker an
// independent allowance. internal/llm/runbudget owns the pool and the Worker allowances,
// and this adapter is the thin seam that points the provider at that pool:
//
//   - BEFORE each call it asks the pool whether the run can still afford one;
//   - AFTER each call it charges the pool the estimated cost.
//
// Cost is therefore counted exactly once, no matter how many roles run, and the check
// happens before the network so an exhausted run never reaches the API.

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/Yvf3s/agentx/internal/agent"
	"github.com/Yvf3s/agentx/internal/config"
	"github.com/Yvf3s/agentx/internal/llm"
	"github.com/Yvf3s/agentx/internal/llm/llmbudget"
	"github.com/Yvf3s/agentx/internal/llm/runbudget"
)

// errRunBudgetExhausted reports that the run cannot afford another provider call.
var errRunBudgetExhausted = fmt.Errorf("%w: run budget exhausted", llmbudget.ErrBudgetExhausted)

// pricingCost returns the run's price table as a usage->USD function, so a worker's
// own cost allowance is priced exactly like the run pool's.
func pricingCost(cfg config.Config) func(llm.Usage) float64 {
	pricing := llmbudget.Pricing{
		InputPerMillion:  cfg.LLM.PricingInputPerMillion,
		OutputPerMillion: cfg.LLM.PricingOutputPerMillion,
	}
	return pricing.Cost
}

// runProvider enforces one Run's spending ceiling across every role.
type runProvider struct {
	inner   llm.Provider
	pool    *runbudget.Run
	pricing llmbudget.Pricing
	// onSpend records each charged call for persistence, so the cockpit's numbers
	// survive a restart. nil disables recording (tests).
	onSpend func(costUSD float64, cumulative float64)
	// topUp asks the group for more allocation when this run's is short (T6-04 P0-2). It
	// returns the run's new total allocation. nil means "no dynamic allocation": a shortfall
	// is then a plain refusal.
	topUp func(ctx context.Context, neededUSD float64) (newAllocationUSD float64, err error)
}

// newRunProvider wraps inner so every call is checked and charged against pool.
func newRunProvider(inner llm.Provider, pool *runbudget.Run, pricing llmbudget.Pricing) *runProvider {
	return &runProvider{inner: inner, pool: pool, pricing: pricing}
}

// withTopUp installs the dynamic-allocation callback (T6-04 P0-2).
func (p *runProvider) withTopUp(fn func(ctx context.Context, neededUSD float64) (float64, error)) *runProvider {
	p.topUp = fn
	return p
}

// Name implements llm.Provider.
func (p *runProvider) Name() string { return p.inner.Name() }

// estimateUSD is the cost reserved BEFORE a call, so concurrent callers cannot
// collectively overshoot the ceiling. It is deliberately generous: the exact cost is
// unknown until the reply arrives, and undershooting the estimate is what lets a burst
// of concurrent calls exceed the ceiling.
func (p *runProvider) estimateUSD(req llm.Request) float64 {
	// The reservation must cover the WORST case, because it is what concurrent callers contend
	// for. Two things were wrong with the previous estimator, and both under-reserved:
	//
	//  1. it counted only message CONTENT, ignoring the TOOL DESCRIPTORS that are re-sent on
	//     every single request (measured: a realistic worker request is ~2,300 prompt tokens
	//     against a 15-tool catalogue, while the old formula produced 442 — a 5.3x
	//     under-reservation, enough for a concurrent burst to cross the group ceiling);
	//  2. it divided by 4, which is optimistic for JSON/schema-heavy and CJK text.
	//
	// agent.EstimatePromptTokens is the SAME function the input ceiling enforces, so the
	// amount reserved and the amount allowed can never disagree. It over-counts on purpose:
	// over-reserving refuses a call too early (costs a run), under-reserving overspends
	// (costs money that was not authorized).
	promptTokens := agent.EstimatePromptTokens(req)
	return p.pricing.Cost(llm.Usage{PromptTokens: promptTokens, CompletionTokens: req.MaxTokens})
}

// Chat implements llm.Provider.
// workerCallKey marks a context as belonging to a Worker that holds its own allowance.
type workerCallKey struct{}

// withWorkerCall marks ctx so runProvider knows this call spends a Worker's reservation
// rather than competing with it.
func withWorkerCall(ctx context.Context) context.Context {
	return context.WithValue(ctx, workerCallKey{}, true)
}

// isWorkerCall reports whether ctx was marked by withWorkerCall.
func isWorkerCall(ctx context.Context) bool {
	v, _ := ctx.Value(workerCallKey{}).(bool)
	return v
}

func (p *runProvider) Chat(ctx context.Context, req llm.Request) (llm.Reply, error) {
	estimate := p.estimateUSD(req)
	// A Worker's calls spend the allowance it was already granted, so they must not also be
	// blocked by that same reservation being counted as committed capacity (see
	// runbudget.TryBeginCallForWorker). Roles without an allowance (MainAgent, Planner) draw
	// straight from the run and take the stricter path.
	tryBegin := p.pool.TryBeginCall
	if isWorkerCall(ctx) {
		tryBegin = p.pool.TryBeginCallForWorker
	}
	ok, err := tryBegin(ctx, estimate)

	// T6-04 P0-2: a run whose ALLOCATION is short (but whose group has headroom) asks for a
	// top-up and retries, instead of failing the task. This is the difference between "budget
	// controls spending" and "budget controls completion".
	if err != nil && errors.Is(err, runbudget.ErrRunAllocationExhausted) {
		if p.topUp != nil {
			newAlloc, terr := p.topUp(ctx, estimate)
			if terr == nil && newAlloc > 0 {
				// Retry once against the enlarged allocation. A second shortfall means the group
				// genuinely cannot fund it, which is a pause.
				ok, err = tryBegin(ctx, estimate)
				if err == nil && ok {
					return p.dispatch(ctx, req, estimate)
				}
			}
			// Top-up refused (no headroom, or the group is breached): surface as allocation
			// exhausted so the loop pauses rather than blaming the provider.
			return llm.Reply{}, fmt.Errorf("%w: top-up unavailable: %v", agent.ErrRunAllocationExhausted, terr)
		}
		return llm.Reply{}, fmt.Errorf("%w: no top-up configured", agent.ErrRunAllocationExhausted)
	}
	if err != nil {
		return llm.Reply{}, err
	}
	if !ok {
		// Report the ceiling that refused it, not a guess.
		_, ceiling, _ := p.pool.Spend()
		return llm.Reply{}, fmt.Errorf("%w: reached the %.2f USD ceiling", errRunBudgetExhausted, ceiling)
	}
	return p.dispatch(ctx, req, estimate)
}

// dispatch performs the provider call and settles it. It is split out so the top-up path can
// reuse the exact same send-and-settle logic.
func (p *runProvider) dispatch(ctx context.Context, req llm.Request, estimate float64) (llm.Reply, error) {

	reply, callErr := p.inner.Chat(ctx, req)
	if callErr != nil {
		// A request that TIMED OUT (or was cancelled after being sent) has an UNKNOWN
		// cost: the provider may have processed it and charged tokens. For a hard global
		// ceiling the safe direction is to KEEP the reservation as spent, not to release
		// it. A definitive failure (e.g. a 4xx rejected before any generation) consumed no
		// money and settles at zero. We do NOT retry here: the caller decides.
		if isUnknownCostError(callErr) {
			p.pool.SettleCallUnknown(estimate)
		} else {
			p.pool.SettleCall(estimate, 0)
		}
		return llm.Reply{}, callErr
	}
	cost := p.pricing.Cost(reply.Usage)
	p.pool.SettleCall(estimate, cost)
	if p.onSpend != nil {
		p.onSpend(cost, p.pool.Report().SpentUSD)
	}
	return reply, nil
}

// isUnknownCostError reports whether a provider error left the call's cost UNKNOWN — i.e.
// the request may have reached the model and consumed tokens. Timeouts and context
// cancellation after dispatch are the canonical cases; a definitive protocol/HTTP error
// (bad request, auth) is NOT unknown (no generation happened).
func isUnknownCostError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return true
	}
	// The openai-compat provider wraps a timeout as a net error; treat a timeout string as
	// unknown too. This is deliberately conservative (keeps the reservation).
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "timeout") || strings.Contains(msg, "timed out") ||
		strings.Contains(msg, "deadline exceeded")
}

// RunStats reports the pool state for the API and the cockpit.
func (p *runProvider) RunStats() runbudget.Report { return p.pool.Report() }

// budgetPool is the seam the lifecycle uses to reserve Worker allowances and to report
// them. A nil pool means "no Run-level enforcement configured" (tests, --no-db).
type budgetPool interface {
	Reserve(runbudget.Limits) (*runbudget.Allowance, error)
	Report() runbudget.Report
}

// asPool narrows a *runbudget.Run to the interface the lifecycle needs.
func asPool(r *runbudget.Run) budgetPool {
	if r == nil {
		return nil
	}
	return r
}

// isRunBudgetExhausted reports whether err is the run's ceiling stopping the call.
func isRunBudgetExhausted(err error) bool {
	return errors.Is(err, llmbudget.ErrBudgetExhausted)
}

// minCompletionReserveUSD is the headroom a top-up must leave every OTHER unfinished run.
//
// It is what stops a greedy run from starving a sibling that is one call from finishing: when
// Run A asks for more, the group first sets aside this much for each other open run, and only
// the remainder is grantable. The value is one worst-case call (the pilot's per-request
// worst case is ~$0.0084), rounded up so a sibling can always afford at least a few more
// calls to conclude.
const minCompletionReserveUSD = 0.05
