// Package llmbudget enforces a run-level LLM request budget and records usage.
//
// It is a decorator around llm.Provider: every call passes through the budget check
// BEFORE reaching the real provider, and the usage the provider reports is recorded
// so cost and token metrics come from real API data rather than estimates made
// afterwards.
//
// Why a decorator and not a change to the Loop or the provider: the frozen
// llm.Provider contract (ADR-0005) already carries everything needed. A decorator
// keeps the budget logic in one place, makes it impossible for a role to hold its
// own counter (all roles wrap the same instance), and leaves the contract untouched.
package llmbudget

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/Yvf3s/agentx/internal/llm"
)

// Errors returned by this package.
var (
	// ErrBudgetExhausted reports that the run has used its request allowance.
	ErrBudgetExhausted = errors.New("llmbudget: request budget exhausted")
	// ErrCostCeiling reports that the estimated cost has reached its ceiling.
	ErrCostCeiling = errors.New("llmbudget: cost ceiling reached")
	// ErrUsageUnknown reports that a response carried no usable usage, so the cost
	// cannot be accounted for and the run must not silently continue.
	ErrUsageUnknown = errors.New("llmbudget: usage missing or invalid")
)

// Pricing is the per-token price used for the conservative estimate.
//
// Prices are centralised here on purpose: no business code may hard-code a rate.
// Values are expressed per 1,000,000 tokens (USD) and should be set to the
// provider's PEAK rate so the estimate is an upper bound rather than optimistic.
type Pricing struct {
	// InputPerMillion is USD per 1M prompt tokens.
	InputPerMillion float64
	// OutputPerMillion is USD per 1M completion tokens.
	OutputPerMillion float64
}

// Cost returns the USD estimate for a usage report.
func (p Pricing) Cost(u llm.Usage) float64 {
	return float64(u.PromptTokens)/1e6*p.InputPerMillion +
		float64(u.CompletionTokens)/1e6*p.OutputPerMillion
}

// Limits bound one run.
type Limits struct {
	// MaxRequests is the hard cap on provider calls for the whole run.
	MaxRequests int
	// MaxCostUSD stops the run when the accumulated estimate reaches this value.
	MaxCostUSD float64
	// Pricing is the rate table for the estimate.
	Pricing Pricing
}

// Caveat is a single recorded provider call.
type Caveat struct {
	RequestIndex     int           `json:"request_index"`
	Model            string        `json:"model"`
	PromptTokens     int           `json:"prompt_tokens"`
	CompletionTokens int           `json:"completion_tokens"`
	TotalTokens      int           `json:"total_tokens"`
	CostUSD          float64       `json:"cost_usd"`
	UsageKnown       bool          `json:"usage_known"`
	FinishReason     string        `json:"finish_reason"`
	Latency          time.Duration `json:"latency_ns"`
	StartedAt        time.Time     `json:"started_at"`
}

// Report is the run-level accounting.
type Report struct {
	Provider          string   `json:"provider"`
	Model             string   `json:"model"`
	RequestCount      int      `json:"request_count"`
	MaxRequests       int      `json:"max_requests"`
	PromptTokens      int      `json:"prompt_tokens"`
	CompletionTokens  int      `json:"completion_tokens"`
	TotalTokens       int      `json:"total_tokens"`
	EstimatedCostUSD  float64  `json:"estimated_cost_usd"`
	CostCeilingUSD    float64  `json:"cost_ceiling_usd"`
	UnknownUsageCalls int      `json:"unknown_usage_calls"`
	Calls             []Caveat `json:"calls"`
	// Pricing is echoed so a reader can recompute the estimate.
	Pricing Pricing `json:"pricing"`
}

// Budget wraps a provider with a hard request and cost ceiling.
//
// Thread safety: safe for concurrent use; the counter is mutex-protected.
// Ownership: owns no goroutines.
type Budget struct {
	inner  llm.Provider
	limits Limits
	now    func() time.Time

	mu           sync.Mutex
	requests     int
	costUSD      float64
	unknownUsage int
	closed       bool
	calls        []Caveat
	model        string
}

// New wraps a provider with a budget.
func New(inner llm.Provider, limits Limits) (*Budget, error) {
	if inner == nil {
		return nil, fmt.Errorf("%w: nil provider", ErrBudgetExhausted)
	}
	if limits.MaxRequests < 1 {
		return nil, fmt.Errorf("%w: MaxRequests must be >= 1", ErrBudgetExhausted)
	}
	if limits.MaxCostUSD <= 0 {
		return nil, fmt.Errorf("%w: MaxCostUSD must be > 0", ErrBudgetExhausted)
	}
	return &Budget{inner: inner, limits: limits, now: time.Now}, nil
}

// Name implements llm.Provider.
func (b *Budget) Name() string { return b.inner.Name() }

// Chat implements llm.Provider.
//
// The budget is checked BEFORE the call, so an exhausted run never reaches the
// network. A response without usable usage is recorded as UNKNOWN and the run is
// stopped rather than allowed to continue unaccounted.
func (b *Budget) Chat(ctx context.Context, req llm.Request) (llm.Reply, error) {
	b.mu.Lock()
	if b.requests >= b.limits.MaxRequests {
		b.mu.Unlock()
		return llm.Reply{}, fmt.Errorf("%w: used %d of %d", ErrBudgetExhausted, b.requests, b.limits.MaxRequests)
	}
	if b.costUSD >= b.limits.MaxCostUSD {
		used, ceiling := b.costUSD, b.limits.MaxCostUSD
		b.mu.Unlock()
		return llm.Reply{}, fmt.Errorf("%w: estimated %.4f USD >= %.2f USD", ErrCostCeiling, used, ceiling)
	}
	// Reserve the slot before the call so concurrent callers cannot overshoot.
	b.requests++
	index := b.requests
	b.mu.Unlock()

	started := b.now()
	reply, err := b.inner.Chat(ctx, req)
	latency := b.now().Sub(started)

	if err != nil {
		// A failed call still consumed an attempt; the slot stays reserved. That is
		// deliberate: a provider that fails repeatedly must not get unlimited tries.
		b.mu.Lock()
		b.calls = append(b.calls, Caveat{
			RequestIndex: index, Model: reqModel(reply, b.model),
			UsageKnown: false, FinishReason: "error", Latency: latency, StartedAt: started,
		})
		b.unknownUsage++
		b.mu.Unlock()
		return llm.Reply{}, err
	}

	usage := reply.Usage
	known := usage.PromptTokens > 0 || usage.CompletionTokens > 0
	cost := 0.0
	if known {
		cost = b.limits.Pricing.Cost(usage)
	}

	b.mu.Lock()
	b.calls = append(b.calls, Caveat{
		RequestIndex: index, Model: reply.ModelName,
		PromptTokens: usage.PromptTokens, CompletionTokens: usage.CompletionTokens,
		TotalTokens: usage.TotalTokens, CostUSD: cost, UsageKnown: known,
		FinishReason: string(reply.FinishReason), Latency: latency, StartedAt: started,
	})
	b.costUSD += cost
	if !known {
		b.unknownUsage++
	}
	if reply.ModelName != "" {
		b.model = reply.ModelName
	}
	b.mu.Unlock()

	if !known {
		// The task requires stopping rather than continuing with an unaccounted call.
		return llm.Reply{}, fmt.Errorf("%w: request %d returned no usable usage", ErrUsageUnknown, index)
	}
	return reply, nil
}

// Report returns the run-level accounting snapshot.
func (b *Budget) Report() Report {
	b.mu.Lock()
	defer b.mu.Unlock()
	r := Report{
		Provider:          b.inner.Name(),
		Model:             b.model,
		RequestCount:      b.requests,
		MaxRequests:       b.limits.MaxRequests,
		EstimatedCostUSD:  b.costUSD,
		CostCeilingUSD:    b.limits.MaxCostUSD,
		UnknownUsageCalls: b.unknownUsage,
		Pricing:           b.limits.Pricing,
		Calls:             append([]Caveat(nil), b.calls...),
	}
	for _, c := range b.calls {
		r.PromptTokens += c.PromptTokens
		r.CompletionTokens += c.CompletionTokens
		r.TotalTokens += c.TotalTokens
	}
	return r
}

// Remaining returns how many requests are left.
func (b *Budget) Remaining() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := b.limits.MaxRequests - b.requests
	if n < 0 {
		return 0
	}
	return n
}

// reqModel picks the model name for a failed call: the reply's if present, else the
// last model that answered, else empty.
func reqModel(reply llm.Reply, last string) string {
	if reply.ModelName != "" {
		return reply.ModelName
	}
	return last
}

var _ llm.Provider = (*Budget)(nil)
