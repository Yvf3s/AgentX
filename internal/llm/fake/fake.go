// Package fake provides a deterministic in-memory llm.Provider.
//
// It exists so the agent loop, the tool gateway and the security decisions can
// be tested reproducibly without network access, without credentials and
// without a real model. It is the default provider in development and test.
//
// A Script is a fixed list of turns. Each Chat consumes the next turn, which
// makes assertions exact: a test knows precisely how many model turns ran.
package fake

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/Yvf3s/agentx/internal/llm"
)

// Step is one scripted model turn.
type Step struct {
	// Content is the assistant text for this turn.
	Content string
	// ToolCalls requested by this turn. Non-empty implies FinishToolCalls.
	ToolCalls []ToolCall
	// Finish overrides the derived finish reason (e.g. to script FinishLength).
	Finish llm.FinishReason
	// Usage is reported verbatim.
	Usage llm.Usage
	// Err, when set, makes this turn fail with the given error.
	Err error
	// Delay blocks the turn until the delay elapses or ctx is cancelled.
	Delay time.Duration
}

// ToolCall is a scripted tool invocation.
type ToolCall struct {
	ID string
	// Name is the tool requested.
	Name string
	// Args is the JSON arguments string; invalid JSON is passed through on
	// purpose so tests can prove the loop rejects it.
	Args string
}

// Script behaviour when the script is exhausted.
type Exhaustion string

const (
	// ExhaustStop answers with a final text and FinishStop.
	ExhaustStop Exhaustion = "stop"
	// ExhaustError returns an error.
	ExhaustError Exhaustion = "error"
	// ExhaustLoop repeats the last step forever (used to prove max-rounds).
	ExhaustLoop Exhaustion = "loop"
)

// Provider is a scripted llm.Provider. Safe for concurrent use.
type Provider struct {
	mu       sync.Mutex
	steps    []Step
	next     int
	onEmpty  Exhaustion
	calls    int
	requests []llm.Request
	model    string
}

// Option configures a Provider.
type Option func(*Provider)

// WithExhaustion sets the behaviour when the script runs out.
func WithExhaustion(e Exhaustion) Option { return func(p *Provider) { p.onEmpty = e } }

// WithModelName sets the reported model name.
func WithModelName(name string) Option { return func(p *Provider) { p.model = name } }

// New builds a Provider from a script.
func New(steps []Step, opts ...Option) *Provider {
	p := &Provider{
		steps:   append([]Step(nil), steps...),
		onEmpty: ExhaustStop,
		model:   "fake/scripted",
	}
	for _, o := range opts {
		o(p)
	}
	return p
}

// Name implements llm.Provider.
func (p *Provider) Name() string { return "fake" }

// Calls reports how many Chat invocations were served.
func (p *Provider) Calls() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls
}

// Requests returns a copy of every Request received, for assertions.
func (p *Provider) Requests() []llm.Request {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]llm.Request, len(p.requests))
	copy(out, p.requests)
	return out
}

// Chat implements llm.Provider.
func (p *Provider) Chat(ctx context.Context, req llm.Request) (llm.Reply, error) {
	p.mu.Lock()
	p.calls++
	p.requests = append(p.requests, cloneRequest(req))
	idx := p.next
	if idx < len(p.steps) {
		p.next++
	}
	exhaustion := p.onEmpty
	model := p.model
	p.mu.Unlock()

	select {
	case <-ctx.Done():
		return llm.Reply{}, ctx.Err()
	default:
	}

	if idx >= len(p.steps) {
		switch exhaustion {
		case ExhaustError:
			return llm.Reply{}, fmt.Errorf("%w: script exhausted", llm.ErrUnavailable)
		case ExhaustLoop:
			idx = len(p.steps) - 1
			if idx < 0 {
				return llm.Reply{}, fmt.Errorf("%w: empty script with loop exhaustion", llm.ErrUnavailable)
			}
		default:
			return llm.Reply{
				Message:      llm.Message{Role: llm.RoleAssistant, Content: "done (script exhausted)"},
				FinishReason: llm.FinishStop,
				ModelName:    model,
				Usage:        llm.Usage{PromptTokens: 1, CompletionTokens: 1, TotalTokens: 2},
			}, nil
		}
	}

	step := p.steps[idx]
	if step.Delay > 0 {
		timer := time.NewTimer(step.Delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return llm.Reply{}, ctx.Err()
		case <-timer.C:
		}
	}
	if step.Err != nil {
		return llm.Reply{}, step.Err
	}

	calls := make([]llm.ToolCall, 0, len(step.ToolCalls))
	for _, tc := range step.ToolCalls {
		args := tc.Args
		if args == "" {
			args = "{}"
		}
		calls = append(calls, llm.ToolCall{
			ID:        tc.ID,
			Name:      tc.Name,
			Arguments: json.RawMessage(args),
		})
	}

	finish := step.Finish
	if finish == "" {
		if len(calls) > 0 {
			finish = llm.FinishToolCalls
		} else {
			finish = llm.FinishStop
		}
	}

	return llm.Reply{
		Message: llm.Message{
			Role:      llm.RoleAssistant,
			Content:   step.Content,
			ToolCalls: calls,
		},
		Usage:        step.Usage,
		FinishReason: finish,
		ModelName:    model,
	}, nil
}

func cloneRequest(req llm.Request) llm.Request {
	out := req
	out.Messages = make([]llm.Message, len(req.Messages))
	copy(out.Messages, req.Messages)
	out.Tools = make([]llm.ToolSpec, len(req.Tools))
	copy(out.Tools, req.Tools)
	return out
}
