// Package llm defines the model-facing contract shared by every agent role.
//
// Boundary rules:
//   - Everything a model produces is untrusted input. The loop validates tool
//     call shapes before anything reaches the Tool Gateway, and the Gateway
//     re-validates.
//   - Credentials never appear in Message/Request/Reply values or in any error
//     text produced by this package.
//   - Every call takes a context; the Provider must honour cancellation.
//
// Phase 1 ships one deterministic fake provider and one optional
// OpenAI-compatible provider. Multi-provider failover is Phase 3.
package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Role is the conversational role of a message.
type Role string

const (
	RoleSystem    Role = "system"
	RoleUser      Role = "user"
	RoleAssistant Role = "assistant"
	RoleTool      Role = "tool"
)

// FinishReason explains why generation stopped.
type FinishReason string

const (
	// FinishStop means the model produced a final answer.
	FinishStop FinishReason = "stop"
	// FinishToolCalls means the model wants tools executed.
	FinishToolCalls FinishReason = "tool_calls"
	// FinishLength means the output token budget was exhausted.
	FinishLength FinishReason = "length"
	// FinishContentFilter means the provider refused to continue.
	FinishContentFilter FinishReason = "content_filter"
)

// ToolCall is one function invocation requested by the model.
//
// Name and Arguments are untrusted: the caller must resolve Name through the
// Tool Registry and validate Arguments against the descriptor schema.
type ToolCall struct {
	ID        string
	Name      string
	Arguments json.RawMessage
}

// Message is one entry in the conversation.
type Message struct {
	Role Role
	// Content is the text body. Empty for pure tool-call turns.
	Content string
	// ToolCalls are assistant-initiated calls.
	ToolCalls []ToolCall
	// ToolCallID links a RoleTool message back to the call it answers.
	ToolCallID string
	// ToolName is informational for RoleTool messages (audit/debug only).
	ToolName string
}

// ToolSpec advertises one tool to the model.
type ToolSpec struct {
	Name        string
	Description string
	// InputSchema is a JSON Schema object. It mirrors the Go descriptor.
	InputSchema json.RawMessage
}

// Usage reports token accounting so the loop can enforce a budget.
type Usage struct {
	PromptTokens     int
	CompletionTokens int
	TotalTokens      int
}

// Request is one model turn. The caller owns all budgets.
type Request struct {
	Messages      []Message
	Tools         []ToolSpec
	MaxTokens     int
	Temperature   float64
	TimeoutBudget time.Duration
}

// Reply is one model turn result.
type Reply struct {
	Message      Message
	Usage        Usage
	FinishReason FinishReason
	// Reasoning is the model's chain of thought, when the provider returns one as a separate
	// field (DeepSeek and compatible APIs call it reasoning_content).
	//
	// It is DISPLAY DATA: recorded for the operator to read, never fed back into a later
	// request and never consulted for authorization. A model's private reasoning is untrusted
	// text like any other model output.
	Reasoning string
	// ModelName is recorded for audit; it is never used for authorization.
	ModelName string
}

// Provider is the single model-facing interface.
//
// Implementations must:
//   - return promptly when ctx is done, wrapping ctx.Err();
//   - never mutate the Request;
//   - return ErrUnavailable for transport/failures that are not the caller's fault.
type Provider interface {
	// Name identifies the adapter for audit ("fake", "openai-compat").
	Name() string
	// Chat performs one turn.
	Chat(ctx context.Context, req Request) (Reply, error)
}

var (
	// ErrUnavailable marks a provider-side failure (network, 5xx, rate limit).
	ErrUnavailable = errors.New("llm: provider unavailable")
	// ErrInvalidResponse marks a structurally unusable reply.
	ErrInvalidResponse = errors.New("llm: invalid provider response")
	// ErrBudgetExhausted is returned when the request itself exceeds a budget.
	ErrBudgetExhausted = errors.New("llm: token budget exhausted")
	// ErrInvalidRequest reports a request that must not be sent: it would be charged for more
	// than the caller configured, or it is malformed in a way the provider would silently
	// repair (e.g. a missing completion cap becoming the provider's own default).
	ErrInvalidRequest = errors.New("llm: invalid request")
)

// ErrToolCallMissingID reports a provider tool call without an identifier.
// Such a call cannot be correlated with its result, so it is rejected rather
// than guessed.
var ErrToolCallMissingID = errors.New("llm: tool call without id")

// Validate performs the structural checks the loop relies on. It is applied to
// every Reply before any tool call is dispatched.
func (r Reply) Validate(toolNames func(string) bool) error {
	switch r.FinishReason {
	case FinishStop, FinishToolCalls, FinishLength, FinishContentFilter, "":
	default:
		return fmt.Errorf("%w: unknown finish reason %q", ErrInvalidResponse, r.FinishReason)
	}

	if len(r.Message.ToolCalls) > 0 && r.FinishReason != FinishToolCalls {
		return fmt.Errorf("%w: tool calls present but finish reason is %q", ErrInvalidResponse, r.FinishReason)
	}
	if r.FinishReason == FinishToolCalls && len(r.Message.ToolCalls) == 0 {
		return fmt.Errorf("%w: finish reason tool_calls without tool calls", ErrInvalidResponse)
	}

	seen := make(map[string]struct{}, len(r.Message.ToolCalls))
	for i, call := range r.Message.ToolCalls {
		if strings.TrimSpace(call.ID) == "" {
			return fmt.Errorf("%w (index %d)", ErrToolCallMissingID, i)
		}
		if _, dup := seen[call.ID]; dup {
			return fmt.Errorf("%w: duplicate tool call id %q", ErrInvalidResponse, call.ID)
		}
		seen[call.ID] = struct{}{}

		if strings.TrimSpace(call.Name) == "" {
			return fmt.Errorf("%w: tool call %q has empty name", ErrInvalidResponse, call.ID)
		}
		if toolNames != nil && !toolNames(call.Name) {
			// Unknown tools are not an adapter error: the Gateway owns the
			// deny decision and records it. Leave the call intact.
			continue
		}
		if len(call.Arguments) == 0 {
			// Normalise "no arguments" to an empty object so downstream
			// schema validation has something to validate.
			r.Message.ToolCalls[i].Arguments = json.RawMessage(`{}`)
			continue
		}
		if !json.Valid(call.Arguments) {
			return fmt.Errorf("%w: tool call %q arguments are not valid JSON", ErrInvalidResponse, call.ID)
		}
	}
	return nil
}

// UsageAdd accumulates token usage.
func (u Usage) Add(other Usage) Usage {
	return Usage{
		PromptTokens:     u.PromptTokens + other.PromptTokens,
		CompletionTokens: u.CompletionTokens + other.CompletionTokens,
		TotalTokens:      u.TotalTokens + other.TotalTokens,
	}
}
