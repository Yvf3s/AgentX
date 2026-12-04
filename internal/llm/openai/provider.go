// Package openai implements an llm.Provider for OpenAI-compatible chat
// completion endpoints (POST /chat/completions).
//
// Scope and constraints:
//   - Opt-in only: the default provider is fake. This adapter is exercised by an
//     optional smoke test that requires an operator-supplied endpoint/key.
//   - Standard library only: net/http + encoding/json. No vendor SDK is pulled
//     into the dependency graph for one endpoint shape.
//   - The API key is sent as a header and never logged, stored or echoed in an
//     error message. Errors are wrapped with the HTTP status, not the body when
//     the body could contain provider-side detail.
//   - Every request is bounded by the caller's context and by the client
//     timeout configured at construction.
//   - Provider output is untrusted: the reply is mapped into the same Reply
//     type as the fake provider, and the loop validates it identically.
package openai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Yvf3s/agentx/internal/llm"
)

// Options configure the adapter.
type Options struct {
	// DisableThinking sends {"thinking":{"type":"disabled"}}. DeepSeek enables
	// reasoning by default for some models; this keeps the first round a plain chat
	// completion so the baseline is comparable and cheaper.
	DisableThinking bool
	// ToolChoice sets the request's tool_choice field. Empty omits it (provider
	// default). "auto" lets the model decide, which is what this phase requires.
	ToolChoice string
	// BaseURL is the API root, e.g. "https://api.example.invalid/v1".
	BaseURL string
	// Model is the provider model identifier.
	Model string
	// APIKey is the bearer credential.
	APIKey string
	// Timeout bounds one HTTP exchange.
	Timeout time.Duration
	// HTTPClient may be injected in tests; nil uses a default client.
	HTTPClient *http.Client
}

// maxResponseBytes bounds a provider response so a hostile endpoint cannot
// exhaust memory.
const maxResponseBytes = 4 << 20 // 4 MiB

// Provider is an OpenAI-compatible llm.Provider.
type Provider struct {
	baseURL         string
	model           string
	apiKey          string
	client          *http.Client
	disableThinking bool
	toolChoice      string
}

// New validates options and builds the provider.
func New(opts Options) (*Provider, error) {
	if strings.TrimSpace(opts.BaseURL) == "" {
		return nil, errors.New("openai: base URL required")
	}
	if opts.ToolChoice != "" && opts.ToolChoice != "auto" && opts.ToolChoice != "none" && opts.ToolChoice != "required" {
		return nil, fmt.Errorf("openai: unsupported tool_choice %q", opts.ToolChoice)
	}
	if !strings.HasPrefix(opts.BaseURL, "http://") && !strings.HasPrefix(opts.BaseURL, "https://") {
		return nil, errors.New("openai: base URL must be http(s)")
	}
	if strings.TrimSpace(opts.Model) == "" {
		return nil, errors.New("openai: model required")
	}
	if strings.TrimSpace(opts.APIKey) == "" {
		return nil, errors.New("openai: api key required")
	}
	client := opts.HTTPClient
	if client == nil {
		timeout := opts.Timeout
		if timeout <= 0 {
			timeout = 30 * time.Second
		}
		client = &http.Client{Timeout: timeout}
	}
	return &Provider{
		baseURL:         strings.TrimSuffix(opts.BaseURL, "/"),
		model:           opts.Model,
		apiKey:          opts.APIKey,
		client:          client,
		disableThinking: opts.DisableThinking,
		toolChoice:      opts.ToolChoice,
	}, nil
}

// Name implements llm.Provider.
func (p *Provider) Name() string { return "openai-compat" }

type wireMessage struct {
	Role    string `json:"role"`
	Content string `json:"content,omitempty"`
	// ReasoningContent is the chain of thought some providers return as a separate field.
	//
	// It is read, never sent: sending it back would let a model's private reasoning become
	// part of the next request, which is both a cost and a prompt-injection surface.
	ReasoningContent string         `json:"reasoning_content,omitempty"`
	ToolCalls        []wireToolCall `json:"tool_calls,omitempty"`
	ToolCallID       string         `json:"tool_call_id,omitempty"`
	Name             string         `json:"name,omitempty"`
}

type wireToolCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

type wireTool struct {
	Type     string `json:"type"`
	Function struct {
		Name        string          `json:"name"`
		Description string          `json:"description"`
		Parameters  json.RawMessage `json:"parameters"`
	} `json:"function"`
}

// wireThinking is the DeepSeek thinking switch.
type wireThinking struct {
	Type string `json:"type"`
}

type wireRequest struct {
	Model     string        `json:"model"`
	Messages  []wireMessage `json:"messages"`
	Tools     []wireTool    `json:"tools,omitempty"`
	MaxTokens int           `json:"max_tokens,omitempty"`
	// ToolChoice is sent only when configured; "auto" is the default the model sees
	// when tools are present, but being explicit makes the request reproducible.
	ToolChoice string `json:"tool_choice,omitempty"`
	// Thinking is DeepSeek-specific; omitted for other compatible providers.
	Thinking *wireThinking `json:"thinking,omitempty"`
	// Stream is always false in the first round: the adapter reads a single JSON
	// response, so asking for a stream would break parsing.
	Stream bool `json:"stream"`
	// Temperature is a pointer so an explicit 0 (deterministic sampling) is
	// transmitted instead of being dropped by omitempty.
	Temperature *float64 `json:"temperature,omitempty"`
}

type wireResponse struct {
	Model   string `json:"model"`
	Choices []struct {
		Message      wireMessage `json:"message"`
		FinishReason string      `json:"finish_reason"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
		TotalTokens      int `json:"total_tokens"`
	} `json:"usage"`
	Error *struct {
		Message string `json:"message"`
		Type    string `json:"type"`
	} `json:"error"`
}

// Chat implements llm.Provider.
// Chat sends one completion request, retrying TRANSIENT failures.
//
// A 502/503/504 or a dropped connection is the provider being briefly unavailable, not a
// verdict about the request. Treating it as fatal ended a run that had done 34 rounds of
// real work (run-ae3d0a24a30bdd59: "llm: provider unavailable: http 502" → run PARTIAL).
//
// The retry is bounded and backoff-based, and it NEVER retries a request the provider has
// already answered with a decision: 4xx (bad request, auth, content policy) is returned
// immediately, because retrying it just spends the run's budget on a certain failure.
func (p *Provider) Chat(ctx context.Context, req llm.Request) (llm.Reply, error) {
	var lastErr error
	for attempt := 0; attempt <= maxTransientRetries; attempt++ {
		if attempt > 0 {
			// Backoff, bounded by the caller's context so a cancelled run stops at once.
			delay := time.Duration(attempt) * transientRetryBackoff
			select {
			case <-ctx.Done():
				return llm.Reply{}, ctx.Err()
			case <-time.After(delay):
			}
		}
		reply, err := p.chatOnce(ctx, req)
		if err == nil {
			return reply, nil
		}
		lastErr = err
		if !isTransientProviderError(err) {
			return llm.Reply{}, err
		}
	}
	return llm.Reply{}, lastErr
}

// isTransientProviderError reports whether retrying could plausibly succeed.
func isTransientProviderError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	// 5xx and transport-level failures are worth another attempt; 4xx is not.
	for _, code := range []string{"http 500", "http 502", "http 503", "http 504"} {
		if strings.Contains(msg, code) {
			return true
		}
	}
	return strings.Contains(msg, "transport:") ||
		strings.Contains(msg, "read body:") ||
		strings.Contains(msg, "connection reset")
}

const (
	// maxTransientRetries is how many EXTRA attempts follow a transient failure.
	maxTransientRetries = 2
	// transientRetryBackoff is multiplied by the attempt number (1x, 2x).
	transientRetryBackoff = 1500 * time.Millisecond
)

func (p *Provider) chatOnce(ctx context.Context, req llm.Request) (llm.Reply, error) {
	// A zero completion cap must NEVER be sent as "no cap".
	//
	// wireRequest.MaxTokens carries `omitempty`, so a zero value would be DROPPED from the
	// JSON and the provider would apply its own default — which can be far larger than the
	// budget assumed. The run loop refuses MaxTokens < 1, but this adapter is a public entry
	// point and must not depend on a caller having done that check.
	if req.MaxTokens < 1 {
		return llm.Reply{}, fmt.Errorf("%w: max_tokens must be >= 1 (got %d)", llm.ErrInvalidRequest, req.MaxTokens)
	}
	body, err := json.Marshal(p.buildRequest(req))
	if err != nil {
		return llm.Reply{}, fmt.Errorf("openai: encode request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, p.baseURL+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return llm.Reply{}, fmt.Errorf("openai: build request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Authorization", "Bearer "+p.apiKey)

	resp, err := p.client.Do(httpReq)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return llm.Reply{}, ctxErr
		}
		return llm.Reply{}, fmt.Errorf("%w: transport: %v", llm.ErrUnavailable, redact(err.Error(), p.apiKey))
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		_ = resp.Body.Close()
	}()

	payload, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return llm.Reply{}, fmt.Errorf("%w: read body: %v", llm.ErrUnavailable, redact(err.Error(), p.apiKey))
	}

	switch {
	case resp.StatusCode == http.StatusOK:
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return llm.Reply{}, fmt.Errorf("%w: http %d", llm.ErrUnavailable, resp.StatusCode)
	default:
		return llm.Reply{}, fmt.Errorf("%w: http %d", llm.ErrInvalidResponse, resp.StatusCode)
	}

	var parsed wireResponse
	if err := json.Unmarshal(payload, &parsed); err != nil {
		return llm.Reply{}, fmt.Errorf("%w: decode response: %v", llm.ErrInvalidResponse, err)
	}
	if parsed.Error != nil {
		return llm.Reply{}, fmt.Errorf("%w: provider error: %s", llm.ErrUnavailable,
			redact(strings.TrimSpace(parsed.Error.Message), p.apiKey))
	}
	if len(parsed.Choices) == 0 {
		return llm.Reply{}, fmt.Errorf("%w: no choices", llm.ErrInvalidResponse)
	}

	choice := parsed.Choices[0]
	calls := make([]llm.ToolCall, 0, len(choice.Message.ToolCalls))
	for _, tc := range choice.Message.ToolCalls {
		args := tc.Function.Arguments
		if strings.TrimSpace(args) == "" {
			args = "{}"
		}
		calls = append(calls, llm.ToolCall{
			ID:        tc.ID,
			Name:      tc.Function.Name,
			Arguments: json.RawMessage(args),
		})
	}

	finish, err := mapFinishReason(choice.FinishReason, len(calls))
	if err != nil {
		return llm.Reply{}, err
	}

	return llm.Reply{
		Message: llm.Message{
			Role:      llm.RoleAssistant,
			Content:   choice.Message.Content,
			ToolCalls: calls,
		},
		Usage: llm.Usage{
			PromptTokens:     parsed.Usage.PromptTokens,
			CompletionTokens: parsed.Usage.CompletionTokens,
			TotalTokens:      parsed.Usage.TotalTokens,
		},
		FinishReason: finish,
		Reasoning:    choice.Message.ReasoningContent,
		ModelName:    firstNonEmpty(parsed.Model, p.model),
	}, nil
}

func (p *Provider) buildRequest(req llm.Request) wireRequest {
	out := wireRequest{
		Model:     p.model,
		MaxTokens: req.MaxTokens,
		Messages:  make([]wireMessage, 0, len(req.Messages)),
		Stream:    false,
	}
	if p.toolChoice != "" {
		out.ToolChoice = p.toolChoice
	}
	if p.disableThinking {
		out.Thinking = &wireThinking{Type: "disabled"}
	}
	temp := req.Temperature
	out.Temperature = &temp
	for _, m := range req.Messages {
		wm := wireMessage{
			Role:       string(m.Role),
			Content:    m.Content,
			ToolCallID: m.ToolCallID,
			Name:       m.ToolName,
		}
		for _, call := range m.ToolCalls {
			var wtc wireToolCall
			wtc.ID = call.ID
			wtc.Type = "function"
			wtc.Function.Name = call.Name
			wtc.Function.Arguments = string(call.Arguments)
			wm.ToolCalls = append(wm.ToolCalls, wtc)
		}
		out.Messages = append(out.Messages, wm)
	}
	for _, spec := range req.Tools {
		var wt wireTool
		wt.Type = "function"
		wt.Function.Name = spec.Name
		wt.Function.Description = spec.Description
		wt.Function.Parameters = spec.InputSchema
		out.Tools = append(out.Tools, wt)
	}
	return out
}

func mapFinishReason(reason string, callCount int) (llm.FinishReason, error) {
	switch reason {
	case "stop", "":
		if callCount > 0 {
			// Some providers report "stop" with tool calls; tool calls win.
			return llm.FinishToolCalls, nil
		}
		return llm.FinishStop, nil
	case "tool_calls", "function_call":
		return llm.FinishToolCalls, nil
	case "length":
		return llm.FinishLength, nil
	case "content_filter":
		return llm.FinishContentFilter, nil
	default:
		return "", fmt.Errorf("%w: unknown finish_reason %q", llm.ErrInvalidResponse, reason)
	}
}

func redact(s, secret string) string {
	if secret == "" {
		return s
	}
	return strings.ReplaceAll(s, secret, "<redacted>")
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
