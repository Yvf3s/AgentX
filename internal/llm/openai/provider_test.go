package openai

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Yvf3s/agentx/internal/llm"
)

const testKey = "sk-test-secret-key-value"

func newTestProvider(t *testing.T, handler http.HandlerFunc) *Provider {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	p, err := New(Options{
		BaseURL:    srv.URL + "/v1",
		Model:      "test-model",
		APIKey:     testKey,
		Timeout:    2 * time.Second,
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return p
}

func TestChatMapsToolCalls(t *testing.T) {
	var gotAuth, gotPath string
	var gotBody wireRequest

	p := newTestProvider(t, func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &gotBody)

		_, _ = io.WriteString(w, `{
			"model": "test-model-0125",
			"choices": [{
				"message": {
					"role": "assistant",
					"tool_calls": [
						{"id":"call_1","type":"function","function":{"name":"echo","arguments":"{\"message\":\"hi\"}"}}
					]
				},
				"finish_reason": "tool_calls"
			}],
			"usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
		}`)
	})

	reply, err := p.Chat(context.Background(), llm.Request{
		Messages: []llm.Message{
			{Role: llm.RoleSystem, Content: "sys"},
			{Role: llm.RoleUser, Content: "go"},
			{Role: llm.RoleTool, Content: `{"ok":true}`, ToolCallID: "call_0", ToolName: "echo"},
		},
		Tools: []llm.ToolSpec{{
			Name:        "echo",
			Description: "reflect",
			InputSchema: json.RawMessage(`{"type":"object","properties":{},"additionalProperties":false}`),
		}},
		MaxTokens: 128,
	})
	if err != nil {
		t.Fatalf("Chat: %v", err)
	}

	if gotPath != "/v1/chat/completions" {
		t.Errorf("path = %q", gotPath)
	}
	if gotAuth != "Bearer "+testKey {
		t.Errorf("auth header = %q", gotAuth)
	}
	if gotBody.Model != "test-model" || gotBody.MaxTokens != 128 {
		t.Errorf("body = %+v", gotBody)
	}
	if len(gotBody.Tools) != 1 || gotBody.Tools[0].Function.Name != "echo" {
		t.Errorf("tools = %+v", gotBody.Tools)
	}
	var toolMsg *wireMessage
	for i := range gotBody.Messages {
		if gotBody.Messages[i].Role == "tool" {
			toolMsg = &gotBody.Messages[i]
		}
	}
	if toolMsg == nil || toolMsg.ToolCallID != "call_0" {
		t.Errorf("tool message not mapped: %+v", gotBody.Messages)
	}

	if reply.FinishReason != llm.FinishToolCalls {
		t.Errorf("finish = %q", reply.FinishReason)
	}
	if len(reply.Message.ToolCalls) != 1 || reply.Message.ToolCalls[0].ID != "call_1" {
		t.Errorf("tool calls = %+v", reply.Message.ToolCalls)
	}
	if string(reply.Message.ToolCalls[0].Arguments) != `{"message":"hi"}` {
		t.Errorf("arguments = %s", reply.Message.ToolCalls[0].Arguments)
	}
	if reply.Usage.TotalTokens != 15 {
		t.Errorf("usage = %+v", reply.Usage)
	}
	if reply.ModelName != "test-model-0125" {
		t.Errorf("model = %q", reply.ModelName)
	}

	// The mapped reply must satisfy the shared contract.
	if err := reply.Validate(func(string) bool { return true }); err != nil {
		t.Errorf("Validate: %v", err)
	}
}

func TestChatErrorClassification(t *testing.T) {
	cases := []struct {
		name    string
		status  int
		body    string
		wantErr error
	}{
		{"rate limited", http.StatusTooManyRequests, `{}`, llm.ErrUnavailable},
		{"server error", http.StatusInternalServerError, `{}`, llm.ErrUnavailable},
		{"unauthorized", http.StatusUnauthorized, `{"error":{"message":"bad key"}}`, llm.ErrInvalidResponse},
		{"bad request", http.StatusBadRequest, `{}`, llm.ErrInvalidResponse},
		{"malformed json", http.StatusOK, `{not json`, llm.ErrInvalidResponse},
		{"provider error payload", http.StatusOK, `{"error":{"message":"quota"}}`, llm.ErrUnavailable},
		{"no choices", http.StatusOK, `{"choices":[]}`, llm.ErrInvalidResponse},
		{"unknown finish", http.StatusOK, `{"choices":[{"message":{"content":"x"},"finish_reason":"weird"}]}`, llm.ErrInvalidResponse},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := newTestProvider(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			})
			_, err := p.Chat(context.Background(), llm.Request{MaxTokens: 64})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

// TestAdapterNeverLeaksKeyInErrors is a negative security test.
func TestAdapterNeverLeaksKeyInErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// A hostile/buggy provider echoes the Authorization header back.
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"error":{"message":"invalid key `+testKey+`"}}`)
	}))
	defer srv.Close()

	p, err := New(Options{BaseURL: srv.URL, Model: "m", APIKey: testKey, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, chatErr := p.Chat(context.Background(), llm.Request{})
	if chatErr == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(chatErr.Error(), testKey) {
		t.Fatalf("error leaks API key: %v", chatErr)
	}
}

func TestChatRespectsContextCancellation(t *testing.T) {
	release := make(chan struct{})
	p := newTestProvider(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	})
	defer close(release)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err := p.Chat(ctx, llm.Request{MaxTokens: 64})
	if err == nil {
		t.Fatal("expected error from cancelled request")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("cancellation took %s", elapsed)
	}
	if !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want a context error", err)
	}
}

func TestNewValidatesOptions(t *testing.T) {
	cases := []Options{
		{Model: "m", APIKey: "k"},                     // no base URL
		{BaseURL: "ftp://x", Model: "m", APIKey: "k"}, // bad scheme
		{BaseURL: "http://x", APIKey: "k"},            // no model
		{BaseURL: "http://x", Model: "m"},             // no key
	}
	for i, opts := range cases {
		if _, err := New(opts); err == nil {
			t.Errorf("case %d: expected validation error", i)
		}
	}
}

func TestChatStopWithToolCallsPrefersToolCalls(t *testing.T) {
	p := newTestProvider(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{
			"choices":[{
				"message":{"role":"assistant","tool_calls":[
					{"id":"c1","type":"function","function":{"name":"echo","arguments":""}}
				]},
				"finish_reason":"stop"
			}]
		}`)
	})
	reply, err := p.Chat(context.Background(), llm.Request{MaxTokens: 64})
	if err != nil {
		t.Fatalf("Chat: %v", err)
	}
	if reply.FinishReason != llm.FinishToolCalls {
		t.Errorf("finish = %q, want tool_calls", reply.FinishReason)
	}
	if string(reply.Message.ToolCalls[0].Arguments) != "{}" {
		t.Errorf("empty arguments not normalised: %q", reply.Message.ToolCalls[0].Arguments)
	}
}

func TestMapFinishReason(t *testing.T) {
	cases := []struct {
		in    string
		calls int
		want  llm.FinishReason
		err   bool
	}{
		{"stop", 0, llm.FinishStop, false},
		{"stop", 1, llm.FinishToolCalls, false},
		{"", 0, llm.FinishStop, false},
		{"tool_calls", 1, llm.FinishToolCalls, false},
		{"function_call", 1, llm.FinishToolCalls, false},
		{"length", 0, llm.FinishLength, false},
		{"content_filter", 0, llm.FinishContentFilter, false},
		{"nonsense", 0, "", true},
	}
	for _, tc := range cases {
		got, err := mapFinishReason(tc.in, tc.calls)
		if tc.err {
			if err == nil {
				t.Errorf("mapFinishReason(%q) should fail", tc.in)
			}
			continue
		}
		if err != nil {
			t.Errorf("mapFinishReason(%q): %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("mapFinishReason(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestTemperatureZeroIsTransmitted pins the reviewer-found defect: temperature 0
// must reach the provider instead of being dropped by omitempty.
func TestTemperatureZeroIsTransmitted(t *testing.T) {
	var raw map[string]any
	p := newTestProvider(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &raw)
		_, _ = io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}`)
	})
	if _, err := p.Chat(context.Background(), llm.Request{Messages: []llm.Message{{Role: llm.RoleUser, Content: "x"}}, MaxTokens: 64, Temperature: 0}); err != nil {
		t.Fatalf("Chat: %v", err)
	}
	v, present := raw["temperature"]
	if !present {
		t.Fatal("temperature omitted from the request; determinism is not honoured")
	}
	if f, ok := v.(float64); !ok || f != 0 {
		t.Fatalf("temperature = %v, want 0", v)
	}
}

// TestChatSendsThinkingAndToolChoice pins the DeepSeek request knobs: thinking is
// explicitly disabled, tool_choice is sent when configured, and stream is always
// false because the adapter reads a single JSON body.
func TestChatSendsThinkingAndToolChoice(t *testing.T) {
	var gotBody wireRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &gotBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"m","choices":[{"message":{"role":"assistant","content":"hi"},"finish_reason":"stop"}],
			"usage":{"prompt_tokens":5,"completion_tokens":2,"total_tokens":7}}`))
	}))
	t.Cleanup(srv.Close)

	p, err := New(Options{
		BaseURL: srv.URL + "/v1", Model: "deepseek-flash", APIKey: testKey,
		Timeout: 2 * time.Second, HTTPClient: srv.Client(),
		DisableThinking: true, ToolChoice: "auto",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := p.Chat(context.Background(), llm.Request{
		Messages: []llm.Message{{Role: llm.RoleUser, Content: "x"}}, MaxTokens: 64,
	}); err != nil {
		t.Fatalf("Chat: %v", err)
	}

	if gotBody.Thinking == nil || gotBody.Thinking.Type != "disabled" {
		t.Fatalf("thinking = %+v, want type=disabled", gotBody.Thinking)
	}
	if gotBody.ToolChoice != "auto" {
		t.Fatalf("tool_choice = %q, want auto", gotBody.ToolChoice)
	}
	if gotBody.Stream {
		t.Fatal("stream must be false: the adapter reads one JSON response")
	}
}

// TestChatOmitsThinkingByDefault proves the DeepSeek field is not sent to other
// OpenAI-compatible providers unless asked for.
func TestChatOmitsThinkingByDefault(t *testing.T) {
	var raw map[string]json.RawMessage
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		raw = map[string]json.RawMessage{}
		_ = json.Unmarshal(body, &raw)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"m","choices":[{"message":{"role":"assistant","content":"x"},"finish_reason":"stop"}],
			"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`))
	}))
	t.Cleanup(srv.Close)

	p, _ := New(Options{BaseURL: srv.URL + "/v1", Model: "m", APIKey: testKey,
		Timeout: time.Second, HTTPClient: srv.Client()})
	if _, err := p.Chat(context.Background(), llm.Request{
		Messages:  []llm.Message{{Role: llm.RoleUser, Content: "x"}},
		MaxTokens: 64,
	}); err != nil {
		t.Fatalf("Chat: %v", err)
	}
	if _, ok := raw["thinking"]; ok {
		t.Fatal("thinking was sent although DisableThinking is false")
	}
	if _, ok := raw["tool_choice"]; ok {
		t.Fatal("tool_choice was sent although unconfigured")
	}
}

// TestNewRejectsBadToolChoice proves the option is validated.
func TestNewRejectsBadToolChoice(t *testing.T) {
	if _, err := New(Options{BaseURL: "https://x.invalid/v1", Model: "m",
		APIKey: "k", ToolChoice: "sometimes"}); err == nil {
		t.Fatal("unsupported tool_choice accepted")
	}
}

// TestChatMissingUsageIsZeroNotError pins the adapter's behaviour: a response with
// no usage field parses successfully with zero Usage. It is the BUDGET layer, not
// the adapter, that decides a zero-usage call must stop the run — so this test and
// the budget test together prove the requirement.
func TestChatMissingUsageIsZeroNotError(t *testing.T) {
	p := newTestProvider(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"model":"m","choices":[{"message":{"role":"assistant","content":"x"},"finish_reason":"stop"}]}`)
	})
	reply, err := p.Chat(context.Background(), llm.Request{
		Messages:  []llm.Message{{Role: llm.RoleUser, Content: "x"}},
		MaxTokens: 64,
	})
	if err != nil {
		t.Fatalf("Chat: %v", err)
	}
	if reply.Usage != (llm.Usage{}) {
		t.Fatalf("usage = %+v, want zero", reply.Usage)
	}
	if reply.FinishReason != llm.FinishStop {
		t.Fatalf("finish = %q", reply.FinishReason)
	}
}

// TestChatMultiTurnToolCallIDs proves the adapter preserves tool_call_id across a
// full assistant-tool-result round trip, which DeepSeek requires.
func TestChatMultiTurnToolCallIDs(t *testing.T) {
	var got wireRequest
	p := newTestProvider(t, func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &got)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"model":"m","choices":[{"message":{"role":"assistant","content":"done"},"finish_reason":"stop"}],
			"usage":{"prompt_tokens":9,"completion_tokens":3,"total_tokens":12}}`)
	})

	msgs := []llm.Message{
		{Role: llm.RoleUser, Content: "read the fixture"},
		{Role: llm.RoleAssistant, ToolCalls: []llm.ToolCall{{
			ID: "call_abc", Name: "read_fixture", Arguments: json.RawMessage(`{"name":"f.txt"}`),
		}}},
		{Role: llm.RoleTool, Content: "file body", ToolCallID: "call_abc", ToolName: "read_fixture"},
	}
	if _, err := p.Chat(context.Background(), llm.Request{Messages: msgs, MaxTokens: 64}); err != nil {
		t.Fatalf("Chat: %v", err)
	}

	if len(got.Messages) != 3 {
		t.Fatalf("messages sent = %d, want 3", len(got.Messages))
	}
	if len(got.Messages[1].ToolCalls) != 1 || got.Messages[1].ToolCalls[0].ID != "call_abc" {
		t.Fatalf("assistant tool call id lost: %+v", got.Messages[1].ToolCalls)
	}
	if got.Messages[2].ToolCallID != "call_abc" {
		t.Fatalf("tool result tool_call_id = %q, want call_abc", got.Messages[2].ToolCallID)
	}
	if got.Messages[2].Role != "tool" {
		t.Fatalf("tool result role = %q", got.Messages[2].Role)
	}
}

// TestZeroMaxTokensIsRefusedNotOmitted is a T6-04 budget-audit regression:
// wireRequest.MaxTokens has `omitempty`, so a zero value would vanish from the JSON and the
// provider would fall back to ITS OWN default completion cap — silently spending more than
// the caller budgeted. The adapter therefore refuses the request instead of sending it.
func TestZeroMaxTokensIsRefusedNotOmitted(t *testing.T) {
	called := false
	p := newTestProvider(t, func(w http.ResponseWriter, r *http.Request) {
		called = true
		_, _ = w.Write([]byte(`{"model":"m","choices":[{"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],` +
			`"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`))
	})
	_, err := p.Chat(context.Background(), llm.Request{
		Messages:  []llm.Message{{Role: llm.RoleUser, Content: "hi"}},
		MaxTokens: 0,
	})
	if called {
		t.Fatalf("the request reached the network; a zero completion cap must be refused locally")
	}
	if err == nil {
		t.Fatalf("a request with max_tokens=0 was accepted; it would have been sent without a cap")
	}
	if !errors.Is(err, llm.ErrInvalidRequest) {
		t.Fatalf("err = %v, want llm.ErrInvalidRequest", err)
	}
}
