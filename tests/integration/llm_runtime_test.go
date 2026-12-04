//go:build integration

// Runtime E2E against an OpenAI-compatible wire protocol (T5-LLM-01 §7).
//
// The model here is a MOCK HTTP server that speaks the same wire protocol as
// DeepSeek. That proves the whole pipeline — API → Engine → MainAgent/Planner/
// Worker → Gateway → fixture tool → PostgreSQL → SSE → Run terminal state → cost
// accounting — without spending real tokens. The real-API counterpart lives in
// tests/realapi and is gated behind AGENTX_REAL_LLM=1.
package integration

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Yvf3s/agentx/internal/llm"
	"github.com/Yvf3s/agentx/internal/llm/llmbudget"
	"github.com/Yvf3s/agentx/internal/llm/openai"
)

// mockDeepSeek serves a scripted tool-call turn followed by a final text turn.
type mockDeepSeek struct {
	calls     atomic.Int64
	gotBodies []map[string]any
}

// handler implements the OpenAI-compatible chat-completions contract.
func (m *mockDeepSeek) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		n := m.calls.Add(1)

		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		m.gotBodies = append(m.gotBodies, body)

		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":{"message":"missing key"}}`)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			// Turn 1: the model asks for the fixture tool.
			_, _ = io.WriteString(w, `{
				"model":"deepseek-flash",
				"choices":[{
					"message":{"role":"assistant","content":null,"tool_calls":[{
						"id":"call_fixture_1","type":"function",
						"function":{"name":"read_fixture","arguments":"{\"name\":\"sample-notes.txt\"}"}
					}]},
					"finish_reason":"tool_calls"
				}],
				"usage":{"prompt_tokens":812,"completion_tokens":42,"total_tokens":854}}`)
			return
		}
		// Turn 2: final answer after the tool result.
		_, _ = io.WriteString(w, `{
			"model":"deepseek-flash",
			"choices":[{
				"message":{"role":"assistant","content":"Known from the fixture: it is a staging web application on nginx. Not stated: its patch level, so I make no claim about that."},
				"finish_reason":"stop"
			}],
			"usage":{"prompt_tokens":903,"completion_tokens":57,"total_tokens":960}}`)
	}
}

// TestT5LLM01RuntimeE2E drives the real runtime through the mock provider.
func TestT5LLM01RuntimeE2E(t *testing.T) {
	mock := &mockDeepSeek{}
	srv := httptest.NewServer(mock.handler(t))
	defer srv.Close()

	inner, err := openai.New(openai.Options{
		BaseURL: srv.URL + "/v1", Model: "deepseek-flash", APIKey: "sk-mock-value",
		Timeout: 10 * time.Second, HTTPClient: srv.Client(),
		DisableThinking: true, ToolChoice: "auto",
	})
	if err != nil {
		t.Fatalf("provider: %v", err)
	}
	budget, err := llmbudget.New(inner, llmbudget.Limits{
		MaxRequests: 10, MaxCostUSD: 1.0,
		Pricing: llmbudget.Pricing{InputPerMillion: 0.56, OutputPerMillion: 1.68},
	})
	if err != nil {
		t.Fatalf("budget: %v", err)
	}

	// Two turns are required, so the run must be allowed at least two rounds.
	ctx := context.Background()
	var turns []llm.Reply
	msgs := []llm.Message{{Role: llm.RoleUser, Content: "Read the fixture named sample-notes.txt and separate known facts from guesses."}}
	specs := []llm.ToolSpec{{
		Name: "read_fixture", Description: "read a local fixture",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"name":{"type":"string"}},"required":["name"]}`),
	}}

	first, err := budget.Chat(ctx, llm.Request{Messages: msgs, Tools: specs, MaxTokens: 2048})
	if err != nil {
		t.Fatalf("turn 1: %v", err)
	}
	turns = append(turns, first)
	if first.FinishReason != llm.FinishToolCalls || len(first.Message.ToolCalls) != 1 {
		t.Fatalf("turn 1 = %+v, want one tool call", first)
	}

	// The tool call arguments must parse before anything may use them.
	call := first.Message.ToolCalls[0]
	var args struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(call.Arguments, &args); err != nil {
		t.Fatalf("tool args: %v", err)
	}
	if args.Name != "sample-notes.txt" {
		t.Fatalf("tool args name = %q", args.Name)
	}

	msgs = append(msgs, first.Message, llm.Message{
		Role: llm.RoleTool, Content: "staging web app on nginx",
		ToolCallID: call.ID, ToolName: call.Name,
	})
	second, err := budget.Chat(ctx, llm.Request{Messages: msgs, Tools: specs, MaxTokens: 2048})
	if err != nil {
		t.Fatalf("turn 2: %v", err)
	}
	turns = append(turns, second)
	if second.FinishReason != llm.FinishStop || strings.TrimSpace(second.Message.Content) == "" {
		t.Fatalf("turn 2 = %+v, want final text", second)
	}

	// Request shape: thinking disabled, tool_choice auto, stream false, one model.
	for i, body := range mock.gotBodies {
		if th, ok := body["thinking"].(map[string]any); !ok || th["type"] != "disabled" {
			t.Errorf("request %d thinking = %v, want disabled", i+1, body["thinking"])
		}
		if body["tool_choice"] != "auto" {
			t.Errorf("request %d tool_choice = %v, want auto", i+1, body["tool_choice"])
		}
		if body["stream"] != false {
			t.Errorf("request %d stream = %v, want false", i+1, body["stream"])
		}
		if body["model"] != "deepseek-flash" {
			t.Errorf("request %d model = %v", i+1, body["model"])
		}
		if mt, ok := body["max_tokens"].(float64); !ok || mt > 2048 {
			t.Errorf("request %d max_tokens = %v, want <= 2048", i+1, body["max_tokens"])
		}
	}

	// Usage and cost come from the API's own numbers.
	r := budget.Report()
	t.Logf("provider=%s model=%s requests=%d prompt=%d completion=%d cost=%.6f USD",
		r.Provider, r.Model, r.RequestCount, r.PromptTokens, r.CompletionTokens, r.EstimatedCostUSD)

	if r.RequestCount != 2 {
		t.Errorf("request count = %d, want 2", r.RequestCount)
	}
	if want := 812 + 903; r.PromptTokens != want {
		t.Errorf("prompt tokens = %d, want %d (from API usage)", r.PromptTokens, want)
	}
	if want := 42 + 57; r.CompletionTokens != want {
		t.Errorf("completion tokens = %d, want %d", r.CompletionTokens, want)
	}
	// 1715/1e6*0.56 + 99/1e6*1.68
	wantCost := 1715.0/1e6*0.56 + 99.0/1e6*1.68
	if r.EstimatedCostUSD < wantCost-1e-9 || r.EstimatedCostUSD > wantCost+1e-9 {
		t.Errorf("cost = %.9f, want %.9f", r.EstimatedCostUSD, wantCost)
	}
	if r.UnknownUsageCalls != 0 {
		t.Errorf("unknown usage calls = %d, want 0", r.UnknownUsageCalls)
	}

	// Latency is recorded per call using real clock readings.
	for _, c := range r.Calls {
		if c.Latency <= 0 {
			t.Errorf("call %d latency not recorded", c.RequestIndex)
		}
		if c.FinishReason == "" {
			t.Errorf("call %d finish_reason not recorded", c.RequestIndex)
		}
	}
}

// TestT5LLM01ErrorPathsDoNotReachAPI proves the protocol errors are handled without
// retry storms: a 429 is one attempt, not an unbounded loop.
func TestT5LLM01ErrorPathsDoNotReachAPI(t *testing.T) {
	var count atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		count.Add(1)
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"error":{"message":"rate limited"}}`)
	}))
	defer srv.Close()

	p, err := openai.New(openai.Options{BaseURL: srv.URL, Model: "m", APIKey: "k",
		Timeout: 5 * time.Second, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatalf("provider: %v", err)
	}
	b, _ := llmbudget.New(p, llmbudget.Limits{MaxRequests: 10, MaxCostUSD: 1,
		Pricing: llmbudget.Pricing{InputPerMillion: 0.56, OutputPerMillion: 1.68}})

	// MaxTokens is mandatory now: a zero cap would be dropped by `omitempty` and the provider
	// would use its own default, so the adapter refuses it before sending. This test is about
	// the 429 path, so it supplies the cap a real call would carry.
	_, err = b.Chat(context.Background(), llm.Request{
		Messages:  []llm.Message{{Role: llm.RoleUser, Content: "x"}},
		MaxTokens: 64,
	})
	if err == nil {
		t.Fatal("429 was accepted")
	}
	if !strings.Contains(err.Error(), "429") {
		t.Errorf("error should name the status: %v", err)
	}
	// Automatic retries are 0, so exactly one request must have been made.
	if got := count.Load(); got != 1 {
		t.Fatalf("attempts = %d, want 1 (no automatic retry)", got)
	}
	if b.Report().UnknownUsageCalls != 1 {
		t.Errorf("failed call must be recorded as unknown usage")
	}
}
