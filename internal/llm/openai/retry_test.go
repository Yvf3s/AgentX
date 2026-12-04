package openai

// T9 regression: a transient provider failure must be retried, not treated as a verdict.
//
// run-ae3d0a24a30bdd59 died with "llm: provider unavailable: http 502" after 34 rounds of
// real work. A 502 is the provider being briefly unavailable; the run should survive it.

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Yvf3s/agentx/internal/llm"
)

// testRequest is a minimal valid completion request.
func testRequest() llm.Request {
	return llm.Request{
		Messages:      []llm.Message{{Role: llm.RoleUser, Content: "hi"}},
		MaxTokens:     16,
		TimeoutBudget: 5 * time.Second,
	}
}

const okBody = `{"choices":[{"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],` +
	`"usage":{"prompt_tokens":1,"completion_tokens":1},"model":"m"}`

func TestTransientFailureIsRetried(t *testing.T) {
	var calls atomic.Int32
	p := newTestProvider(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusBadGateway) // 502 once
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(okBody))
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	reply, err := p.Chat(ctx, testRequest())
	if err != nil {
		t.Fatalf("a 502 must be retried, got: %v", err)
	}
	if reply.Message.Content != "ok" {
		t.Fatalf("content = %q", reply.Message.Content)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("calls = %d, want 2 (one failure + one retry)", got)
	}
}

func TestClientErrorIsNotRetried(t *testing.T) {
	var calls atomic.Int32
	p := newTestProvider(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadRequest) // 400
		_, _ = w.Write([]byte(`{"error":{"message":"bad"}}`))
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := p.Chat(ctx, testRequest()); err == nil {
		t.Fatal("a 400 must be returned, not retried")
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("calls = %d, want 1 (4xx is not retryable)", got)
	}
}

func TestRetryGivesUpAfterTheBound(t *testing.T) {
	var calls atomic.Int32
	p := newTestProvider(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable) // always 503
	})

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if _, err := p.Chat(ctx, testRequest()); err == nil {
		t.Fatal("persistent 503 must eventually fail")
	}
	want := int32(maxTransientRetries + 1)
	if got := calls.Load(); got != want {
		t.Fatalf("calls = %d, want %d (initial + %d retries)", got, want, maxTransientRetries)
	}
}
