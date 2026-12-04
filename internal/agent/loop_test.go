package agent_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Yvf3s/agentx/internal/agent"
	"github.com/Yvf3s/agentx/internal/engine"
	"github.com/Yvf3s/agentx/internal/llm"
	"github.com/Yvf3s/agentx/internal/llm/fake"
	"github.com/Yvf3s/agentx/internal/tools"
	"github.com/Yvf3s/agentx/internal/tools/simulated"
)

// countingHandler proves execution counts; refusal paths must leave it at 0.
type countingHandler struct {
	runs  atomic.Int64
	delay time.Duration
	err   error
}

func (h *countingHandler) Execute(ctx context.Context, _ tools.Arguments) (tools.ToolResult, error) {
	h.runs.Add(1)
	if h.delay > 0 {
		select {
		case <-ctx.Done():
			return tools.ToolResult{}, ctx.Err()
		case <-time.After(h.delay):
		}
	}
	if h.err != nil {
		return tools.ToolResult{}, h.err
	}
	return tools.ToolResult{Content: `{"ok":true}`}, nil
}

type harness struct {
	loop     *agent.Loop
	provider *fake.Provider
	gateway  *tools.Gateway
	echo     *countingHandler
	other    *countingHandler
	setAllow func(bool)
}

// newHarness wires a loop with a deterministic provider, a real gateway and a
// stub guard. allow=false exercises the refusal path end to end.
func newHarness(t *testing.T, steps []fake.Step, cfg agent.Config, opts ...fake.Option) *harness {
	t.Helper()

	h := &countingHandler{}
	other := &countingHandler{}

	reg := tools.NewToolRegistry()
	echoDesc := tools.ToolDescriptor{
		ID:          simulated.EchoToolID,
		Version:     "1.0.0",
		Description: "echo",
		InputSchema: json.RawMessage(`{
			"type": "object",
			"additionalProperties": false,
			"properties": {"message": {"type": "string", "minLength": 1, "maxLength": 512}},
			"required": ["message"]
		}`),
		Risk:    tools.ToolRiskRead,
		Enabled: true,
	}
	otherDesc := tools.ToolDescriptor{
		ID:          "other_tool",
		Version:     "1.0.0",
		Description: "another tool",
		InputSchema: json.RawMessage(`{
			"type": "object",
			"additionalProperties": false,
			"properties": {"message": {"type": "string", "minLength": 1}},
			"required": ["message"]
		}`),
		Risk:    tools.ToolRiskRead,
		Enabled: true,
	}
	if err := reg.Register(echoDesc, h); err != nil {
		t.Fatalf("register echo: %v", err)
	}
	if err := reg.Register(otherDesc, other); err != nil {
		t.Fatalf("register other: %v", err)
	}

	var allow atomic.Bool
	allow.Store(true)
	interceptor := tools.InterceptorFunc(func(context.Context, tools.ToolRequest, tools.ToolDescriptor) (tools.PolicyDecision, error) {
		if !allow.Load() {
			return tools.PolicyDecision{Verdict: tools.VerdictDeny, Reason: "test denial"}, nil
		}
		return tools.PolicyDecision{Verdict: tools.VerdictAllow}, nil
	})

	gw, err := tools.NewGateway(tools.GatewayOptions{Registry: reg, Interceptor: interceptor})
	if err != nil {
		t.Fatalf("gateway: %v", err)
	}

	provider := fake.New(steps, opts...)
	loop, err := agent.New(agent.Options{Config: cfg, Provider: provider, Executor: gw})
	if err != nil {
		t.Fatalf("agent.New: %v", err)
	}

	hs := &harness{loop: loop, provider: provider, gateway: gw, echo: h, other: other}
	hs.setAllow = func(v bool) { allow.Store(v) }
	return hs
}

func baseConfig() agent.Config {
	return agent.Config{
		Role: agent.RoleConfig{
			Party:        agent.PartyMainAgent,
			SystemPrompt: "you are a test agent",
		},
		MaxRounds:           4,
		MaxToolCalls:        4,
		MaxTokens:           0,
		RunTimeout:          5 * time.Second,
		LLMTimeout:          time.Second,
		MaxTokensPerRequest: 256,
	}
}

func TestLoopHappyPathToolCallThenAnswer(t *testing.T) {
	h := newHarness(t, []fake.Step{
		{ToolCalls: []fake.ToolCall{{ID: "c1", Name: simulated.EchoToolID, Args: `{"message":"hi"}`}}},
		{Content: "final answer"},
	}, baseConfig())

	out := h.loop.Run(context.Background(), agent.AgentInput{RunID: "run-1", Goal: "say hi"})
	if out.Reason != agent.ReasonCompleted {
		t.Fatalf("reason = %q (%v), want completed", out.Reason, out.Err)
	}
	if out.FinalText != "final answer" {
		t.Errorf("final text = %q", out.FinalText)
	}
	if out.Rounds != 2 {
		t.Errorf("rounds = %d, want 2", out.Rounds)
	}
	if out.ToolCalls != 1 {
		t.Errorf("tool calls = %d, want 1", out.ToolCalls)
	}
	if h.echo.runs.Load() != 1 {
		t.Errorf("handler ran %d times, want 1", h.echo.runs.Load())
	}

	// The transcript must contain the tool result linked to the call id.
	var linked bool
	for _, m := range out.Transcript {
		if m.Role == llm.RoleTool && m.ToolCallID == "c1" {
			linked = true
			if !strings.Contains(m.Content, "ok") {
				t.Errorf("tool result = %q", m.Content)
			}
		}
	}
	if !linked {
		t.Error("tool result not linked to call id c1")
	}

	// Advertised tools are bounded to registered+enabled descriptors.
	reqs := h.provider.Requests()
	if len(reqs) != 2 {
		t.Fatalf("model requests = %d, want 2", len(reqs))
	}
	names := make([]string, 0, len(reqs[0].Tools))
	for _, s := range reqs[0].Tools {
		names = append(names, s.Name)
	}
	if len(names) != 2 {
		t.Errorf("advertised tools = %v", names)
	}
	if reqs[0].MaxTokens != 256 {
		t.Errorf("max tokens per request = %d", reqs[0].MaxTokens)
	}
}

func TestLoopUnknownToolIsRefusedWithoutExecution(t *testing.T) {
	h := newHarness(t, []fake.Step{
		{ToolCalls: []fake.ToolCall{{ID: "c1", Name: "does_not_exist", Args: `{"x":1}`}}},
		{Content: "I cannot do that"},
	}, baseConfig())

	out := h.loop.Run(context.Background(), agent.AgentInput{RunID: "run-2", Goal: "use a nonexistent tool"})
	if out.Reason != agent.ReasonCompleted {
		t.Fatalf("reason = %q (%v)", out.Reason, out.Err)
	}
	if h.echo.runs.Load() != 0 || h.other.runs.Load() != 0 {
		t.Fatal("a handler executed for an unknown tool")
	}
	_ = h.gateway

	var refusal string
	for _, m := range out.Transcript {
		if m.Role == llm.RoleTool && m.ToolCallID == "c1" {
			refusal = m.Content
		}
	}
	if refusal == "" {
		t.Fatal("model did not receive a refusal message")
	}
	var body struct {
		Category string `json:"category"`
	}
	if err := json.Unmarshal([]byte(refusal), &body); err != nil {
		t.Fatalf("refusal is not JSON: %v (%q)", err, refusal)
	}
	if body.Category != "unknown_tool" {
		t.Errorf("category = %q, want unknown_tool", body.Category)
	}
}

func TestLoopPolicyDenialStopsExecution(t *testing.T) {
	h := newHarness(t, []fake.Step{
		{ToolCalls: []fake.ToolCall{{ID: "c1", Name: simulated.EchoToolID, Args: `{"message":"hi"}`}}},
		{Content: "blocked"},
	}, baseConfig())
	h.setAllow(false)

	out := h.loop.Run(context.Background(), agent.AgentInput{RunID: "run-3", Goal: "try a denied tool"})
	if out.Reason != agent.ReasonCompleted {
		t.Fatalf("reason = %q (%v)", out.Reason, out.Err)
	}
	if h.echo.runs.Load() != 0 {
		t.Fatalf("handler ran %d times despite denial", h.echo.runs.Load())
	}
	for _, m := range out.Transcript {
		if m.Role == llm.RoleTool && strings.Contains(m.Content, `"denied"`) {
			return
		}
	}
	t.Fatal("model was not told the call was denied")
}

func TestLoopSchemaViolationReported(t *testing.T) {
	h := newHarness(t, []fake.Step{
		{ToolCalls: []fake.ToolCall{{ID: "c1", Name: simulated.EchoToolID, Args: `{"wrong":"field"}`}}},
		{Content: "done"},
	}, baseConfig())

	out := h.loop.Run(context.Background(), agent.AgentInput{RunID: "run-4", Goal: "bad args"})
	if out.Reason != agent.ReasonCompleted {
		t.Fatalf("reason = %q", out.Reason)
	}
	if h.echo.runs.Load() != 0 {
		t.Fatal("handler ran with schema-invalid arguments")
	}
	for _, m := range out.Transcript {
		if m.Role == llm.RoleTool && strings.Contains(m.Content, "invalid_arguments") {
			return
		}
	}
	t.Fatal("expected an invalid_arguments message")
}

func TestLoopMaxRoundsBudget(t *testing.T) {
	cfg := baseConfig()
	cfg.MaxRounds = 3
	cfg.MaxToolCalls = 10

	h := newHarness(t, []fake.Step{
		{ToolCalls: []fake.ToolCall{{ID: "a", Name: simulated.EchoToolID, Args: `{"message":"1"}`}}},
		{ToolCalls: []fake.ToolCall{{ID: "b", Name: simulated.EchoToolID, Args: `{"message":"2"}`}}},
		{ToolCalls: []fake.ToolCall{{ID: "c", Name: simulated.EchoToolID, Args: `{"message":"3"}`}}},
		{ToolCalls: []fake.ToolCall{{ID: "d", Name: simulated.EchoToolID, Args: `{"message":"4"}`}}},
		{Content: "never reached"},
	}, cfg)

	out := h.loop.Run(context.Background(), agent.AgentInput{RunID: "run-5", Goal: "loop forever"})
	if out.Reason != agent.ReasonMaxRounds {
		t.Fatalf("reason = %q, want max_rounds", out.Reason)
	}
	if !errors.Is(out.Err, agent.ErrRoundsBudget) {
		t.Errorf("err = %v, want ErrRoundsBudget", out.Err)
	}
	if out.Rounds != 3 {
		t.Errorf("rounds = %d, want 3", out.Rounds)
	}
	if h.provider.Calls() != 3 {
		t.Errorf("provider calls = %d, want 3 (no extra request after budget)", h.provider.Calls())
	}
	if h.echo.runs.Load() != 3 {
		t.Errorf("handler runs = %d, want 3", h.echo.runs.Load())
	}
}

func TestLoopMaxToolCallsBudget(t *testing.T) {
	cfg := baseConfig()
	cfg.MaxRounds = 10
	cfg.MaxToolCalls = 2

	h := newHarness(t, []fake.Step{
		{ToolCalls: []fake.ToolCall{
			{ID: "a", Name: simulated.EchoToolID, Args: `{"message":"1"}`},
			{ID: "b", Name: simulated.EchoToolID, Args: `{"message":"2"}`},
			{ID: "c", Name: simulated.EchoToolID, Args: `{"message":"3"}`},
		}},
		{Content: "never"},
	}, cfg)

	out := h.loop.Run(context.Background(), agent.AgentInput{RunID: "run-6", Goal: "too many tools"})
	// T9: exhausting the tool-call cap STOPS TOOL DISPATCH, it does not kill the turn.
	// The loop closes the unanswered calls, tells the model the budget is spent, and lets it
	// produce a final answer — so a capped Planner can still emit its decision object
	// instead of dying with no plan at all.
	//
	// The REASON must still be honest: the model answered because it was told to stop calling
	// tools, not because the work finished. Reporting `completed` here claimed success for a
	// turn that was cut short, and the lifecycle lost its only signal that a worker hit the
	// cap (see reasonForError in cmd/agent/lifecycle.go, which matches ErrToolCallsBudget).
	if out.Reason != agent.ReasonMaxToolCalls {
		t.Fatalf("reason = %q, want max_tool_calls (the cap cut the turn, even though the model answered)", out.Reason)
	}
	if !errors.Is(out.Err, agent.ErrToolCallsBudget) {
		t.Errorf("err = %v, want ErrToolCallsBudget so the lifecycle can report a worker cap", out.Err)
	}
	if out.ToolCalls != 2 {
		t.Errorf("tool calls = %d, want exactly the cap 2", out.ToolCalls)
	}
	if strings.TrimSpace(out.FinalText) == "" {
		t.Error("the model must be given the chance to answer after the cap")
	}
	if got := h.echo.runs.Load(); got != 2 {
		t.Fatalf("handler runs = %d, want exactly 2 (budget must cut the third)", got)
	}
}

func TestLoopTokenBudget(t *testing.T) {
	cfg := baseConfig()
	cfg.MaxTokens = 10
	cfg.MaxRounds = 10

	h := newHarness(t, []fake.Step{
		{ToolCalls: []fake.ToolCall{{ID: "a", Name: simulated.EchoToolID, Args: `{"message":"1"}`}}, Usage: llm.Usage{TotalTokens: 8}},
		{ToolCalls: []fake.ToolCall{{ID: "b", Name: simulated.EchoToolID, Args: `{"message":"2"}`}}, Usage: llm.Usage{TotalTokens: 8}},
		{Content: "never"},
	}, cfg)

	out := h.loop.Run(context.Background(), agent.AgentInput{RunID: "run-7", Goal: "burn tokens"})
	if out.Reason != agent.ReasonTokenBudget {
		t.Fatalf("reason = %q, want token_budget", out.Reason)
	}
	if !errors.Is(out.Err, agent.ErrTokenBudget) {
		t.Errorf("err = %v", out.Err)
	}
	if h.provider.Calls() != 2 {
		t.Errorf("provider calls = %d, want 2", h.provider.Calls())
	}
}

// TestLoopFinishLengthRetriesThenGivesUp pins the T9 truncation rule.
//
// A truncated reply is the MODEL's answer being too long, not the run's budget running out.
// The loop retries ONCE with an instruction to be shorter; a second truncation means the cap
// is genuinely too small and the run stops with token_budget. Before this, a single
// truncation killed a run that had already performed 16 successful reconnaissance commands.
func TestLoopFinishLengthRetriesThenGivesUp(t *testing.T) {
	cfg := baseConfig()
	h := newHarness(t, []fake.Step{
		{Content: "truncated outp", Finish: llm.FinishLength},
		{Content: "still truncated", Finish: llm.FinishLength},
	}, cfg)

	out := h.loop.Run(context.Background(), agent.AgentInput{RunID: "run-8", Goal: "truncate"})
	if out.Reason != agent.ReasonTokenBudget {
		t.Fatalf("reason = %q, want token_budget after the retry also truncated", out.Reason)
	}
	if out.Rounds < 2 {
		t.Fatalf("rounds = %d, want >= 2 (the loop must retry once)", out.Rounds)
	}
}

// TestLoopFinishLengthRecoversWhenTheRetryFits is the case the fix exists for: the first
// answer is truncated, the retry is short enough, and the run continues normally.
func TestLoopFinishLengthRecoversWhenTheRetryFits(t *testing.T) {
	cfg := baseConfig()
	h := newHarness(t, []fake.Step{
		{Content: "very long answer that got cut", Finish: llm.FinishLength},
		{Content: "short answer", Finish: llm.FinishStop},
	}, cfg)

	out := h.loop.Run(context.Background(), agent.AgentInput{RunID: "run-8b", Goal: "truncate then fit"})
	if out.Reason != agent.ReasonCompleted {
		t.Fatalf("reason = %q, want completed (the retry fit)", out.Reason)
	}
	if out.FinalText != "short answer" {
		t.Errorf("final text = %q, want the retry's answer", out.FinalText)
	}
}

func TestLoopCancellationDuringModelCall(t *testing.T) {
	cfg := baseConfig()
	h := newHarness(t, []fake.Step{
		{Delay: 5 * time.Second, ToolCalls: []fake.ToolCall{{ID: "a", Name: simulated.EchoToolID, Args: `{"message":"x"}`}}},
	}, cfg)

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(20 * time.Millisecond)
		cancel()
	}()

	start := time.Now()
	out := h.loop.Run(ctx, agent.AgentInput{RunID: "run-9", Goal: "cancel me"})
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("cancellation took %s", elapsed)
	}
	if out.Reason != agent.ReasonCancelled {
		t.Fatalf("reason = %q (%v), want cancelled", out.Reason, out.Err)
	}
	if h.echo.runs.Load() != 0 {
		t.Fatal("tool executed after cancellation")
	}
}

func TestLoopCancellationMidToolSequence(t *testing.T) {
	cfg := baseConfig()
	cfg.MaxToolCalls = 5
	h := newHarness(t, []fake.Step{
		{ToolCalls: []fake.ToolCall{
			{ID: "a", Name: simulated.EchoToolID, Args: `{"message":"1"}`},
			{ID: "b", Name: simulated.EchoToolID, Args: `{"message":"2"}`},
			{ID: "c", Name: simulated.EchoToolID, Args: `{"message":"3"}`},
		}},
		{Content: "never"},
	}, cfg)

	// Cancel from inside the observer after the first tool completes.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	echo := h.echo
	echo.delay = 10 * time.Millisecond
	var calls atomic.Int64

	// Rebuild with an observer that cancels after the first tool.
	loop2, err := agent.New(agent.Options{
		Config:   cfg,
		Provider: h.provider,
		Executor: h.gateway,
		Observer: agent.ObserverFuncs{
			ToolCall: func(context.Context, agent.ToolRecord) {
				if calls.Add(1) == 1 {
					cancel()
				}
			},
		},
	})
	if err != nil {
		t.Fatalf("agent.New: %v", err)
	}

	out := loop2.Run(ctx, agent.AgentInput{RunID: "run-10", Goal: "cancel mid sequence"})
	if out.Reason != agent.ReasonCancelled {
		t.Fatalf("reason = %q, want cancelled", out.Reason)
	}
	if got := echo.runs.Load(); got != 1 {
		t.Fatalf("handler runs = %d, want 1 (no calls after cancellation)", got)
	}
}

// TestLoopRunTimeout exercises the run deadline itself. To make the deadline
// win over the per-request timeout, the run budget is 1ms: the context is
// already expired by the time the provider is asked to delay.
func TestLoopRunTimeout(t *testing.T) {
	cfg := baseConfig()
	// RunTimeout is the tightest budget the contract permits while remaining
	// >= LLMTimeout; both are shortened so the run deadline wins first.
	cfg.RunTimeout = 2 * time.Millisecond
	cfg.LLMTimeout = 2 * time.Millisecond

	h := newHarness(t, []fake.Step{
		{Delay: 2 * time.Second, ToolCalls: []fake.ToolCall{{ID: "a", Name: simulated.EchoToolID, Args: `{"message":"x"}`}}},
	}, cfg)

	start := time.Now()
	out := h.loop.Run(context.Background(), agent.AgentInput{RunID: "run-11", Goal: "slow provider"})
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("run took %s, expected to respect the timeout", elapsed)
	}
	if out.Reason != agent.ReasonTimeout {
		t.Fatalf("reason = %q (%v), want timeout", out.Reason, out.Err)
	}
	if h.echo.runs.Load() != 0 {
		t.Fatal("tool executed after the run deadline")
	}
}

// TestLoopPerRequestTimeoutIsProviderError documents the distinction: a slow
// model reply inside a healthy run budget is a provider failure, not a run
// timeout.
func TestLoopPerRequestTimeoutIsProviderError(t *testing.T) {
	cfg := baseConfig()
	cfg.RunTimeout = 5 * time.Second
	cfg.LLMTimeout = 20 * time.Millisecond

	h := newHarness(t, []fake.Step{{Delay: time.Second}}, cfg)

	out := h.loop.Run(context.Background(), agent.AgentInput{RunID: "run-11b", Goal: "slow model"})
	if out.Reason != agent.ReasonProviderError {
		t.Fatalf("reason = %q (%v), want provider_error", out.Reason, out.Err)
	}
}

func TestLoopProviderError(t *testing.T) {
	cfg := baseConfig()
	h := newHarness(t, []fake.Step{{Err: llm.ErrUnavailable}}, cfg)

	out := h.loop.Run(context.Background(), agent.AgentInput{RunID: "run-12", Goal: "provider down"})
	if out.Reason != agent.ReasonProviderError {
		t.Fatalf("reason = %q, want provider_error", out.Reason)
	}
	if out.FinishedAt.IsZero() {
		t.Error("FinishedAt not set")
	}
}

func TestLoopInvalidProviderReply(t *testing.T) {
	cfg := baseConfig()
	// A tool call without an id cannot be correlated; the loop must refuse it
	// rather than guess.
	h := newHarness(t, []fake.Step{
		{ToolCalls: []fake.ToolCall{{ID: "", Name: simulated.EchoToolID, Args: `{"message":"x"}`}}},
	}, cfg)

	out := h.loop.Run(context.Background(), agent.AgentInput{RunID: "run-13", Goal: "bad reply"})
	if out.Reason != agent.ReasonInvalidResponse {
		t.Fatalf("reason = %q (%v), want invalid_response", out.Reason, out.Err)
	}
	if h.echo.runs.Load() != 0 {
		t.Fatal("handler executed for an uncorrelatable tool call")
	}
}

func TestLoopInvalidArgumentsJSON(t *testing.T) {
	cfg := baseConfig()
	h := newHarness(t, []fake.Step{
		{ToolCalls: []fake.ToolCall{{ID: "c1", Name: simulated.EchoToolID, Args: `{"message":`}}},
	}, cfg)

	out := h.loop.Run(context.Background(), agent.AgentInput{RunID: "run-14", Goal: "malformed args"})
	if out.Reason != agent.ReasonInvalidResponse {
		t.Fatalf("reason = %q (%v), want invalid_response", out.Reason, out.Err)
	}
	if h.echo.runs.Load() != 0 {
		t.Fatal("handler executed with malformed JSON")
	}
}

func TestLoopConfigValidation(t *testing.T) {
	base := baseConfig()
	cases := []struct {
		name   string
		mutate func(*agent.Config)
	}{
		{"zero rounds", func(c *agent.Config) { c.MaxRounds = 0 }},
		{"negative tools", func(c *agent.Config) { c.MaxToolCalls = -1 }},
		{"negative tokens", func(c *agent.Config) { c.MaxTokens = -1 }},
		{"zero run timeout", func(c *agent.Config) { c.RunTimeout = 0 }},
		{"zero llm timeout", func(c *agent.Config) { c.LLMTimeout = 0 }},
		{"zero max tokens per request", func(c *agent.Config) { c.MaxTokensPerRequest = 0 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := base
			tc.mutate(&c)
			if err := c.Validate(); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}

	if _, err := agent.New(agent.Options{Config: base}); err == nil {
		t.Fatal("expected error for missing provider/gateway")
	}
}

// TestLoopIsConcurrencySafe runs several loops over one shared gateway.
func TestLoopIsConcurrencySafe(t *testing.T) {
	cfg := baseConfig()
	cfg.MaxRounds = 3
	cfg.MaxToolCalls = 3

	h := newHarness(t, nil, cfg)

	const workers = 8
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			p := fake.New([]fake.Step{
				{ToolCalls: []fake.ToolCall{{ID: "c", Name: simulated.EchoToolID, Args: `{"message":"m"}`}}},
				{Content: "ok"},
			})
			loop, err := agent.New(agent.Options{Config: cfg, Provider: p, Executor: h.gateway})
			if err != nil {
				t.Errorf("agent.New: %v", err)
				return
			}
			out := loop.Run(context.Background(), agent.AgentInput{RunID: "run-c", Goal: "g"})
			if out.Reason != agent.ReasonCompleted {
				t.Errorf("worker %d reason = %q", i, out.Reason)
			}
		}(i)
	}
	wg.Wait()

	if got := h.echo.runs.Load(); got != workers {
		t.Errorf("handler runs = %d, want %d", got, workers)
	}
}

func TestReasonClosedSet(t *testing.T) {
	reasons := []agent.TerminationReason{
		agent.ReasonCompleted, agent.ReasonMaxRounds, agent.ReasonMaxToolCalls,
		agent.ReasonTokenBudget, agent.ReasonCancelled, agent.ReasonTimeout,
		agent.ReasonProviderError, agent.ReasonInvalidResponse,
		agent.ReasonScopeRejected, agent.ReasonToolFailed,
	}
	for _, r := range reasons {
		if !r.Valid() {
			t.Errorf("%q should be valid", r)
		}
	}
	if agent.TerminationReason("sort of done").Valid() {
		t.Error("unknown reason must be invalid")
	}
}

// TestLoopContentFilterIsNotCompletion pins the reviewer-found defect: a
// provider-side refusal must never be persisted as a successful run.
func TestLoopContentFilterIsNotCompletion(t *testing.T) {
	cfg := baseConfig()
	h := newHarness(t, []fake.Step{
		{Content: "I cannot continue", Finish: llm.FinishContentFilter},
	}, cfg)

	out := h.loop.Run(context.Background(), agent.AgentInput{RunID: "run-cf", Goal: "filtered"})
	if out.Reason == agent.ReasonCompleted {
		t.Fatalf("content_filter recorded as completed; must be a non-success reason")
	}
	if out.Reason != agent.ReasonContentFiltered {
		t.Fatalf("reason = %q, want content_filtered", out.Reason)
	}
	if !errors.Is(out.Err, agent.ErrContentFiltered) {
		t.Errorf("err = %v, want ErrContentFiltered", out.Err)
	}
	if out.Reason.Valid() != true {
		t.Error("content_filtered must be part of the closed reason set")
	}
	// The persisted status must not be COMPLETED.
	if got := engine.StatusForReason(string(out.Reason)); got == engine.StatusCompleted {
		t.Fatalf("StatusForReason(%q) = %s; a refusal must not be stored as COMPLETED", out.Reason, got)
	}
}

// TestTranscriptClosesUnansweredToolCalls keeps the transcript replayable when a
// budget cut ends a turn with tool calls still pending.
func TestTranscriptClosesUnansweredToolCalls(t *testing.T) {
	cfg := baseConfig()
	cfg.MaxRounds = 5
	cfg.MaxToolCalls = 2

	h := newHarness(t, []fake.Step{
		{ToolCalls: []fake.ToolCall{
			{ID: "a", Name: simulated.EchoToolID, Args: `{"message":"1"}`},
			{ID: "b", Name: simulated.EchoToolID, Args: `{"message":"2"}`},
			{ID: "c", Name: simulated.EchoToolID, Args: `{"message":"3"}`},
			{ID: "d", Name: simulated.EchoToolID, Args: `{"message":"4"}`},
		}},
	}, cfg)

	out := h.loop.Run(context.Background(), agent.AgentInput{RunID: "run-tx", Goal: "budget cut"})
	// T9: the turn is not killed by the cap, so the reason is whatever the model's answer
	// produced. What this test actually guarantees is unchanged and is asserted below: the
	// transcript never leaves a tool_call without a matching result, INCLUDING the calls
	// that were cut off by the budget.
	if out.ToolCalls != 2 {
		t.Fatalf("tool calls = %d, want the cap 2", out.ToolCalls)
	}

	requested := map[string]bool{}
	answered := map[string]bool{}
	for _, m := range out.Transcript {
		if m.Role == llm.RoleAssistant {
			for _, c := range m.ToolCalls {
				requested[c.ID] = true
			}
		}
		if m.Role == llm.RoleTool {
			answered[m.ToolCallID] = true
		}
	}
	for id := range requested {
		if !answered[id] {
			t.Errorf("tool call %q has no response in the transcript", id)
		}
	}
	if len(requested) != 4 {
		t.Errorf("requested = %d, want 4", len(requested))
	}
}

// TestToolMessageCarriesItsCallID pins the fix for a live-run defect.
//
// evidence_record cites a call by id, and the model cited an id it had invented,
// reporting "the http_probe response did not expose a call_id field". The id existed
// only in the protocol field tool_call_id, which the model ignored, so the citation was
// refused and no evidence was ever stored. The id must therefore appear in the payload
// the model reads.
func TestToolMessageCarriesItsCallID(t *testing.T) {
	reg := tools.NewToolRegistry()
	desc := tools.ToolDescriptor{
		ID: "idprobe", Version: "1.0.0", Description: "id probe",
		InputSchema: []byte(`{"type":"object","additionalProperties":false,"properties":{}}`),
		Risk:        tools.ToolRiskRead, Enabled: true, Timeout: 5 * time.Second,
	}
	handler := &countingHandler{}
	if err := reg.Register(desc, handler); err != nil {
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

	provider := fake.New([]fake.Step{
		{ToolCalls: []fake.ToolCall{{ID: "call_abc123", Name: "idprobe", Args: `{}`}}},
		{Content: "done"},
	})
	loop, err := agent.New(agent.Options{
		Config: agent.Config{
			Role:         agent.RoleConfig{Party: agent.PartyWorker, SystemPrompt: "worker"},
			MaxRounds:    2,
			MaxToolCalls: 2,
			RunTimeout:   time.Minute, LLMTimeout: 10 * time.Second, MaxTokensPerRequest: 512,
		},
		Provider: provider, Executor: gw,
	})
	if err != nil {
		t.Fatalf("loop: %v", err)
	}
	out := loop.Run(context.Background(), agent.AgentInput{RunID: "run-id", Goal: "go"})

	var toolContent string
	for _, m := range out.Transcript {
		if m.Role == llm.RoleTool {
			toolContent = m.Content
			if m.ToolCallID != "call_abc123" {
				t.Fatalf("protocol field call id = %q", m.ToolCallID)
			}
		}
	}
	if toolContent == "" {
		t.Fatal("no tool message in the transcript")
	}
	if !strings.Contains(toolContent, "call_abc123") {
		t.Fatalf("the tool message the model reads does not contain its call id: %q", toolContent)
	}
	// The observation itself must survive: still valid JSON, still carrying ok=true.
	var obj map[string]any
	if err := json.Unmarshal([]byte(toolContent), &obj); err != nil {
		t.Fatalf("tool content is no longer JSON: %v (%q)", err, toolContent)
	}
	if obj["ok"] != true {
		t.Fatalf("the original observation was altered: %v", obj)
	}
	if obj["call_id"] != "call_abc123" {
		t.Fatalf("call_id = %v", obj["call_id"])
	}
}

// TestCallIDIsAddedToNonJSONOutputToo proves the id is visible even when the tool
// returns plain text, without rewriting that text.
func TestCallIDIsAddedToNonJSONOutputToo(t *testing.T) {
	reg := tools.NewToolRegistry()
	desc := tools.ToolDescriptor{
		ID: "textprobe", Version: "1.0.0", Description: "text probe",
		InputSchema: []byte(`{"type":"object","additionalProperties":false,"properties":{}}`),
		Risk:        tools.ToolRiskRead, Enabled: true, Timeout: 5 * time.Second,
	}
	if err := reg.Register(desc, textHandler{}); err != nil {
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

	provider := fake.New([]fake.Step{
		{ToolCalls: []fake.ToolCall{{ID: "call_text_9", Name: "textprobe", Args: `{}`}}},
		{Content: "done"},
	})
	loop, err := agent.New(agent.Options{
		Config: agent.Config{
			Role:         agent.RoleConfig{Party: agent.PartyWorker, SystemPrompt: "worker"},
			MaxRounds:    2,
			MaxToolCalls: 2,
			RunTimeout:   time.Minute, LLMTimeout: 10 * time.Second, MaxTokensPerRequest: 512,
		},
		Provider: provider, Executor: gw,
	})
	if err != nil {
		t.Fatalf("loop: %v", err)
	}
	out := loop.Run(context.Background(), agent.AgentInput{RunID: "run-id", Goal: "go"})
	for _, m := range out.Transcript {
		if m.Role == llm.RoleTool {
			if !strings.HasPrefix(m.Content, "plain text body") {
				t.Fatalf("the tool's text was rewritten: %q", m.Content)
			}
			if !strings.Contains(m.Content, "call_text_9") {
				t.Fatalf("the id is missing from text output: %q", m.Content)
			}
			return
		}
	}
	t.Fatal("no tool message")
}

// textHandler returns a non-JSON body.
type textHandler struct{}

// Execute implements tools.ToolHandler.
func (textHandler) Execute(context.Context, tools.Arguments) (tools.ToolResult, error) {
	return tools.ToolResult{Content: "plain text body"}, nil
}

// TestLoopSteerInjectsMessages proves T7-01-E steer_work is wired into the loop: a
// Steer hook that returns a message on the second round must have that message
// present in the SECOND model request the provider receives. This is the "steer is
// real, not just a DB record" check.
func TestLoopSteerInjectsMessages(t *testing.T) {
	steps := []fake.Step{
		{ToolCalls: []fake.ToolCall{{ID: "c1", Name: simulated.EchoToolID, Args: `{"message":"a"}`}}},
		{Content: "done"},
	}
	h := newHarness(t, steps, baseConfig())

	round := 0
	loop, err := agent.New(agent.Options{
		Config:   baseConfig(),
		Provider: h.provider,
		Executor: h.gateway,
		Steer: func(runID string) []llm.Message {
			round++
			if round == 2 {
				return []llm.Message{{Content: "STEER: change course"}}
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("agent.New: %v", err)
	}
	out := loop.Run(context.Background(), agent.AgentInput{RunID: "run-steer", Goal: "g"})
	if !out.Succeeded() {
		t.Fatalf("run did not complete: %v", out.Reason)
	}
	reqs := h.provider.Requests()
	if len(reqs) < 2 {
		t.Fatalf("expected >=2 requests, got %d", len(reqs))
	}
	// The second request must contain the steering message.
	found := false
	for _, m := range reqs[1].Messages {
		if m.Content == "STEER: change course" && m.Role == llm.RoleUser {
			found = true
		}
	}
	if !found {
		t.Fatal("steering message not injected into the second model request")
	}
}
