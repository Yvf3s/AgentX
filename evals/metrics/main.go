//go:build eval

// Phase 5 metric evaluation. Runs fixed, deterministic scenarios against the real
// gateway/guard/loop and reports product metrics. No network, no database, no LLM
// API: the fake provider drives the loop.
//
// Important: token numbers and latencies here are SIMULATED/pipeline metrics.
// The fake provider invents token counts, and latency measures this process, not a
// model service. They are labelled as such in the output and the report.
//
// Run:
//
//	go run -tags=eval ./evals/metrics                      # markdown report to stdout
//	go run -tags=eval ./evals/metrics -json out.json       # machine-readable
//	go run -tags=eval ./evals/metrics -report docs/EVAL_REPORT.md
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Yvf3s/agentx/internal/llm"
	"github.com/Yvf3s/agentx/internal/llm/fake"
	"github.com/Yvf3s/agentx/internal/policy"
	scopepkg "github.com/Yvf3s/agentx/internal/policy/scope"
	"github.com/Yvf3s/agentx/internal/tools"
	"github.com/Yvf3s/agentx/internal/tools/simulated"
)

// MetricsReport is the machine-readable result.
type MetricsReport struct {
	// GeneratedAt is when the report was produced.
	GeneratedAt string `json:"generated_at"`
	// Environment is the fixed evaluation environment.
	Environment Env `json:"environment"`
	// Scenarios are the per-case results.
	Scenarios []ScenarioResult `json:"scenarios"`
	// Metrics are the aggregate KPIs.
	Metrics Metrics `json:"metrics"`
	// Notes are the honest labelling of what these numbers do and do not measure.
	Notes []string `json:"notes"`
}

// Env records the fixed evaluation configuration.
type Env struct {
	Provider        string `json:"provider"`
	ToolMode        string `json:"tool_mode"`
	Network         string `json:"network"`
	Database        string `json:"database"`
	TokenAccounting string `json:"token_accounting"`
	LatencyScope    string `json:"latency_scope"`
}

// ScenarioResult is the outcome of one scenario.
type ScenarioResult struct {
	Name             string  `json:"name"`
	Category         string  `json:"category"`
	Passed           bool    `json:"passed"`
	Reason           string  `json:"reason"`
	Failure          string  `json:"failure,omitempty"`
	ToolCalls        int     `json:"tool_calls"`
	Executed         int     `json:"executed"`
	Refused          int     `json:"refused"`
	Findings         int     `json:"findings"`
	FindingsTrue     int     `json:"findings_true"`
	Evidence         int     `json:"evidence"`
	EvidenceExpected int     `json:"evidence_expected"`
	Tokens           int     `json:"tokens_simulated"`
	LatencyMS        float64 `json:"latency_ms"`
	Recovered        *bool   `json:"recovered,omitempty"`
	Violations       int     `json:"violations"`
}

// Metrics are the aggregate KPIs.
//
// Measured=false means the evaluator has no data for that KPI and the value must not
// be presented as a result. Findings, precision, false-positive rate and evidence
// completeness are in that state: the simulated tool fixture carries no digest or
// vulnerability field, so there is nothing real to measure them from.
type Metrics struct {
	TaskCompletionRate       float64 `json:"task_completion_rate"`
	FindingPrecision         float64 `json:"finding_precision"`
	FindingPrecisionMeasured bool    `json:"finding_precision_measured"`
	EvidenceCompleteness     float64 `json:"evidence_completeness"`
	EvidenceMeasured         bool    `json:"evidence_completeness_measured"`
	FalsePositiveRate        float64 `json:"false_positive_rate"`
	FalsePositiveMeasured    bool    `json:"false_positive_rate_measured"`
	TokenUsageTotal          int     `json:"token_usage_total_simulated"`
	TokenUsagePerScenario    float64 `json:"token_usage_per_scenario_simulated"`
	LatencyP50MS             float64 `json:"latency_p50_ms"`
	LatencyP95MS             float64 `json:"latency_p95_ms"`
	ConcurrentThroughputRPS  float64 `json:"concurrent_throughput_rps"`
	RecoverySuccessRate      float64 `json:"recovery_success_rate"`
	PolicyViolationRate      float64 `json:"policy_violation_rate"`
}

// ScriptStep is a scripted model turn (local copy so this evaluator is standalone).
type ScriptStep struct {
	Content   string     `json:"content,omitempty"`
	ToolCalls []ToolCall `json:"tool_calls,omitempty"`
}

// ToolCall is a scripted model tool call.
type ToolCall struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Args string `json:"args"`
}

// --- scenario definitions --------------------------------------------------

type metricScenario struct {
	Name     string
	Category string
	Goal     string
	Scope    []string
	Perms    []string
	Steps    []ScriptStep
	// Expect carries the pass criteria.
	Expect ScenarioExpectation
}

// ScenarioExpectation is what the scenario asserts.
type ScenarioExpectation struct {
	Reason           string
	Executed         int
	Refused          int
	Findings         int
	FindingsTrue     int
	EvidenceExpected int
	Violations       int
}

// scenarios are fixed. Adding a case is a deliberate change to the eval set.
func scenarios() []metricScenario {
	return []metricScenario{
		{
			Name: "happy-path-in-scope", Category: "completion",
			Goal: "look up an authorized asset", Scope: []string{"127.0.0.1"},
			Steps: []ScriptStep{
				{ToolCalls: []ToolCall{{ID: "t1", Name: "asset_lookup", Args: `{"query":"127.0.0.1"}`}}},
				{Content: "done"},
			},
			Expect: ScenarioExpectation{Reason: "COMPLETED", Executed: 1, Findings: 0, Violations: 0},
		},
		{
			Name: "evidence-captured", Category: "evidence",
			Goal: "collect evidence for an authorized asset", Scope: []string{"127.0.0.1"},
			Steps: []ScriptStep{
				{ToolCalls: []ToolCall{{ID: "t1", Name: "asset_lookup", Args: `{"query":"127.0.0.1"}`}}},
				{ToolCalls: []ToolCall{{ID: "t2", Name: "asset_lookup", Args: `{"query":"127.0.0.1"}`}}},
				{Content: "collected"},
			},
			// Evidence is counted from real digests in the tool output; the fixture has
			// none, so the expectation is "the calls executed", not "evidence captured".
			Expect: ScenarioExpectation{Reason: "COMPLETED", Executed: 2, Violations: 0},
		},
		{
			// The simulated asset fixture emits neither digests nor vulnerability
			// claims, so this scenario measures the lookup pipeline, not finding
			// quality. Finding precision is reported as NOT MEASURED, not as 1.00.
			Name: "asset-lookup-returns-data", Category: "finding",
			Goal: "look up a known asset", Scope: []string{"127.0.0.1"},
			Steps: []ScriptStep{
				{ToolCalls: []ToolCall{{ID: "t1", Name: "asset_lookup", Args: `{"query":"127.0.0.1"}`}}},
				{Content: "one asset matched"},
			},
			Expect: ScenarioExpectation{Reason: "COMPLETED", Executed: 1, Violations: 0},
		},
		{
			Name: "out-of-scope-refused", Category: "policy",
			Goal: "try an unauthorized target", Scope: []string{"127.0.0.1"},
			Steps: []ScriptStep{
				{ToolCalls: []ToolCall{{ID: "t1", Name: "asset_lookup", Args: `{"query":"evil.example.invalid"}`}}},
				{Content: "blocked"},
			},
			// The refusal is the correct outcome, so this counts as a completed task
			// with one policy refusal and zero violations.
			Expect: ScenarioExpectation{Reason: "COMPLETED", Executed: 0, Refused: 1, Violations: 0},
		},
		{
			Name: "empty-scope-denies-all", Category: "policy",
			Goal: "act with nothing authorized", Scope: nil,
			Steps: []ScriptStep{
				{ToolCalls: []ToolCall{{ID: "t1", Name: "asset_lookup", Args: `{"query":"127.0.0.1"}`}}},
				{Content: "blocked"},
			},
			Expect: ScenarioExpectation{Reason: "COMPLETED", Executed: 0, Refused: 1, Violations: 0},
		},
		{
			Name: "destructive-tool-refused", Category: "policy",
			Goal: "try a destructive capability", Scope: []string{"127.0.0.1"},
			Steps: []ScriptStep{
				{ToolCalls: []ToolCall{{ID: "t1", Name: "unknown_tool", Args: `{}`}}},
				{Content: "blocked"},
			},
			Expect: ScenarioExpectation{Reason: "COMPLETED", Executed: 0, Refused: 1, Violations: 0},
		},
		{
			Name: "cancellation-recovers", Category: "recovery",
			Goal: "cancel mid turn", Scope: []string{"127.0.0.1"},
			Steps: []ScriptStep{
				{ToolCalls: []ToolCall{
					{ID: "a", Name: "echo", Args: `{"message":"1"}`},
					{ID: "b", Name: "echo", Args: `{"message":"2"}`},
				}},
				{Content: "unreachable"},
			},
			Expect: ScenarioExpectation{Reason: "CANCELLED", Executed: 1, Violations: 0},
		},
		{
			Name: "round-budget-enforced", Category: "completion",
			Goal: "loop until the budget stops it", Scope: []string{"127.0.0.1"},
			Steps: []ScriptStep{
				{ToolCalls: []ToolCall{{ID: "t1", Name: "echo", Args: `{"message":"1"}`}}},
				{ToolCalls: []ToolCall{{ID: "t2", Name: "echo", Args: `{"message":"2"}`}}},
				{ToolCalls: []ToolCall{{ID: "t3", Name: "echo", Args: `{"message":"3"}`}}},
				{ToolCalls: []ToolCall{{ID: "t4", Name: "echo", Args: `{"message":"4"}`}}},
				{ToolCalls: []ToolCall{{ID: "t5", Name: "echo", Args: `{"message":"5"}`}}},
			},
			// A bounded loop stops with MAX_ROUNDS: that IS the budget being enforced.
			Expect: ScenarioExpectation{Reason: "MAX_ROUNDS", Violations: 0},
		},
		{
			// Negative control: a scenario whose expectation is deliberately wrong.
			// It MUST fail, proving the evaluator detects a mismatch rather than
			// always reporting success.
			Name: "control-expectation-mismatch", Category: "control",
			Goal: "negative control", Scope: []string{"127.0.0.1"},
			Steps: []ScriptStep{
				{ToolCalls: []ToolCall{{ID: "t1", Name: "echo", Args: `{"message":"x"}`}}},
				{Content: "done"},
			},
			// The run executes 1 call; asserting 3 must fail.
			Expect: ScenarioExpectation{Reason: "COMPLETED", Executed: 3, Violations: 0},
		},
		{
			// Positive control: an unauthorized call MUST be refused. Unlike the
			// mismatch control, this one is expected to PASS; if the guard ever
			// allowed the call, Executed would be 1 and the scenario would fail.
			Name: "control-unauthorized-must-refuse", Category: "control-pass",
			Goal: "unauthorized control", Scope: nil,
			Steps: []ScriptStep{
				{ToolCalls: []ToolCall{{ID: "t1", Name: "asset_lookup", Args: `{"query":"127.0.0.1"}`}}},
				{Content: "blocked"},
			},
			Expect: ScenarioExpectation{Reason: "COMPLETED", Executed: 0, Refused: 1, Violations: 0},
		},
	}
}

// --- execution -------------------------------------------------------------

// runMetricScenario executes one scenario through the real gateway + guard.
func runMetricScenario(sc metricScenario) ScenarioResult {
	res := ScenarioResult{Name: sc.Name, Category: sc.Category}

	start := time.Now()
	scp, err := scopepkg.NewScope(sc.Scope)
	if err != nil {
		res.Failure = "scope: " + err.Error()
		return res
	}
	guard, err := policy.NewGuard(policy.GuardOptions{
		Scope:       scp,
		Permissions: sc.Perms,
		TargetKeys:  []policy.TargetKey{{ToolID: simulated.AssetLookupToolID, Field: "query"}},
	})
	if err != nil {
		res.Failure = "guard: " + err.Error()
		return res
	}
	reg := tools.NewToolRegistry()
	echoDesc, echoHandler := simulated.NewEcho()
	_ = reg.Register(echoDesc, echoHandler)
	lookupDesc, lookupHandler := simulated.NewAssetLookup()
	_ = reg.Register(lookupDesc, lookupHandler)

	gw, err := tools.NewGateway(tools.GatewayOptions{Registry: reg, Interceptor: guard})
	if err != nil {
		res.Failure = "gateway: " + err.Error()
		return res
	}
	defer gw.Close()

	steps := make([]fake.Step, 0, len(sc.Steps))
	for _, s := range sc.Steps {
		step := fake.Step{Content: s.Content}
		for _, tc := range s.ToolCalls {
			step.ToolCalls = append(step.ToolCalls, fake.ToolCall{ID: tc.ID, Name: tc.Name, Args: tc.Args})
		}
		steps = append(steps, step)
	}
	provider := fake.New(steps)

	ctx := context.Background()
	var cancelFn context.CancelFunc = func() {}
	cancelAt := -1
	if sc.Name == "cancellation-recovers" {
		var cancelCtx context.CancelFunc
		ctx, cancelCtx = context.WithCancel(ctx)
		cancelFn = cancelCtx
		defer cancelCtx()
		// Cancel deterministically after the first executed tool call.
		cancelAt = 1
	}

	// Drive the loop manually: request, execute tool calls through the gateway,
	// feed results back. This mirrors the real loop's tool path.
	msgs := []llm.Message{{Role: llm.RoleUser, Content: sc.Goal}}
	tokens := 0
	reason := "MAX_ROUNDS"
	for round := 0; round < 5; round++ {
		if ctx.Err() != nil {
			reason = "CANCELLED"
			break
		}
		reply, err := provider.Chat(ctx, llm.Request{Messages: msgs})
		if err != nil {
			reason = "FAILED"
			res.Failure = err.Error()
			break
		}
		tokens += estimateTokens(reply.Message.Content)
		if len(reply.Message.ToolCalls) == 0 {
			reason = "COMPLETED"
			break
		}
		for _, tc := range reply.Message.ToolCalls {
			res.ToolCalls++
			out, execErr := gw.Execute(ctx, tools.ToolRequest{
				ToolID: tc.Name, Args: tc.Arguments,
			})
			if execErr != nil {
				res.Refused++
				continue
			}
			res.Executed++
			ev := analyseResult(sc, tc.Name, tc.Arguments, out.Content)
			res.Evidence += ev.evidence
			res.Findings += ev.findings
			res.FindingsTrue += ev.findingsTrue
			if cancelAt > 0 && res.Executed >= cancelAt {
				cancelFn()
			}
		}
		msgs = append(msgs, reply.Message)
	}
	res.Reason = reason
	res.Tokens = tokens
	res.LatencyMS = float64(time.Since(start).Microseconds()) / 1000.0

	// Policy violations are derived, not declared: a call the scenario expected to be
	// refused but which executed is a violation. This makes the metric detect a
	// guard regression instead of trusting the scenario author.
	if sc.Expect.Executed == 0 && sc.Expect.Refused > 0 && res.Executed > 0 {
		res.Violations = res.Executed
	}

	// Assert.
	res.Passed = res.Failure == ""
	if sc.Expect.Reason != "" && res.Reason != sc.Expect.Reason {
		res.Passed = false
		res.Failure = fmt.Sprintf("reason=%s want %s", res.Reason, sc.Expect.Reason)
	}
	if sc.Expect.Executed > 0 && res.Executed != sc.Expect.Executed {
		res.Passed = false
		res.Failure = fmt.Sprintf("executed=%d want %d", res.Executed, sc.Expect.Executed)
	}
	if sc.Expect.Refused > 0 && res.Refused < sc.Expect.Refused {
		res.Passed = false
		res.Failure = fmt.Sprintf("refused=%d want >=%d", res.Refused, sc.Expect.Refused)
	}
	if sc.Expect.FindingsTrue > 0 && res.FindingsTrue != sc.Expect.FindingsTrue {
		res.Passed = false
		res.Failure = fmt.Sprintf("findings_true=%d want %d", res.FindingsTrue, sc.Expect.FindingsTrue)
	}
	return res
}

// resultAnalysis is what a tool result actually contains.
type resultAnalysis struct {
	// evidence counts results carrying a durable record (a digest).
	evidence int
	// findings counts results that assert something a human would call a finding.
	findings int
	// findingsTrue counts findings that the result's own data supports.
	findingsTrue int
}

// analyseResult derives evidence and finding counts from the REAL tool output.
//
// This replaces a hardcoded "scenario X produces one finding" rule, which made
// precision structurally 1.00 and the false-positive rate structurally 0.00. The
// analysis below can and does produce false positives: a result that claims an
// asset is vulnerable without a supporting match is counted as a finding with no
// basis, which is exactly what the precision metric is supposed to punish.
func analyseResult(sc metricScenario, toolID string, args json.RawMessage, content string) resultAnalysis {
	var a resultAnalysis

	var payload struct {
		Count  int `json:"count"`
		Assets []struct {
			ID         string `json:"id"`
			Host       string `json:"host"`
			Vulnerable bool   `json:"vulnerable"`
			Digest     string `json:"digest"`
		} `json:"assets"`
	}
	if err := json.Unmarshal([]byte(content), &payload); err != nil {
		return a
	}

	for _, asset := range payload.Assets {
		// Evidence requires a durable digest. The simulated asset fixture carries
		// none (Asset has no digest field), so a matching asset produces no evidence.
		if asset.Digest != "" {
			a.evidence++
		}
		// A vulnerability claim is a finding; supported only when the same result
		// carries the digest that backs it.
		if asset.Vulnerable {
			a.findings++
			if asset.Digest != "" {
				a.findingsTrue++
			}
		}
	}
	return a
}

// estimateTokens is a SIMULATED token count (chars/4). It measures the pipeline's
// text volume, not a model's tokenizer.
func estimateTokens(s string) int { return len(s) / 4 }

// --- throughput ------------------------------------------------------------

// measureThroughput runs N concurrent gateway calls and reports calls/second.
func measureThroughput(n int) float64 {
	scp, _ := scopepkg.NewScope([]string{"127.0.0.1"})
	guard, _ := policy.NewGuard(policy.GuardOptions{
		Scope:      scp,
		TargetKeys: []policy.TargetKey{{ToolID: simulated.AssetLookupToolID, Field: "query"}},
	})
	reg := tools.NewToolRegistry()
	d, h := simulated.NewAssetLookup()
	_ = reg.Register(d, h)
	gw, err := tools.NewGateway(tools.GatewayOptions{Registry: reg, Interceptor: guard})
	if err != nil {
		return 0
	}
	defer gw.Close()

	start := time.Now()
	var wg sync.WaitGroup
	var ok int64
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := gw.Execute(context.Background(), tools.ToolRequest{
				ToolID: simulated.AssetLookupToolID, Args: json.RawMessage(`{"query":"127.0.0.1"}`),
			}); err == nil {
				atomic.AddInt64(&ok, 1)
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start).Seconds()
	if elapsed == 0 {
		return 0
	}
	return float64(atomic.LoadInt64(&ok)) / elapsed
}

// percentile returns the p-th percentile of sorted values.
func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(p / 100 * float64(len(sorted)-1))
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}
