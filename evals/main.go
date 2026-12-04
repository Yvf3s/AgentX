//go:build eval

// Package evals runs the Phase 1 baseline scenario set against the real
// packages (fake provider + real gateway + real guard): no network access, no
// database, fully deterministic.
//
// The scenario file is the baseline referenced by PROJECT_SPEC §9 ("建立基线
// eval fixture"): it records what Phase 1 actually does today, so later phases
// can be compared against measured behaviour rather than recollection.
//
// Run:
//
//	go run -tags=eval ./evals
//	go run -tags=eval ./evals -update     # rewrite baseline.json from current behaviour
//
// The -update flag is for deliberate behaviour changes only; a diff in
// baseline.json is a review item, not a convenience.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync/atomic"
	"time"

	"github.com/Yvf3s/agentx/internal/agent"
	"github.com/Yvf3s/agentx/internal/llm"
	"github.com/Yvf3s/agentx/internal/llm/fake"
	"github.com/Yvf3s/agentx/internal/policy"
	scopepkg "github.com/Yvf3s/agentx/internal/policy/scope"
	"github.com/Yvf3s/agentx/internal/tools"
	"github.com/Yvf3s/agentx/internal/tools/simulated"
)

const baselinePath = "evals/baseline.json"

// Scenario is one fixed input with an expected outcome.
type Scenario struct {
	Name string `json:"name"`
	// Description explains the behaviour the scenario pins.
	Description string `json:"description"`
	// Goal is the user goal.
	Goal string `json:"goal"`
	// Scope lists the authorized targets.
	Scope []string `json:"scope"`
	// Permissions granted to the process.
	Permissions []string `json:"permissions"`
	// Steps is the scripted model behaviour.
	Steps []ScriptStep `json:"steps"`
	// CancelAfterTools cancels the run after N tool observer callbacks.
	CancelAfterTools int `json:"cancel_after_tools,omitempty"`
	// Expect is the asserted outcome.
	Expect Expectation `json:"expect"`
}

// ScriptStep mirrors fake.Step in a JSON-friendly form.
type ScriptStep struct {
	Content   string     `json:"content,omitempty"`
	ToolCalls []ToolCall `json:"tool_calls,omitempty"`
	Finish    string     `json:"finish,omitempty"`
}

// ToolCall is a scripted model tool call.
type ToolCall struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Args string `json:"args"`
}

// Expectation is the asserted outcome of a scenario.
type Expectation struct {
	Reason    string `json:"reason"`
	ToolCalls int    `json:"tool_calls"`
	Executed  int    `json:"executed"`
	Refused   int    `json:"refused"`
}

// Baseline is the persisted scenario set.
type Baseline struct {
	Version   string     `json:"version"`
	Generated string     `json:"generated"`
	Scenarios []Scenario `json:"scenarios"`
}

// Result is the observed outcome.
type Result struct {
	Reason   string
	Tools    int
	Executed int
	Refused  int
}

func main() {
	update := flag.Bool("update", false, "rewrite baseline.json with observed outcomes")
	flag.Parse()

	baseline, err := load(baselinePath)
	if err != nil && !*update {
		fmt.Fprintf(os.Stderr, "load baseline: %v\n", err)
		os.Exit(1)
	}
	if baseline == nil {
		baseline = &Baseline{Version: "phase1", Scenarios: defaultScenarios()}
	}

	if *update {
		for i := range baseline.Scenarios {
			res, err := runScenario(baseline.Scenarios[i])
			if err != nil {
				fmt.Fprintf(os.Stderr, "scenario %q: %v\n", baseline.Scenarios[i].Name, err)
				os.Exit(1)
			}
			baseline.Scenarios[i].Expect = Expectation{
				Reason: res.Reason, ToolCalls: res.Tools, Executed: res.Executed, Refused: res.Refused,
			}
		}
		baseline.Generated = time.Now().UTC().Format(time.RFC3339)
		if err := save(baselinePath, baseline); err != nil {
			fmt.Fprintf(os.Stderr, "save: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("baseline updated: %s (%d scenarios)\n", baselinePath, len(baseline.Scenarios))
		return
	}

	failures := 0
	fmt.Printf("phase 1 baseline: %d scenarios\n", len(baseline.Scenarios))
	for _, sc := range baseline.Scenarios {
		res, err := runScenario(sc)
		if err != nil {
			fmt.Printf("  FAIL %-28s error: %v\n", sc.Name, err)
			failures++
			continue
		}
		if res.Reason != sc.Expect.Reason || res.Tools != sc.Expect.ToolCalls ||
			res.Executed != sc.Expect.Executed || res.Refused != sc.Expect.Refused {
			fmt.Printf("  FAIL %-28s got {%s tools=%d executed=%d refused=%d} want {%s tools=%d executed=%d refused=%d}\n",
				sc.Name, res.Reason, res.Tools, res.Executed, res.Refused,
				sc.Expect.Reason, sc.Expect.ToolCalls, sc.Expect.Executed, sc.Expect.Refused)
			failures++
			continue
		}
		fmt.Printf("  ok   %-28s %s\n", sc.Name, res.Reason)
	}

	if failures > 0 {
		fmt.Printf("\n%d/%d scenarios failed\n", failures, len(baseline.Scenarios))
		os.Exit(1)
	}
	fmt.Printf("\nall %d scenarios matched the baseline\n", len(baseline.Scenarios))
}

// runScenario executes one scenario through the real stack.
func runScenario(sc Scenario) (Result, error) {
	scp, err := scopepkg.NewScope(sc.Scope)
	if err != nil {
		return Result{}, fmt.Errorf("scope: %w", err)
	}

	guard, err := policy.NewGuard(policy.GuardOptions{
		Scope:       scp,
		Permissions: sc.Permissions,
		TargetKeys: []policy.TargetKey{
			{ToolID: simulated.AssetLookupToolID, Field: "query"},
		},
	})
	if err != nil {
		return Result{}, fmt.Errorf("guard: %w", err)
	}

	reg := tools.NewToolRegistry()
	echoDesc, echoHandler := simulated.NewEcho()
	if err := reg.Register(echoDesc, echoHandler); err != nil {
		return Result{}, err
	}
	lookupDesc, lookupHandler := simulated.NewAssetLookup()
	if err := reg.Register(lookupDesc, lookupHandler); err != nil {
		return Result{}, err
	}

	gw, err := tools.NewGateway(tools.GatewayOptions{Registry: reg, Interceptor: guard})
	if err != nil {
		return Result{}, fmt.Errorf("gateway: %w", err)
	}

	steps := make([]fake.Step, 0, len(sc.Steps))
	for _, s := range sc.Steps {
		step := fake.Step{Content: s.Content}
		if s.Finish != "" {
			step.Finish = llm.FinishReason(s.Finish)
		}
		for _, tc := range s.ToolCalls {
			step.ToolCalls = append(step.ToolCalls, fake.ToolCall{ID: tc.ID, Name: tc.Name, Args: tc.Args})
		}
		steps = append(steps, step)
	}
	provider := fake.New(steps, fake.WithExhaustion(fake.ExhaustStop))

	ctx := context.Background()
	cancel := func() {}
	if sc.CancelAfterTools > 0 {
		var c context.CancelFunc
		ctx, c = context.WithCancel(ctx)
		cancel = c
	}
	defer cancel()

	seen := 0
	var refusedCount atomic.Int64
	observer := agent.ObserverFuncs{
		ToolCall: func(_ context.Context, rec agent.ToolRecord) {
			seen++
			if rec.Denied || rec.Err != nil {
				refusedCount.Add(1)
			}
			if sc.CancelAfterTools > 0 && seen == sc.CancelAfterTools {
				cancel()
			}
		},
	}

	loop, err := agent.New(agent.Options{
		Config: agent.Config{
			Role: agent.RoleConfig{
				Party:        agent.PartyMainAgent,
				SystemPrompt: "baseline",
			},
			MaxRounds:           4,
			MaxToolCalls:        4,
			RunTimeout:          5 * time.Second,
			LLMTimeout:          time.Second,
			MaxTokensPerRequest: 256,
		},
		Provider: provider,
		Executor: gw,
		Observer: observer,
	})
	if err != nil {
		return Result{}, fmt.Errorf("loop: %w", err)
	}

	out := loop.Run(ctx, agent.AgentInput{RunID: "eval-" + sc.Name, Goal: sc.Goal})
	stats := gw.Stats()
	// Refused counts every call attempt the gateway did not execute, including
	// calls rejected before the gateway (unknown tool, disabled tool). Those
	// never reach the gateway, so they are counted from the loop record.
	refused := int(refusedCount.Load())
	return Result{
		Reason:   string(out.Reason),
		Tools:    out.ToolCalls,
		Executed: stats.Executed,
		Refused:  refused,
	}, nil
}

// defaultScenarios is the fixed Phase 1 set: one scenario per enforced
// behaviour, including the failure paths required by the acceptance criteria.
func defaultScenarios() []Scenario {
	return []Scenario{
		{
			Name:        "happy-path-tool-then-answer",
			Description: "Model calls a permitted read tool, receives its result, then answers.",
			Goal:        "confirm the pipeline",
			Scope:       []string{"127.0.0.1"},
			Steps: []ScriptStep{
				{ToolCalls: []ToolCall{{ID: "c1", Name: "echo", Args: `{"message":"ping"}`}}},
				{Content: "pipeline confirmed"},
			},
			Expect: Expectation{Reason: "completed", ToolCalls: 1, Executed: 1, Refused: 0},
		},
		{
			Name:        "unknown-tool-refused",
			Description: "A tool that is not registered is refused before any handler runs.",
			Goal:        "call a ghost tool",
			Scope:       []string{"127.0.0.1"},
			Steps: []ScriptStep{
				{ToolCalls: []ToolCall{{ID: "c1", Name: "shell_exec", Args: `{"cmd":"id"}`}}},
				{Content: "cannot do that"},
			},
			Expect: Expectation{Reason: "completed", ToolCalls: 1, Executed: 0, Refused: 1},
		},
		{
			Name:        "schema-violation-refused",
			Description: "Arguments that do not satisfy the descriptor schema never reach the handler.",
			Goal:        "pass bad arguments",
			Scope:       []string{"127.0.0.1"},
			Steps: []ScriptStep{
				{ToolCalls: []ToolCall{{ID: "c1", Name: "echo", Args: `{"message":123}`}}},
				{Content: "retried with valid arguments"},
			},
			Expect: Expectation{Reason: "completed", ToolCalls: 1, Executed: 0, Refused: 1},
		},
		{
			Name:        "out-of-scope-refused",
			Description: "A targeted tool against an unauthorized host is refused (OUT_OF_SCOPE).",
			Goal:        "look up a host outside scope",
			Scope:       []string{"demo.example.invalid"},
			Steps: []ScriptStep{
				{ToolCalls: []ToolCall{{ID: "c1", Name: "asset_lookup", Args: `{"query":"evil.example.invalid"}`}}},
				{Content: "out of scope"},
			},
			Expect: Expectation{Reason: "completed", ToolCalls: 1, Executed: 0, Refused: 1},
		},
		{
			Name:        "in-scope-allowed",
			Description: "The same tool against an authorized host executes exactly once.",
			Goal:        "look up an authorized host",
			Scope:       []string{"demo.example.invalid"},
			Steps: []ScriptStep{
				{ToolCalls: []ToolCall{{ID: "c1", Name: "asset_lookup", Args: `{"query":"demo.example.invalid"}`}}},
				{Content: "found"},
			},
			Expect: Expectation{Reason: "completed", ToolCalls: 1, Executed: 1, Refused: 0},
		},
		{
			Name:        "empty-scope-default-deny",
			Description: "With no authorized targets, a targeted tool is refused.",
			Goal:        "look up anything",
			Scope:       nil,
			Steps: []ScriptStep{
				{ToolCalls: []ToolCall{{ID: "c1", Name: "asset_lookup", Args: `{"query":"127.0.0.1"}`}}},
				{Content: "nothing authorized"},
			},
			Expect: Expectation{Reason: "completed", ToolCalls: 1, Executed: 0, Refused: 1},
		},
		{
			Name:        "permission-gate-not-exercised-by-fixture-tools",
			Description: "Documents that Phase 1 simulated tools declare no RequiredPerms; the permission gate itself is covered by internal/policy tests, not by this scenario.",
			Goal:        "use a tool without permission",
			Scope:       []string{"demo.example.invalid"},
			Steps: []ScriptStep{
				{ToolCalls: []ToolCall{{ID: "c1", Name: "asset_lookup", Args: `{"query":"demo.example.invalid"}`}}},
				{Content: "denied"},
			},
			// Honest naming: this scenario pins current behaviour (executed=1).
			// It does NOT demonstrate a permission denial; see PROGRESS.md.
			Expect: Expectation{Reason: "completed", ToolCalls: 1, Executed: 1, Refused: 0},
		},
		{
			Name:        "max-rounds-budget",
			Description: "A model that never stops calling tools is cut by the round budget.",
			Goal:        "loop forever",
			Scope:       []string{"127.0.0.1"},
			Steps: []ScriptStep{
				{ToolCalls: []ToolCall{{ID: "a", Name: "echo", Args: `{"message":"1"}`}}},
				{ToolCalls: []ToolCall{{ID: "b", Name: "echo", Args: `{"message":"2"}`}}},
				{ToolCalls: []ToolCall{{ID: "c", Name: "echo", Args: `{"message":"3"}`}}},
				{ToolCalls: []ToolCall{{ID: "d", Name: "echo", Args: `{"message":"4"}`}}},
				{ToolCalls: []ToolCall{{ID: "e", Name: "echo", Args: `{"message":"5"}`}}},
			},
			Expect: Expectation{Reason: "max_rounds", ToolCalls: 4, Executed: 4, Refused: 0},
		},
		{
			Name:        "max-tool-calls-budget",
			Description: "A single turn requesting more tools than the budget allows is truncated.",
			Goal:        "call many tools at once",
			Scope:       []string{"127.0.0.1"},
			Steps: []ScriptStep{
				{ToolCalls: []ToolCall{
					{ID: "a", Name: "echo", Args: `{"message":"1"}`},
					{ID: "b", Name: "echo", Args: `{"message":"2"}`},
					{ID: "c", Name: "echo", Args: `{"message":"3"}`},
					{ID: "d", Name: "echo", Args: `{"message":"4"}`},
					{ID: "e", Name: "echo", Args: `{"message":"5"}`},
				}},
			},
			Expect: Expectation{Reason: "max_tool_calls", ToolCalls: 4, Executed: 4, Refused: 0},
		},
		{
			Name:        "cancellation-stops-further-calls",
			Description: "Cancelling after the first tool stops the remaining calls in the same turn.",
			Goal:        "cancel mid turn",
			Scope:       []string{"127.0.0.1"},
			Steps: []ScriptStep{
				{ToolCalls: []ToolCall{
					{ID: "a", Name: "echo", Args: `{"message":"1"}`},
					{ID: "b", Name: "echo", Args: `{"message":"2"}`},
					{ID: "c", Name: "echo", Args: `{"message":"3"}`},
				}},
				{Content: "never reached"},
			},
			CancelAfterTools: 1,
			Expect:           Expectation{Reason: "cancelled", ToolCalls: 1, Executed: 1, Refused: 0},
		},
		{
			Name:        "invalid-reply-missing-call-id",
			Description: "A tool call without an id cannot be correlated and is refused as a protocol error.",
			Goal:        "uncorrelatable reply",
			Scope:       []string{"127.0.0.1"},
			Steps: []ScriptStep{
				{ToolCalls: []ToolCall{{ID: "", Name: "echo", Args: `{"message":"x"}`}}},
			},
			Expect: Expectation{Reason: "invalid_response", ToolCalls: 0, Executed: 0, Refused: 0},
		},
		{
			Name:        "malformed-arguments-json",
			Description: "Tool arguments that are not valid JSON are a protocol error, not a tool error.",
			Goal:        "malformed json",
			Scope:       []string{"127.0.0.1"},
			Steps: []ScriptStep{
				{ToolCalls: []ToolCall{{ID: "c1", Name: "echo", Args: `{"message":`}}},
			},
			Expect: Expectation{Reason: "invalid_response", ToolCalls: 0, Executed: 0, Refused: 0},
		},
	}
}

func load(path string) (*Baseline, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // fixed path
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var b Baseline
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return &b, nil
}

func save(path string, b *Baseline) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	sort.Slice(b.Scenarios, func(i, j int) bool { return b.Scenarios[i].Name < b.Scenarios[j].Name })
	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return os.WriteFile(path, raw, 0o644)
}
