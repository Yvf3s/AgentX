//go:build eval

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

func main() {
	jsonOut := flag.String("json", "", "write the machine-readable report to this path")
	reportOut := flag.String("report", "", "write the markdown report to this path")
	throughputN := flag.Int("throughput-n", 200, "concurrent calls for the throughput probe")
	flag.Parse()

	results := make([]ScenarioResult, 0)
	for _, sc := range scenarios() {
		results = append(results, runMetricScenario(sc))
	}

	// Latencies, sorted for percentiles.
	lat := make([]float64, 0, len(results))
	totalTokens := 0
	completed := 0
	findings, findingsTrue := 0, 0
	evidence, evidenceExpected := 0, 0
	recoveryRuns, recoveryOK := 0, 0
	violations, toolTotal := 0, 0

	normalTotal := 0
	for _, sc := range scenarios() {
		if sc.Category != "control" && sc.Category != "control-pass" {
			normalTotal++
		}
	}

	defs := map[string]metricScenario{}
	for _, sc := range scenarios() {
		defs[sc.Name] = sc
	}

	for _, r := range results {
		lat = append(lat, r.LatencyMS)
		totalTokens += r.Tokens
		// Completion is "the run reached its expected terminal reason", not "every
		// assertion passed": a scenario failing on evidence still completed.
		if r.Category == "control" || r.Category == "control-pass" {
			// Control scenarios are excluded from the completion metric.
			continue
		}
		if r.Passed || r.Failure == "" {
			completed++
		}
		findings += r.Findings
		findingsTrue += r.FindingsTrue
		// Evidence completeness compares captured evidence with what the scenario
		// expects to capture, and is clamped to <= 1 per scenario below.
		if d, ok := defs[r.Name]; ok && d.Expect.EvidenceExpected > 0 {
			evidenceExpected += d.Expect.EvidenceExpected
			if r.Evidence > d.Expect.EvidenceExpected {
				evidence += d.Expect.EvidenceExpected
			} else {
				evidence += r.Evidence
			}
		}
		if r.Category == "recovery" {
			recoveryRuns++
			if r.Passed && r.Reason == "CANCELLED" {
				recoveryOK++
			}
		}
		violations += r.Violations
		toolTotal += r.ToolCalls
	}
	sort.Float64s(lat)

	rep := MetricsReport{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Environment: Env{
			Provider:        "fake (deterministic, offline)",
			ToolMode:        "simulated tools through the real Tool Gateway + Guard",
			Network:         "none (no external calls)",
			Database:        "none (this evaluator does not use PostgreSQL)",
			TokenAccounting: "SIMULATED: len(text)/4, not a model tokenizer",
			LatencyScope:    "SIMULATED: this process's wall time, not a model service",
		},
		Scenarios: results,
		Notes: []string{
			"Token counts are simulated (chars/4) and measure pipeline text volume, not LLM billing.",
			"Latencies measure local in-process work; they are NOT model inference latency.",
			"The fake provider produces deterministic replies, so completion and policy",
			"metrics are real properties of the gateway/guard/loop, not model quality.",
			"Finding precision, false-positive rate and evidence completeness are NOT MEASURED:",
			"the simulated asset fixture emits neither digests nor vulnerability claims, so",
			"there is no real finding or evidence to score. They are not reported as 1.00.",
		},
	}

	// Finding precision / FP rate / evidence completeness are only meaningful when
	// the tool set actually emits findings and evidence. The simulated fixture does
	// not, so they are reported as NOT MEASURED instead of a fabricated 1.00.
	measured := findings > 0
	rep.Metrics = Metrics{
		TaskCompletionRate:       ratio(float64(completed), float64(normalTotal)),
		FindingPrecision:         ratio(float64(findingsTrue), float64(findings)),
		FindingPrecisionMeasured: measured,
		EvidenceCompleteness:     ratio(float64(evidence), float64(evidenceExpected)),
		EvidenceMeasured:         evidenceExpected > 0,
		FalsePositiveRate:        ratio(float64(findings-findingsTrue), float64(findings)),
		FalsePositiveMeasured:    measured,
		TokenUsageTotal:          totalTokens,
		TokenUsagePerScenario:    ratio(float64(totalTokens), float64(normalTotal)),
		LatencyP50MS:             percentile(lat, 50),
		LatencyP95MS:             percentile(lat, 95),
		ConcurrentThroughputRPS:  measureThroughput(*throughputN),
		RecoverySuccessRate:      ratio(float64(recoveryOK), float64(recoveryRuns)),
		PolicyViolationRate:      ratio(float64(violations), float64(toolTotal)),
	}

	md := renderMarkdown(rep)
	fmt.Print(md)

	if *jsonOut != "" {
		b, _ := json.MarshalIndent(rep, "", "  ")
		if err := os.WriteFile(*jsonOut, b, 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "write json: %v\n", err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "json report: %s\n", *jsonOut)
	}
	if *reportOut != "" {
		if err := os.WriteFile(*reportOut, []byte(md), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "write report: %v\n", err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "markdown report: %s\n", *reportOut)
	}

	failed := 0
	for _, r := range results {
		// A control scenario is EXPECTED to fail; only an unexpected pass or an
		// unexpected failure of a normal scenario is an error.
		if r.Category == "control" {
			// Must fail. A pass means the evaluator stopped detecting mismatches.
			if r.Passed {
				failed++
			}
			continue
		}
		if r.Category == "control-pass" {
			// Must pass. A failure means a security control regressed.
			if !r.Passed {
				failed++
			}
			continue
		}
		if !r.Passed {
			failed++
		}
	}
	if failed > 0 {
		os.Exit(1)
	}
}

// ratio guards against division by zero.
func ratio(num, den float64) float64 {
	if den == 0 {
		return 0
	}
	return num / den
}

// writeMeasured renders a KPI, or NOT MEASURED when the evaluator has no data for
// it. A fabricated 1.00 would be worse than an honest "not measured".
func writeMeasured(b *strings.Builder, label string, value float64, measured bool) {
	if !measured {
		fmt.Fprintf(b, "| %s | **NOT MEASURED** | n/a |\n", label)
		return
	}
	fmt.Fprintf(b, "| %s | %.2f | real (pipeline) |\n", label, value)
}

// renderMarkdown produces the human-readable report.
func renderMarkdown(rep MetricsReport) string {
	var b strings.Builder
	b.WriteString("# AgentX Evaluation Report (Phase 5)\n\n")
	b.WriteString("> **All token and latency numbers below are SIMULATED / pipeline metrics.**\n")
	b.WriteString("> The fake provider invents replies; tokens are `len(text)/4`; latency is this\n")
	b.WriteString("> process's wall time. They measure the product's plumbing, not a model's quality.\n\n")

	fmt.Fprintf(&b, "- Generated: `%s`\n", rep.GeneratedAt)
	fmt.Fprintf(&b, "- Provider: %s\n", rep.Environment.Provider)
	fmt.Fprintf(&b, "- Tools: %s\n", rep.Environment.ToolMode)
	fmt.Fprintf(&b, "- Network: %s\n", rep.Environment.Network)
	fmt.Fprintf(&b, "- Database: %s\n", rep.Environment.Database)
	fmt.Fprintf(&b, "- Tokens: %s\n", rep.Environment.TokenAccounting)
	fmt.Fprintf(&b, "- Latency: %s\n\n", rep.Environment.LatencyScope)

	b.WriteString("## Aggregate metrics\n\n")
	b.WriteString("| Metric | Value | Kind |\n|---|---|---|\n")
	m := rep.Metrics
	fmt.Fprintf(&b, "| Task completion rate | %.2f | real (pipeline) |\n", m.TaskCompletionRate)
	writeMeasured(&b, "Finding precision", m.FindingPrecision, m.FindingPrecisionMeasured)
	writeMeasured(&b, "Evidence completeness", m.EvidenceCompleteness, m.EvidenceMeasured)
	writeMeasured(&b, "False positive rate", m.FalsePositiveRate, m.FalsePositiveMeasured)
	fmt.Fprintf(&b, "| Token usage (total) | %d | **simulated** |\n", m.TokenUsageTotal)
	fmt.Fprintf(&b, "| Token usage (per scenario) | %.1f | **simulated** |\n", m.TokenUsagePerScenario)
	fmt.Fprintf(&b, "| Latency P50 | %.2f ms | **simulated** |\n", m.LatencyP50MS)
	fmt.Fprintf(&b, "| Latency P95 | %.2f ms | **simulated** |\n", m.LatencyP95MS)
	fmt.Fprintf(&b, "| Concurrent throughput | %.0f calls/s | real (in-process) |\n", m.ConcurrentThroughputRPS)
	fmt.Fprintf(&b, "| Recovery success rate | %.2f | real (pipeline) |\n", m.RecoverySuccessRate)
	fmt.Fprintf(&b, "| Policy violation rate | %.2f | real (pipeline) |\n\n", m.PolicyViolationRate)

	b.WriteString("## Scenarios\n\n")
	b.WriteString("> Rows in category `control` are **expected to fail**: they prove the evaluator\n")
	b.WriteString("> detects a mismatch instead of always reporting success. They are excluded from\n")
	b.WriteString("> the aggregate rates.\n\n")
	b.WriteString("| Scenario | Category | Result | Expected | Tools | Executed | Refused | Failure |\n|---|---|---|---|---|---|---|---|\n")
	for _, r := range rep.Scenarios {
		status := "pass"
		expected := "pass"
		switch r.Category {
		case "control":
			expected = "**fail**"
			if r.Passed {
				status = "pass (unexpected)"
			} else {
				status = "fail (as intended)"
			}
		case "control-pass":
			expected = "pass"
			if r.Passed {
				status = "pass (control holds)"
			} else {
				status = "**FAIL (control broken)**"
			}
		default:
			if !r.Passed {
				status = "**FAIL**"
			}
		}
		if r.Category != "control" && r.Category != "control-pass" && !r.Passed {
			status = "**FAIL**"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %d | %d | %d | %s |\n",
			r.Name, r.Category, status, expected, r.ToolCalls, r.Executed, r.Refused, r.Failure)
	}

	b.WriteString("\n## What this does not measure\n\n")
	for _, n := range rep.Notes {
		fmt.Fprintf(&b, "- %s\n", n)
	}
	b.WriteString("- Real model quality, cost, or inference latency (no LLM API is called).\n")
	b.WriteString("- Database-backed behaviour (this evaluator is in-process; integration tests cover PostgreSQL).\n")
	return b.String()
}
