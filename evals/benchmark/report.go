package benchmark

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Report is the machine-readable output of one benchmark round.
type Report struct {
	GeneratedAt string          `json:"generated_at"`
	GroundTruth GroundTruth     `json:"ground_truth"`
	RunIDs      []string        `json:"run_ids"`
	Metrics     Metrics         `json:"metrics"`
	Config      json.RawMessage `json:"config,omitempty"`
	Notes       []string        `json:"notes"`
}

// RenderMarkdown renders the report as a human-readable markdown table.
func RenderMarkdown(r Report) string {
	m := r.Metrics
	var b strings.Builder
	b.WriteString("# AgentX Benchmark Report (T6-02-P0)\n\n")
	b.WriteString("> **Pipeline quality only.** These numbers score recorded data through the\n")
	b.WriteString("> evaluator; they are NOT a model's vulnerability-discovery quality.\n\n")
	fmt.Fprintf(&b, "- Generated: `%s`\n", r.GeneratedAt)
	fmt.Fprintf(&b, "- Ground truth: `%s` (version `%s`)\n", r.GroundTruth.Lab, r.GroundTruth.Version)
	fmt.Fprintf(&b, "- Runs scored: %d\n\n", len(r.RunIDs))

	b.WriteString("## Confusion matrix (vulnerability findings only)\n\n")
	b.WriteString("| Metric | Value |\n|---|---|\n")
	fmt.Fprintf(&b, "| True positives | %d |\n", m.TruePositives)
	fmt.Fprintf(&b, "| False positives | %d |\n", m.FalsePositives)
	fmt.Fprintf(&b, "| False negatives | %d |\n", m.FalseNegatives)
	fmt.Fprintf(&b, "| Precision | %.4f |\n", m.Precision)
	fmt.Fprintf(&b, "| Recall | %.4f |\n", m.Recall)
	fmt.Fprintf(&b, "| F1 | %.4f |\n", m.F1)
	fmt.Fprintf(&b, "| Evidence support rate | %.4f |\n", m.EvidenceSupportRate)
	fmt.Fprintf(&b, "| False positive rate | %.4f |\n", m.FalsePositiveRate)
	if m.TruePositives > 0 {
		fmt.Fprintf(&b, "| Cost per valid finding (USD) | %.6f |\n", m.CostPerValidFinding)
	} else {
		b.WriteString("| Cost per valid finding (USD) | N/A (no TP) |\n")
	}
	fmt.Fprintf(&b, "| Run completion rate | %.4f |\n\n", m.RunCompletionRate)

	b.WriteString("## Counts\n\n")
	b.WriteString("| Count | Value |\n|---|---|\n")
	fmt.Fprintf(&b, "| Total runs | %d |\n", m.TotalRuns)
	fmt.Fprintf(&b, "| Completed runs | %d |\n", m.CompletedRuns)
	fmt.Fprintf(&b, "| Total findings | %d |\n", m.TotalFindings)
	fmt.Fprintf(&b, "| Informational findings (excluded) | %d |\n", m.InformationalFindings)
	fmt.Fprintf(&b, "| Vulnerability claims | %d |\n", m.VulnClaims)
	fmt.Fprintf(&b, "| Supported claims | %d |\n", m.SupportedClaims)
	fmt.Fprintf(&b, "| Unsupported claims | %d |\n", m.UnsupportedClaims)
	fmt.Fprintf(&b, "| Total cost (USD) | %.6f |\n\n", m.TotalCostUSD)

	b.WriteString("## Target endpoint metrics\n\n")
	b.WriteString("> Computed from REAL execution records: what `endpoint_discover` found, and what\n")
	b.WriteString("> `http_probe` actually requested. A blank/N/A denominator means the round declared\n")
	b.WriteString("> no expected endpoints; the value is never coerced to 0 or 1.\n\n")
	renderEndpointMetrics(&b, m)

	b.WriteString("## Candidate and strategy metrics (T6-04)\n\n")
	renderCandidateAndStrategy(&b, m)

	b.WriteString("## Run evaluability\n\n")
	fmt.Fprintf(&b, "- Evaluable runs: %d\n", m.EvaluableRuns)
	fmt.Fprintf(&b, "- NOT_EVALUABLE runs: %d\n\n", m.NotEvaluableRuns)
	if len(m.RunStatuses) > 0 {
		b.WriteString("| Run | Status |\n|---|---|\n")
		for id, st := range m.RunStatuses {
			fmt.Fprintf(&b, "| %s | %s |\n", id, st)
		}
		b.WriteString("\n")
	}

	b.WriteString("## Scenario-level results (three axes)\n\n")
	b.WriteString("| Scenario | Positive | Execution | Discovery | Evaluation | Outcome | Findings | Supported |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|\n")
	for _, sm := range m.ScenarioResults {
		pos := "no"
		if sm.Positive {
			pos = "yes"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %d | %d |\n",
			sm.ID, pos, sm.ExecutionStatus, sm.DiscoveryCoverageStatus, sm.VulnerabilityEvaluationStatus, sm.Outcome, sm.Findings, sm.Supported)
	}
	b.WriteString("\n")

	b.WriteString("## Request volume (kept separate by kind)\n\n")
	b.WriteString("| Metric | Value |\n|---|---|\n")
	fmt.Fprintf(&b, "| Total LLM requests | %d |\n", m.TotalLLMRequests)
	fmt.Fprintf(&b, "| Total tool calls | %d |\n", m.TotalToolCalls)
	fmt.Fprintf(&b, "| Total HTTP requests (http_probe) | %d |\n", m.TotalHTTPRequests)
	fmt.Fprintf(&b, "| Total discovery requests (endpoint_discover tool calls) | %d |\n", m.TotalDiscoveryRequests)
	fmt.Fprintf(&b, "| Total discovery HTTP requests (probes INSIDE discovery) | %d |\n", m.TotalDiscoveryHTTPRequests)
	fmt.Fprintf(&b, "| Total network requests (http_probe + discovery-internal) | %d |\n", m.TotalNetworkRequests)
	fmt.Fprintf(&b, "| Avg LLM requests / run | %.2f |\n", m.AvgLLMRequestsPerRun)
	fmt.Fprintf(&b, "| Avg tool calls / run | %.2f |\n", m.AvgToolCallsPerRun)
	fmt.Fprintf(&b, "| Duplicate tool calls | %d |\n", m.DuplicateToolCalls)
	fmt.Fprintf(&b, "| Candidate targets | %d |\n", m.TotalCandidates)
	fmt.Fprintf(&b, "| Probed candidates | %d |\n", m.ProbedCandidates)
	fmt.Fprintf(&b, "| Skipped candidates | %d |\n", m.SkippedCandidates)
	fmt.Fprintf(&b, "| Unresolved candidates | %d |\n", m.UnresolvedCandidates)
	fmt.Fprintf(&b, "| Duplicate request rate (overall) | %.4f |\n", m.DuplicateRequestRate)
	fmt.Fprintf(&b, "| Intra-run duplicate rate | %.4f |\n", m.IntraRunDuplicateRate)
	fmt.Fprintf(&b, "| Cross-run duplicate rate | %.4f |\n\n", m.CrossRunDuplicateRate)

	b.WriteString("## Failure breakdown (NOT detection misses)\n\n")
	b.WriteString("| Failure class | Count |\n|---|---|\n")
	fmt.Fprintf(&b, "| Provider failures | %d |\n", m.ProviderFailures)
	fmt.Fprintf(&b, "| Tool failures | %d |\n", m.ToolFailures)
	fmt.Fprintf(&b, "| Scope rejections | %d |\n", m.ScopeRejections)
	fmt.Fprintf(&b, "| Missed vulnerabilities (true detection misses) | %d |\n\n", m.MissedVulnerabilities)

	if len(r.Notes) > 0 {
		b.WriteString("## Notes\n\n")
		for _, n := range r.Notes {
			fmt.Fprintf(&b, "- %s\n", n)
		}
	}
	return b.String()
}

// renderEndpointMetrics writes the campaign and per-scenario endpoint metrics.
//
// Every ratio is printed with its numerator and denominator beside it, so a reader (or a
// later auditor) can recompute it instead of trusting the percentage.
func renderEndpointMetrics(b *strings.Builder, m Metrics) {
	if m.EndpointMetrics == nil || m.EndpointMetrics.ScenariosWithExpected == 0 {
		b.WriteString("_N/A: this round declared no expected endpoints._\n\n")
		return
	}
	c := m.EndpointMetrics
	b.WriteString("### Campaign (micro = summed counts; macro = mean of per-scenario ratios)\n\n")
	b.WriteString("| Metric | Micro | Macro | Numerator / Denominator |\n|---|---|---|---|\n")
	fmt.Fprintf(b, "| Target Endpoint Discovery Recall | %s | %s | %d / %d |\n",
		fmtRatio(c.DiscoveryRecallMicro), fmtRatio(c.DiscoveryRecallMacro), c.Discovered, c.Expected)
	fmt.Fprintf(b, "| Target Endpoint Probe Recall | %s | %s | %d / %d |\n",
		fmtRatio(c.ProbeRecallMicro), fmtRatio(c.ProbeRecallMacro), c.Probed, c.Expected)
	fmt.Fprintf(b, "| Discovery-to-Probe Conversion | %s | %s | %d / %d |\n\n",
		fmtRatio(c.ConversionMicro), fmtRatio(c.ConversionMacro), c.DiscoveredAndProbed, c.Discovered)

	b.WriteString("### Per scenario\n\n")
	b.WriteString("| Scenario | Expected | Discovery Recall | Probe Recall | Conversion | Missing |\n")
	b.WriteString("|---|---|---|---|---|---|\n")
	for _, sm := range m.ScenarioResults {
		if sm.EndpointScore == nil {
			continue
		}
		e := sm.EndpointScore
		missing := "-"
		if len(e.Missing) > 0 {
			missing = strings.Join(e.Missing, ", ")
		}
		fmt.Fprintf(b, "| %s | %d | %s (%d/%d) | %s (%d/%d) | %s (%d/%d) | %s |\n",
			sm.ID, e.Expected,
			fmtRatio(e.DiscoveryRecall), e.Discovered, e.Expected,
			fmtRatio(e.ProbeRecall), e.Probed, e.Expected,
			fmtRatio(e.Conversion), e.DiscoveredAndProbed, e.Discovered,
			missing)
	}
	b.WriteString("\n")
}

// fmtRatio renders a possibly-undefined ratio. nil means the denominator was zero, which
// MUST read as N/A: printing 0.0000 would look like "nothing was found" and 1.0000 would
// look like "everything was found".
func fmtRatio(v *float64) string {
	if v == nil {
		return "N/A"
	}
	return fmt.Sprintf("%.4f", *v)
}

// renderCandidateAndStrategy writes the §5.2 candidate block and the §5.5 behaviour block.
//
// Both print their COUNTS beside every ratio. A strategy percentage without the counts that
// produced it is exactly the kind of unreproducible number T6-03 removed from the endpoint
// metrics.
func renderCandidateAndStrategy(b *strings.Builder, m Metrics) {
	b.WriteString("### Candidate targets\n\n")
	if c := m.CandidateRates; c != nil {
		b.WriteString("| Metric | Value | Counts |\n|---|---|---|\n")
		fmt.Fprintf(b, "| Candidate Resolution Rate | %s | (%d probed + %d skipped) / %d |\n",
			fmtRatio(c.ResolutionRate), c.Probed, c.Skipped, c.Total)
		fmt.Fprintf(b, "| Candidate Unresolved Rate | %s | %d / %d |\n",
			fmtRatio(c.UnresolvedRate), c.Unresolved, c.Total)
		fmt.Fprintf(b, "| Candidate Skip Rate | %s | %d / %d |\n\n",
			fmtRatio(c.SkipRate), c.Skipped, c.Total)
		if c.FromJournal {
			b.WriteString("> Counts come from the harness's own `candidate.state` records.\n\n")
		} else {
			b.WriteString("> **Counts partly INFERRED from probed URLs**: this round has runs without " +
				"`candidate.state` records, so skipped and unresolved are lower bounds.\n\n")
		}
	} else {
		b.WriteString("_N/A_\n\n")
	}

	b.WriteString("### Autonomous strategy (observable behaviour only)\n\n")
	if s := m.StrategyMetrics; s != nil {
		b.WriteString("> Measures what the agent DID (candidate references, endpoint coverage, " +
			"responses to boundaries, evidence written). It does not score reasoning, and a " +
			"high rate means the agent changed course, not that it was right to.\n\n")
		b.WriteString("| Metric | Value | Counts |\n|---|---|---|\n")
		fmt.Fprintf(b, "| Self-directed probe rate | %s | %d of %d probes used a candidate reference |\n",
			fmtRatio(s.SelfDirectedProbeRate), s.ProbesViaCandidate, s.Probes)
		fmt.Fprintf(b, "| Non-root probe rate | %s | %d of %d executed probes hit a non-root endpoint |\n",
			fmtRatio(s.NonRootProbeRate), s.ProbesNonRoot, s.Probes)
		fmt.Fprintf(b, "| Adaptation rate | %s | %d changes after a boundary |\n",
			fmtRatio(s.AdaptationRate), s.StrategyChanges)
		fmt.Fprintf(b, "| Reasoned terminal rate | %s | %d of %d terminal candidates recorded a reason |\n",
			fmtRatio(s.ReasonedSkipRate), s.CandidateWithReason, s.CandidateTerminal)
		fmt.Fprintf(b, "| Repeat probe rate | %s | %d repeated probes of %d |\n",
			fmtRatio(s.RepeatProbeRate), s.RepeatedProbes, s.Probes)
		b.WriteString("\n")
		fmt.Fprintf(b, "- Runs with discovery: %d / %d\n", s.RunsWithDiscovery, s.Runs)
		fmt.Fprintf(b, "- Runs with a self-directed probe: %d / %d\n", s.RunsWithSelfProbe, s.Runs)
		fmt.Fprintf(b, "- Blocked responses observed: %d\n", s.BlockedResponses)
		fmt.Fprintf(b, "- Evidence rows recorded: %d\n", s.EvidenceRecorded)
		fmt.Fprintf(b, "- Calls with no target: %d\n\n", s.UntargetedCalls)
	} else {
		b.WriteString("_N/A_\n\n")
	}
}
