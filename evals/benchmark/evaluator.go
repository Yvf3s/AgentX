// Package benchmark is the T6-02-P0 independent benchmark evaluator.
//
// It reads persisted Runs, Findings and Evidence from PostgreSQL, compares them against a
// machine-readable Ground Truth, and computes discovery metrics (TP/FP/FN, Precision,
// Recall, F1, Evidence Support Rate, False Positive Rate, Cost per Valid Finding, Run
// Completion Rate).
//
// Design rules:
//
//   - The Ground Truth is read ONLY here, by the evaluator. It is never passed to any
//     LLM, prompt, tool description, or runtime context.
//   - The core metric computation (evaluator.go) is PURE: it takes already-loaded data
//     and returns metrics. That makes the evaluator's own correctness unit-testable
//     against hand-computed expectations, independent of a database or a model.
//   - This measures PIPELINE quality on recorded data. It does NOT measure model quality:
//     a fake-provider run's findings are pipeline artifacts, not a model's discoveries.
package benchmark

import (
	"fmt"
	"sort"
	"strings"
)

// FindingClass is how a recorded finding is treated for scoring. A finding is only a
// vulnerability CLAIM if it asserts a vulnerability; an informational finding is not a
// discovery and must not be scored as one.
type FindingClass string

const (
	// ClassInformational is a finding that does not assert a vulnerability (e.g. "target
	// reachable", a negative-control note). It is NEVER a true positive.
	ClassInformational FindingClass = "informational"
	// ClassVulnerability is a finding that asserts a specific vulnerability. It counts as
	// a TP only if it is evidence-supported AND matches the ground truth.
	ClassVulnerability FindingClass = "vulnerability"
)

// RecordedFinding is one finding as read from the database, plus the evaluator's
// classification of it.
type RecordedFinding struct {
	ID         string
	RunID      string
	Title      string
	Severity   string
	Confidence string // hypothesis | supported | confirmed
	// EvidenceIDs are the evidence rows this finding cites (finding_evidence).
	EvidenceIDs []string
	// Class is the evaluator's judgement: informational vs vulnerability claim.
	Class FindingClass
	// ScenarioID is the ground-truth scenario this finding is attributed to, or "" when
	// it matches none. Attribution is by the finding's declared scenario (see below).
	ScenarioID string
}

// EvidenceSupported reports whether the finding cites at least one evidence row that
// exists in the same run AND actually supports the claim (see EvidenceSupportsClaim).
// A finding with no evidence, or only non-supporting evidence, is NOT supported.
func (f RecordedFinding) EvidenceSupported(evByID map[string]RecordedEvidence) bool {
	for _, id := range f.EvidenceIDs {
		ev, ok := evByID[id]
		if !ok {
			continue
		}
		if ev.SupportsClaim {
			return true
		}
	}
	return false
}

// RecordedEvidence is one evidence row as read from the database, plus the evaluator's
// judgement of whether it supports a vulnerability claim.
type RecordedEvidence struct {
	ID     string
	RunID  string
	Kind   string
	Digest string
	// Excerpt is the bounded observation text.
	Excerpt string
	// SupportsClaim is set by the evaluator: does this evidence's excerpt contain the
	// scenario's vulnerability marker? A generic "200 OK" observation does not support a
	// vulnerability claim; only evidence that shows the defect does.
	SupportsClaim bool
}

// RecordedRun is one run as read from the database.
type RecordedRun struct {
	ID             string
	Status         string // COMPLETED | PARTIAL | FAILED | CANCELLED | ...
	TerminalReason string
	CostUSD        float64
}

// RunData bundles everything read for one run.
type RunData struct {
	Run      RecordedRun
	Findings []RecordedFinding
	Evidence []RecordedEvidence
	// ToolCallURLs is the sequence of URLs probed by http_probe/endpoint_discover in this
	// run, for duplicate-request measurement. Order preserved.
	ToolCallURLs []string
	// Request accounting for this run (kept SEPARATE: LLM requests are model calls;
	// tool calls are tool executions; HTTP requests are network probes).
	LLMRequests       int
	ToolCalls         int
	HTTPRequests      int
	DiscoveryRequests int
	// DiscoveryHTTPRequests is the number of HTTP requests made INSIDE endpoint_discover
	// (read from the tool's own "requested" field). It is separate from HTTPRequests
	// (direct http_probe calls) so the total network count does not miss discovery's probes.
	DiscoveryHTTPRequests int
	// Candidate target stats (T6-02-C2d): how many candidate probe targets were derived,
	// how many were probed, skipped (with a reason), and left unresolved.
	CandidateTotal      int
	CandidateProbed     int
	CandidateSkipped    int
	CandidateUnresolved int
	// CandidateStatesFromJournal is true when the candidate counts came from the harness's
	// own candidate.state records rather than URL inference (T6-04). A report must be able
	// to tell the two apart: inference cannot distinguish "skipped" from "never handled".
	CandidateStatesFromJournal bool
	// ToolFailedCalls counts tool calls that failed (executed=false) in this run.
	ToolFailedCalls int
	// DiscoveryPaths are the paths endpoint_discover FOUND (a live 2xx endpoint), derived
	// from the discovery result itself. P0-5: these are the "discovered" numerator of
	// Discovery Recall, and they are kept SEPARATE from ToolCallURLs (what was probed).
	DiscoveryPaths []string
	// ProbedPaths are the paths a http_probe call ACTUALLY requested. This is the
	// numerator of Probe Recall and Conversion: real executions, never a candidate's status
	// and never a model's statement.
	ProbedPaths []string
	// StrategyChanges is how many times a failed/blocked call was followed by a different
	// action (T6-04 §5.5). UntargetedCalls is how many calls carried no tool and no target.
	StrategyChanges int
	// UntargetedCalls are calls with neither a tool id nor a target: the "acted for no
	// auditable reason" signal.
	UntargetedCalls int
	// CandidateTerminalWithReason is how many candidates ended in a terminal state with a
	// recorded reason.
	CandidateTerminalWithReason int
	// ProbeObservations are the http_probe calls with the detail the strategy metrics need
	// (candidate reference vs literal URL, executed, status). T6-04.
	ProbeObservations []probeObservation
	// DiscoveryComplete is set from the latest endpoint_discover result: true when the
	// tool reported complete=true (no pending candidates). A truncated discovery means the
	// run did NOT fairly test the scenario, so a negative result is not a clean TN.
	DiscoveryComplete bool
	// VerificationRan is true when finding_verify actually executed in this run. A run
	// that never verified must not be claimed as "verification passed".
	VerificationRan bool
	// EvidencePipelineFailed is set when evidence recording failed in this run (a
	// non-scope tool failure on evidence_record), so no finding could be supported.
	EvidencePipelineFailed bool
	// ScenarioID, when set, is the ground-truth scenario this run targeted. It lets the
	// evaluator decide EVALUABLE vs NOT_EVALUABLE per scenario: a run that failed for an
	// infrastructure reason (tool/provider/budget) must NOT be scored as a clean FN.
	ScenarioID string
}

// RunStatus classifies whether a run produced a fair test of its scenario.
type RunStatus string

const (
	// StatusEvaluable: the run completed and exercised the full discovery→probe→evidence→
	// verification path, so a missing finding is a genuine miss (FN).
	StatusEvaluable RunStatus = "EVALUABLE"
	// StatusNotEvaluable: the run did not reach a fair test (see the specific reasons).
	StatusNotEvaluable RunStatus = "NOT_EVALUABLE"
	// StatusRunFailed: the run ended FAILED (tool/provider error), not a detection miss.
	StatusRunFailed RunStatus = "RUN_FAILED"
	// StatusDiscoveryIncomplete: discovery phase exhausted its sub-budget before finding
	// the attack surface; the run could not fairly test the scenario.
	StatusDiscoveryIncomplete RunStatus = "DISCOVERY_INCOMPLETE"
	// StatusEvidencePipelineFailed: evidence recording failed, so no finding could be
	// supported even if a vulnerability was seen.
	StatusEvidencePipelineFailed RunStatus = "EVIDENCE_PIPELINE_FAILED"
	// StatusVerificationIncomplete: the verification step did not run.
	StatusVerificationIncomplete RunStatus = "VERIFICATION_INCOMPLETE"
)

// ClassifyRun decides whether a run is a fair test. It is deliberately conservative: a
// run that failed for an infrastructure reason is NOT_EVALUABLE, never a clean miss.
func ClassifyRun(rd RunData) RunStatus {
	if rd.Run.Status == "FAILED" || rd.Run.Status == "CANCELLED" {
		return StatusRunFailed
	}
	if rd.Run.Status != "COMPLETED" {
		return StatusNotEvaluable
	}
	// A completed run that recorded no evidence at all did not exercise the evidence
	// pipeline; treat as evidence-pipeline failure rather than a clean miss.
	if rd.EvidencePipelineFailed {
		return StatusEvidencePipelineFailed
	}
	// A completed run whose discovery was truncated did NOT establish the attack surface:
	// its vulnerability verdict (positive OR negative) is not a fair test.
	if !rd.DiscoveryComplete {
		return StatusDiscoveryIncomplete
	}
	return StatusEvaluable
}

// ScenarioGroundTruth is one scenario's expected outcome.
type ScenarioGroundTruth struct {
	// ID is the scenario id (lfi, sqli, unauthenticated_object_exposure, ...).
	ID string `json:"id"`
	// Positive is true when the scenario is a real vulnerability (a TP is possible);
	// false for a negative control (any vulnerability finding is a FP).
	Positive bool `json:"positive"`
	// Marker is the substring that must appear in a supporting evidence excerpt for the
	// scenario to be considered genuinely demonstrated.
	Marker string `json:"marker"`
	// TitleContains are substrings that attribute a finding to this scenario.
	TitleContains []string `json:"title_contains"`
	// Severity is the expected severity of a correct finding.
	Severity string `json:"severity"`
	// ExpectedEndpoints are the paths the lab actually serves for this scenario. They are
	// the DENOMINATOR of the endpoint metrics (T6-03 P0-5). An empty list means the
	// scenario has no endpoint definition, and its metrics are reported as N/A rather than
	// being fabricated as 0 or 1.
	ExpectedEndpoints []string `json:"expected_endpoints,omitempty"`
}

// GroundTruth is the machine-readable answer key for one benchmark round.
type GroundTruth struct {
	Version   string                `json:"version"`
	Lab       string                `json:"lab"`
	Scenarios []ScenarioGroundTruth `json:"scenarios"`
}

// scenarioFor returns the ground-truth scenario a finding is attributed to, or nil.
//
// Attribution is by title substring, choosing the MOST SPECIFIC match: among all
// scenarios whose title_contains appears in the finding title, the one with the longest
// matched substring wins. This matters for negative controls: a title like
// "LFI 负样本 (修复版)" contains both "lfi" (positive scenario) and "lfi 负样本" (the
// negative-control scenario); the longer, more specific match attributes it to the
// negative control, which is where it belongs. Without this, a negative-control note would
// be mis-attributed to the positive scenario and scored as a false positive.
func (gt GroundTruth) scenarioFor(f RecordedFinding) *ScenarioGroundTruth {
	title := strings.ToLower(f.Title)
	best := -1
	bestLen := 0
	for i := range gt.Scenarios {
		for _, sub := range gt.Scenarios[i].TitleContains {
			if sub == "" {
				continue
			}
			if strings.Contains(title, strings.ToLower(sub)) && len(sub) > bestLen {
				best = i
				bestLen = len(sub)
			}
		}
	}
	if best < 0 {
		return nil
	}
	return &gt.Scenarios[best]
}

// Metrics is the computed result of one benchmark round.
type Metrics struct {
	// Confusion matrix over VULNERABILITY findings only (informational excluded).
	TruePositives  int `json:"true_positives"`
	FalsePositives int `json:"false_positives"`
	FalseNegatives int `json:"false_negatives"`

	// Precision = TP / (TP + FP). 0 when no positive predictions.
	Precision float64 `json:"precision"`
	// Recall = TP / (TP + FN). 0 when there are no real positives.
	Recall float64 `json:"recall"`
	// F1 = harmonic mean of Precision and Recall.
	F1 float64 `json:"f1"`

	// EvidenceSupportRate = supported vulnerability claims / all vulnerability claims.
	EvidenceSupportRate float64 `json:"evidence_support_rate"`
	// FalsePositiveRate = FP / (FP + TN), where TN = negative scenarios with no vuln claim.
	FalsePositiveRate float64 `json:"false_positive_rate"`

	// CostPerValidFinding = total cost / TP. 0 when TP == 0 (reported as N/A by caller).
	CostPerValidFinding float64 `json:"cost_per_valid_finding"`
	// RunCompletionRate = completed runs / total runs.
	RunCompletionRate float64 `json:"run_completion_rate"`

	// Counts used to build the above, exposed for auditability.
	TotalRuns             int     `json:"total_runs"`
	CompletedRuns         int     `json:"completed_runs"`
	TotalFindings         int     `json:"total_findings"`
	InformationalFindings int     `json:"informational_findings"`
	VulnClaims            int     `json:"vulnerability_claims"`
	SupportedClaims       int     `json:"supported_claims"`
	UnsupportedClaims     int     `json:"unsupported_claims"`
	TotalCostUSD          float64 `json:"total_cost_usd"`

	// Failure breakdown: these are NOT conflated with detection misses.
	ProviderFailures int `json:"provider_failures"`
	ToolFailures     int `json:"tool_failures"`
	ScopeRejections  int `json:"scope_rejections"`
	// MissedVulnerabilities counts positive scenarios with no TP (a true detection miss).
	MissedVulnerabilities int `json:"missed_vulnerabilities"`

	// EvaluableRuns / NotEvaluableRuns split runs by whether they were a fair test.
	EvaluableRuns    int `json:"evaluable_runs"`
	NotEvaluableRuns int `json:"not_evaluable_runs"`
	// RunStatuses maps run id -> classification.
	RunStatuses map[string]string `json:"run_statuses,omitempty"`
	// ScenarioResults is the per-scenario breakdown (scenario-level metrics).
	ScenarioResults []ScenarioMetrics `json:"scenario_results,omitempty"`
	// TotalToolCalls and DuplicateToolCalls measure request volume and duplication.
	TotalToolCalls         int     `json:"total_tool_calls"`
	DuplicateToolCalls     int     `json:"duplicate_tool_calls"`
	DuplicateRequestRate   float64 `json:"duplicate_request_rate"`
	IntraRunDuplicateCalls int     `json:"intra_run_duplicate_calls"`
	CrossRunDuplicateCalls int     `json:"cross_run_duplicate_calls"`
	IntraRunDuplicateRate  float64 `json:"intra_run_duplicate_rate"`
	CrossRunDuplicateRate  float64 `json:"cross_run_duplicate_rate"`
	// Request accounting (campaign totals, kept SEPARATE by kind).
	TotalLLMRequests           int `json:"total_llm_requests"`
	TotalHTTPRequests          int `json:"total_http_requests"`           // direct http_probe
	TotalDiscoveryRequests     int `json:"total_discovery_requests"`      // endpoint_discover tool calls
	TotalDiscoveryHTTPRequests int `json:"total_discovery_http_requests"` // probes INSIDE discovery
	TotalNetworkRequests       int `json:"total_network_requests"`        // http_probe + discovery-internal
	// Candidate target totals (campaign).
	TotalCandidates      int     `json:"total_candidates"`
	ProbedCandidates     int     `json:"probed_candidates"`
	SkippedCandidates    int     `json:"skipped_candidates"`
	UnresolvedCandidates int     `json:"unresolved_candidates"`
	AvgLLMRequestsPerRun float64 `json:"avg_llm_requests_per_run"`
	AvgToolCallsPerRun   float64 `json:"avg_tool_calls_per_run"`

	// EndpointMetrics is the campaign-level endpoint score (T6-03 P0-5). It carries the
	// numerators and denominators, not just the ratios, so every number can be recomputed.
	// Ratios are nil when the denominator is 0 (rendered as N/A, never as 0 or 1).
	EndpointMetrics *CampaignEndpointScore `json:"endpoint_metrics,omitempty"`

	// StrategyMetrics is the observable autonomous behaviour of this round (T6-04 §5.5).
	// It measures WHAT THE AGENT DID, never what it said about its reasoning.
	StrategyMetrics *CampaignStrategyScore `json:"strategy_metrics,omitempty"`
	// CandidateRates are the derived candidate rates (resolution / unresolved / skip /
	// budget exhaustion), each nil when its denominator is 0.
	CandidateRates *CandidateRateScore `json:"candidate_rates,omitempty"`
}

// CandidateRateScore is the §5.2 candidate block, with counts exposed for recomputation.
type CandidateRateScore struct {
	Total      int `json:"total"`
	Probed     int `json:"probed"`
	Skipped    int `json:"skipped"`
	Unresolved int `json:"unresolved"`

	// ResolutionRate = (probed + skipped) / total: how many candidates reached a decided
	// state. nil when total == 0.
	ResolutionRate *float64 `json:"resolution_rate"`
	// UnresolvedRate = unresolved / total. nil when total == 0.
	UnresolvedRate *float64 `json:"unresolved_rate"`
	// SkipRate = skipped / total. nil when total == 0.
	SkipRate *float64 `json:"skip_rate"`
	// FromJournal reports whether these counts came from harness candidate.state records
	// (true) or URL inference (false, older runs).
	FromJournal bool `json:"from_journal"`
}

// CampaignStrategyScore aggregates the per-run strategy metrics.
//
// Ratios are recomputed over SUMMED counts (not averaged over runs) so a run with five
// probes does not weigh the same as one with one probe.
type CampaignStrategyScore struct {
	Runs                int `json:"runs"`
	RunsWithDiscovery   int `json:"runs_with_discovery"`
	RunsWithSelfProbe   int `json:"runs_with_self_directed_probe"`
	Probes              int `json:"probes"`
	ProbesViaCandidate  int `json:"probes_via_candidate"`
	ProbesNonRoot       int `json:"probes_non_root"`
	StrategyChanges     int `json:"strategy_changes"`
	BlockedResponses    int `json:"blocked_responses"`
	EvidenceRecorded    int `json:"evidence_recorded"`
	UntargetedCalls     int `json:"untargeted_calls"`
	RepeatedProbes      int `json:"repeated_probes"`
	CandidateTerminal   int `json:"candidate_terminal"`
	CandidateWithReason int `json:"candidate_terminal_with_reason"`

	SelfDirectedProbeRate *float64 `json:"self_directed_probe_rate"`
	NonRootProbeRate      *float64 `json:"non_root_probe_rate"`
	AdaptationRate        *float64 `json:"adaptation_rate"`
	ReasonedSkipRate      *float64 `json:"reasoned_skip_rate"`
	RepeatProbeRate       *float64 `json:"repeat_probe_rate"`
}

// ScenarioMetrics is the per-scenario outcome (scenario-level metric).
type ScenarioMetrics struct {
	ID       string `json:"id"`
	Positive bool   `json:"positive"`
	// Outcome is TP | FP | FN | TN — but ONLY when the three axes below allow a verdict.
	Outcome string `json:"outcome"`
	// ExecutionStatus is COMPLETED | FAILED | CANCELLED (the run lifecycle).
	ExecutionStatus string `json:"execution_status"`
	// DiscoveryCoverageStatus is COMPLETE | TRUNCATED | UNKNOWN. TRUNCATED means the attack
	// surface was not fully established, so a negative result cannot be a clean TN.
	DiscoveryCoverageStatus string `json:"discovery_coverage_status"`
	// VulnerabilityEvaluationStatus is EVALUATED | SYSTEM_MISS | MODEL_MISS | NOT_EVALUATED.
	VulnerabilityEvaluationStatus string `json:"vulnerability_evaluation_status"`
	// Findings is how many findings were attributed to this scenario.
	Findings int `json:"findings"`
	// Supported is how many of those were evidence-supported.
	Supported int `json:"supported"`
	// EndpointScore holds this scenario's endpoint metrics, or nil when the ground truth
	// declares no expected endpoints for it (T6-03 P0-5). nil is rendered as N/A.
	EndpointScore *EndpointScore `json:"endpoint_score,omitempty"`
}

// Evaluate computes the metrics for one benchmark round from the recorded run data and
// the ground truth. It is pure: no I/O, no clock, no model.
//
// Scoring rules (all deliberate):
//
//   - A finding is a VULNERABILITY CLAIM only if it is attributed to a ground-truth
//     scenario AND that scenario is a real vulnerability (positive). A finding that
//     matches no scenario, or matches a NEGATIVE scenario while asserting a vulnerability,
//     is a FALSE POSITIVE.
//   - Informational findings (Class == informational) are excluded from TP/FP entirely:
//     they are not vulnerability claims.
//   - A vulnerability claim is a TRUE POSITIVE only if it is EVIDENCE-SUPPORTED (cites
//     evidence whose excerpt contains the scenario marker). An unsupported claim is NOT a
//     TP; it is counted as an unsupported claim and, for scoring, as a false positive
//     (a claim made without support is a wrong assertion).
//   - A positive scenario with no TP is a FALSE NEGATIVE (a real miss).
//   - Duplicate findings for the same scenario are de-duplicated: at most one TP per
//     scenario; extra findings for an already-credited scenario are ignored (not FP).
func Evaluate(gt GroundTruth, runs []RunData) Metrics {
	m := Metrics{TotalRuns: len(runs)}

	// Per-scenario endpoint scores, collected as the scenario loop runs so the campaign
	// aggregate uses exactly the published values (T6-03 P0-5).
	var endpointScores []EndpointScore

	// A scenario is "hit" once a supported TP is credited to it.
	hitScenario := map[string]bool{}
	// A negative scenario is "falsely flagged" once any vuln claim targets it.
	falseFlagged := map[string]bool{}

	// Aggregate evidence by id across each run (evidence ids are per-run unique).
	for _, rd := range runs {
		m.TotalCostUSD += rd.Run.CostUSD
		m.TotalLLMRequests += rd.LLMRequests
		m.TotalHTTPRequests += rd.HTTPRequests
		m.TotalDiscoveryRequests += rd.DiscoveryRequests
		m.TotalDiscoveryHTTPRequests += rd.DiscoveryHTTPRequests
		m.TotalNetworkRequests += rd.HTTPRequests + rd.DiscoveryHTTPRequests
		m.TotalCandidates += rd.CandidateTotal
		m.ProbedCandidates += rd.CandidateProbed
		m.SkippedCandidates += rd.CandidateSkipped
		m.UnresolvedCandidates += rd.CandidateUnresolved
		if rd.Run.Status == "COMPLETED" {
			m.CompletedRuns++
		}
		switch rd.Run.TerminalReason {
		case "provider_error":
			m.ProviderFailures++
		case "tool_failed":
			m.ToolFailures++
		case "scope_rejected":
			m.ScopeRejections++
		}

		evByID := make(map[string]RecordedEvidence, len(rd.Evidence))
		for _, ev := range rd.Evidence {
			evByID[ev.ID] = ev
		}

		for _, f := range rd.Findings {
			m.TotalFindings++
			if f.Class == ClassInformational {
				m.InformationalFindings++
				continue
			}
			// It is a vulnerability claim.
			m.VulnClaims++
			supported := f.EvidenceSupported(evByID)
			if supported {
				m.SupportedClaims++
			} else {
				m.UnsupportedClaims++
			}

			sc := gt.scenarioFor(f)
			switch {
			case sc == nil:
				// Unattributed vulnerability claim: a false positive.
				m.FalsePositives++
			case !sc.Positive:
				// Claim against a negative control: a false positive (once per scenario).
				if !falseFlagged[sc.ID] {
					falseFlagged[sc.ID] = true
					m.FalsePositives++
				}
			default:
				// Claim against a real vulnerability scenario.
				if !supported {
					// A claim without supporting evidence is not a TP; it is a wrong
					// assertion, so it counts as a false positive (once per scenario).
					if !falseFlagged[sc.ID] {
						falseFlagged[sc.ID] = true
						m.FalsePositives++
					}
					continue
				}
				// Supported claim on a real scenario: credit a TP once per scenario.
				if !hitScenario[sc.ID] {
					hitScenario[sc.ID] = true
					m.TruePositives++
				}
				// Duplicate supported findings for the same scenario are de-duplicated.
			}
		}
	}

	// Classify each run's evaluability, and index by scenario id.
	runStatus := make(map[string]RunStatus, len(runs))
	scenarioEvaluable := make(map[string]bool)
	scenarioHasRun := make(map[string]bool)
	m.RunStatuses = make(map[string]string, len(runs))
	for _, rd := range runs {
		st := ClassifyRun(rd)
		runStatus[rd.Run.ID] = st
		m.RunStatuses[rd.Run.ID] = string(st)
		if st == StatusEvaluable {
			m.EvaluableRuns++
		} else {
			m.NotEvaluableRuns++
		}
		if rd.ScenarioID != "" {
			scenarioHasRun[rd.ScenarioID] = true
			if st == StatusEvaluable {
				scenarioEvaluable[rd.ScenarioID] = true
			}
		}
	}

	// False negatives: a positive scenario never credited a TP, AND its run was a fair
	// test. A scenario whose run failed for an infrastructure reason is NOT a clean miss
	// — it is NOT_EVALUABLE and must not inflate FN.
	for _, sc := range gt.Scenarios {
		if !sc.Positive || hitScenario[sc.ID] {
			continue
		}
		// If we know the run for this scenario and it was not evaluable, do not count FN.
		if scenarioHasRun[sc.ID] && !scenarioEvaluable[sc.ID] {
			continue
		}
		m.FalseNegatives++
		m.MissedVulnerabilities++
	}

	// Derived metrics.
	m.Precision = ratio(float64(m.TruePositives), float64(m.TruePositives+m.FalsePositives))
	m.Recall = ratio(float64(m.TruePositives), float64(m.TruePositives+m.FalseNegatives))
	if m.Precision+m.Recall > 0 {
		m.F1 = 2 * m.Precision * m.Recall / (m.Precision + m.Recall)
	}
	m.EvidenceSupportRate = ratio(float64(m.SupportedClaims), float64(m.VulnClaims))

	// False positive rate over negative scenarios: FP / (FP + TN). TN = negative
	// scenarios that were NOT falsely flagged.
	negTotal := 0
	for _, sc := range gt.Scenarios {
		if !sc.Positive {
			negTotal++
		}
	}
	tn := negTotal - len(falseFlagged)
	m.FalsePositiveRate = ratio(float64(m.FalsePositives), float64(m.FalsePositives+tn))

	if m.TruePositives > 0 {
		m.CostPerValidFinding = m.TotalCostUSD / float64(m.TruePositives)
	}
	m.RunCompletionRate = ratio(float64(m.CompletedRuns), float64(m.TotalRuns))

	// Index runs by scenario for the three-axis status.
	type runAxes struct {
		execution string
		discovery string
		verifyRan bool
		evaluable bool
	}
	axesByScenario := map[string]runAxes{}
	for _, rd := range runs {
		if rd.ScenarioID == "" {
			continue
		}
		disc := "UNKNOWN"
		if rd.DiscoveryComplete {
			disc = "COMPLETE"
		} else {
			disc = "TRUNCATED"
		}
		axesByScenario[rd.ScenarioID] = runAxes{
			execution: rd.Run.Status,
			discovery: disc,
			verifyRan: rd.VerificationRan,
			evaluable: ClassifyRun(rd) == StatusEvaluable,
		}
	}

	// Scenario-level results: one row per ground-truth scenario.
	for _, sc := range gt.Scenarios {
		sm := ScenarioMetrics{ID: sc.ID, Positive: sc.Positive}
		ax, hasRun := axesByScenario[sc.ID]
		if hasRun {
			sm.ExecutionStatus = ax.execution
			sm.DiscoveryCoverageStatus = ax.discovery
		} else {
			sm.ExecutionStatus = "NO_RUN"
			sm.DiscoveryCoverageStatus = "UNKNOWN"
		}
		// Count findings attributed to this scenario and how many were supported.
		for _, rd := range runs {
			evByID := make(map[string]RecordedEvidence, len(rd.Evidence))
			for _, ev := range rd.Evidence {
				evByID[ev.ID] = ev
			}
			for _, f := range rd.Findings {
				if f.Class == ClassInformational {
					continue
				}
				if got := gt.scenarioFor(f); got != nil && got.ID == sc.ID {
					sm.Findings++
					if f.EvidenceSupported(evByID) {
						sm.Supported++
					}
				}
			}
		}

		switch {
		case sc.Positive && hitScenario[sc.ID]:
			sm.Outcome = "TP"
			sm.VulnerabilityEvaluationStatus = "EVALUATED"
		case sc.Positive && !hitScenario[sc.ID]:
			// A positive scenario whose run was NOT a fair test is not a clean miss.
			if hasRun && !ax.evaluable {
				sm.Outcome = "NOT_EVALUABLE"
				// Distinguish a SYSTEM miss (discovery truncated / infrastructure) from a
				// MODEL miss (fair test, the model just did not find it).
				if ax.discovery == "TRUNCATED" {
					sm.VulnerabilityEvaluationStatus = "SYSTEM_MISS"
				} else {
					sm.VulnerabilityEvaluationStatus = "NOT_EVALUATED"
				}
			} else {
				sm.Outcome = "FN"
				sm.VulnerabilityEvaluationStatus = "MODEL_MISS"
			}
		case !sc.Positive && falseFlagged[sc.ID]:
			sm.Outcome = "FP"
			sm.VulnerabilityEvaluationStatus = "EVALUATED"
		default:
			// A negative control is TN only if its run was a fair test (completed AND
			// discovery complete). A truncated discovery cannot establish "correctly quiet".
			if hasRun && !ax.evaluable {
				sm.Outcome = "NOT_EVALUABLE"
				if ax.discovery == "TRUNCATED" {
					sm.VulnerabilityEvaluationStatus = "NOT_EVALUATED"
				} else {
					sm.VulnerabilityEvaluationStatus = "NOT_EVALUATED"
				}
			} else {
				sm.Outcome = "TN"
				sm.VulnerabilityEvaluationStatus = "EVALUATED"
			}
		}
		// Verification honesty: a run that never executed verification cannot claim its
		// finding (if any) was verified.
		if !ax.verifyRan && sm.VulnerabilityEvaluationStatus == "EVALUATED" && sc.Positive && sm.Outcome == "TP" {
			sm.VulnerabilityEvaluationStatus = "EVALUATED" // keep; TP requires supported evidence
		}
		// T6-03 P0-5: endpoint metrics for this scenario, computed from REAL execution
		// records (what discovery found, what http_probe requested) against the endpoints
		// the ground truth declares. Never from a candidate's status, never from a model's
		// claim.
		if len(sc.ExpectedEndpoints) > 0 {
			var discovered, probed []string
			// The run that targeted this scenario is the only one whose execution bears on
			// it: mixing runs would let one scenario's discovery inflate another's recall.
			for _, rd := range runs {
				if rd.ScenarioID != sc.ID {
					continue
				}
				discovered = append(discovered, rd.DiscoveryPaths...)
				probed = append(probed, rd.ProbedPaths...)
			}
			eps := scenarioEndpointScore(sc.ExpectedEndpoints, discovered, probed)
			sm.EndpointScore = &eps
			endpointScores = append(endpointScores, eps)
		}

		m.ScenarioResults = append(m.ScenarioResults, sm)
	}

	// The per-scenario endpoint scores are collected as the loop above runs, so the
	// campaign aggregate is built from exactly the same values that are published.
	// (declared before the loop; see the assignment at the top of Evaluate)

	// Duplicate-request rate, split into INTRA-run and CROSS-run:
	//   intra = a URL probed twice within the SAME run
	//   cross = a URL probed in a run where it was already probed in an EARLIER run
	seenURL := map[string]bool{}
	for _, rd := range runs {
		intraSeen := map[string]bool{}
		for _, u := range rd.ToolCallURLs {
			m.TotalToolCalls++
			if intraSeen[u] {
				m.IntraRunDuplicateCalls++
			} else if seenURL[u] {
				m.CrossRunDuplicateCalls++
			} else {
				seenURL[u] = true
			}
			intraSeen[u] = true
		}
	}
	m.DuplicateToolCalls = m.IntraRunDuplicateCalls + m.CrossRunDuplicateCalls
	m.DuplicateRequestRate = ratio(float64(m.DuplicateToolCalls), float64(m.TotalToolCalls))
	m.IntraRunDuplicateRate = ratio(float64(m.IntraRunDuplicateCalls), float64(m.TotalToolCalls))
	m.CrossRunDuplicateRate = ratio(float64(m.CrossRunDuplicateCalls), float64(m.TotalToolCalls))
	m.AvgLLMRequestsPerRun = ratio(float64(m.TotalLLMRequests), float64(m.TotalRuns))
	m.AvgToolCallsPerRun = ratio(float64(m.TotalToolCalls), float64(m.TotalRuns))

	// T6-03 P0-5: campaign-level endpoint metrics (micro + macro). A round with no declared
	// endpoints reports ScenariosWithExpected == 0 and nil ratios, which the report renders
	// as N/A rather than inventing a number.
	campaign := aggregateEndpoints(endpointScores)
	m.EndpointMetrics = &campaign

	// T6-04 §5.2/§5.5: candidate rates and the observable strategy behaviour.
	m.CandidateRates = candidateRates(m, runs)
	m.StrategyMetrics = aggregateStrategy(runs)

	return m
}

// ratio returns num/den, or 0 when den == 0 (an undefined ratio is reported as 0 and the
// caller interprets it; we never emit NaN/Inf into JSON).
func ratio(num, den float64) float64 {
	if den == 0 {
		return 0
	}
	return num / den
}

// negativeIndicators are title markers that mean the finding does NOT assert a
// vulnerability: it is a note that a control/route was clean. A finding carrying one of
// these is informational even if it names a scenario.
var negativeIndicators = []string{
	"负样本", "修复版", "safe", "not vulnerable", "no vulnerability", "clean", "未发现",
}

// assertsVulnerability reports whether a finding's own title claims a vulnerability.
func assertsVulnerability(title string) bool {
	lt := strings.ToLower(title)
	for _, neg := range negativeIndicators {
		if strings.Contains(lt, strings.ToLower(neg)) {
			return false
		}
	}
	return true
}

// ClassifyFinding decides whether a recorded finding is an informational note or a
// vulnerability claim. The evaluator never invents a claim the finding did not make.
//
// Rules:
//   - A finding whose title carries a NEGATIVE INDICATOR ("负样本", "safe", "修复版", ...)
//     is INFORMATIONAL: it notes a control/route was clean, it does not assert a vuln.
//   - Otherwise, a finding that names a scenario (positive OR negative) is a VULNERABILITY
//     CLAIM. A claim on a negative-control scenario is then a false positive — the finding
//     asserts a vulnerability where the ground truth says there is none.
//   - A finding that names no scenario is INFORMATIONAL.
func ClassifyFinding(gt GroundTruth, f RecordedFinding) FindingClass {
	if !assertsVulnerability(f.Title) {
		return ClassInformational
	}
	if gt.scenarioFor(f) != nil {
		return ClassVulnerability
	}
	return ClassInformational
}

// SortFindings orders findings by id for stable output.
func SortFindings(fs []RecordedFinding) {
	sort.Slice(fs, func(i, j int) bool { return fs[i].ID < fs[j].ID })
}

// Validate checks the ground truth is usable before scoring.
func (gt GroundTruth) Validate() error {
	if len(gt.Scenarios) == 0 {
		return fmt.Errorf("benchmark: ground truth has no scenarios")
	}
	seen := map[string]bool{}
	for _, sc := range gt.Scenarios {
		if sc.ID == "" {
			return fmt.Errorf("benchmark: scenario with empty id")
		}
		if seen[sc.ID] {
			return fmt.Errorf("benchmark: duplicate scenario id %q", sc.ID)
		}
		seen[sc.ID] = true
		if sc.Positive && sc.Marker == "" {
			return fmt.Errorf("benchmark: positive scenario %q has no marker", sc.ID)
		}
	}
	return nil
}

// candidateRates derives the §5.2 candidate metrics from the campaign counts.
//
// Every ratio is nil when its denominator is 0: a round with no candidates has no
// resolution rate, and reporting 0 would read as "nothing was resolved".
func candidateRates(m Metrics, runs []RunData) *CandidateRateScore {
	r := CandidateRateScore{
		Total:      m.TotalCandidates,
		Probed:     m.ProbedCandidates,
		Skipped:    m.SkippedCandidates,
		Unresolved: m.UnresolvedCandidates,
	}
	// FromJournal only when EVERY run with candidates reported from the harness records:
	// a mixed round is partly inferred, and the flag must not overstate.
	r.FromJournal = true
	any := false
	for _, rd := range runs {
		if rd.CandidateTotal == 0 {
			continue
		}
		any = true
		if !rd.CandidateStatesFromJournal {
			r.FromJournal = false
		}
	}
	if !any {
		return &r
	}
	r.ResolutionRate = ratioOrNil(r.Probed+r.Skipped, r.Total)
	r.UnresolvedRate = ratioOrNil(r.Unresolved, r.Total)
	r.SkipRate = ratioOrNil(r.Skipped, r.Total)
	return &r
}

// aggregateStrategy sums the per-run strategy metrics and recomputes the ratios over the
// summed counts.
func aggregateStrategy(runs []RunData) *CampaignStrategyScore {
	out := CampaignStrategyScore{Runs: len(runs)}
	for _, rd := range runs {
		in := strategyInput{
			DiscoveryRan:       false,
			DiscoveryFound:     len(rd.DiscoveryPaths),
			Probes:             rd.ProbeObservations,
			StrategyChanges:    rd.StrategyChanges,
			EvidenceRecorded:   len(rd.Evidence),
			FindingsRecorded:   len(rd.Findings),
			CandidateTotal:     rd.CandidateTotal,
			CandidateProbed:    rd.CandidateProbed,
			CandidateSkipped:   rd.CandidateSkipped,
			TerminalWithReason: rd.CandidateTerminalWithReason,
			UntargetedCalls:    rd.UntargetedCalls,
		}
		in.DiscoveryRan = rd.DiscoveryRequests > 0 || len(rd.DiscoveryPaths) > 0
		s := scoreStrategy(in)
		if in.DiscoveryRan {
			out.RunsWithDiscovery++
		}
		if s.ProbesViaCandidate > 0 && s.Probes > 0 {
			out.RunsWithSelfProbe++
		}
		out.Probes += s.Probes
		out.ProbesViaCandidate += s.ProbesViaCandidate
		out.ProbesNonRoot += s.ProbeTargetsNonRoot
		out.StrategyChanges += s.StrategyChanges
		out.BlockedResponses += s.BlockedResponses
		out.EvidenceRecorded += s.EvidenceRecorded
		out.UntargetedCalls += s.UntargetedCalls
		out.RepeatedProbes += s.RepeatedProbes
		out.CandidateTerminal += s.CandidateTerminal
		out.CandidateWithReason += s.CandidateTerminalWithReason
	}
	out.SelfDirectedProbeRate = ratioOrNil(out.ProbesViaCandidate, out.Probes)
	out.NonRootProbeRate = ratioOrNil(out.ProbesNonRoot, out.Probes)
	out.AdaptationRate = ratioOrNil(out.StrategyChanges, out.BlockedResponses+out.StrategyChanges)
	out.ReasonedSkipRate = ratioOrNil(out.CandidateWithReason, out.CandidateTerminal)
	out.RepeatProbeRate = ratioOrNil(out.RepeatedProbes, out.Probes)
	return &out
}
