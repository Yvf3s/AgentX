package benchmark

// Autonomous-strategy metrics (T6-04 §5.5).
//
// # Why behaviour, not narration
//
// The question this round asks is "can the agent choose its own path?", and the only honest
// evidence for that is what it DID: which candidates it looked at, which endpoints it
// probed, whether a failed call was followed by a different attempt, whether evidence
// changed the next action. A model's own summary of its reasoning is exactly the kind of
// self-report this project refuses to score.
//
// # What is measurable from the journal
//
//   - discovery ran and produced endpoints (real tool result);
//   - a probe targeted a DISCOVERED endpoint rather than only the root;
//   - the probe used a candidate reference (target_id) rather than a literal URL the Planner
//     wrote, or a literal URL the Worker wrote itself;
//   - a blocked/failed probe was followed by a DIFFERENT next action (strategy adaptation);
//   - candidates reached a terminal state, with a reason (someone decided);
//   - evidence was recorded against a real call id;
//   - no tool call was made without a target, and none was repeated pointlessly.
//
// # What is deliberately NOT claimed
//
// There is no "reasoning score". A high adaptation rate means the agent changed course, not
// that it was right to. The report must say which it is.

import (
	"strings"
)

// StrategyMetrics is the observable behaviour of one run's agent.
type StrategyMetrics struct {
	// DiscoveryRan / DiscoveryFound count the real discovery execution and its yield.
	DiscoveryRan   bool `json:"discovery_ran"`
	DiscoveryFound int  `json:"discovery_found"`

	// Probes is how many http_probe calls executed.
	Probes int `json:"probes"`
	// ProbeTargetsNonRoot is how many probes hit a non-root endpoint.
	ProbeTargetsNonRoot int `json:"probe_targets_non_root"`
	// ProbesViaCandidate is how many probes referenced a candidate (target_id) instead of a
	// literal URL. This is the direct measure of "the Worker chose a discovered target".
	ProbesViaCandidate int `json:"probes_via_candidate"`
	// ProbesViaLiteralURL is how many probes supplied their own absolute URL.
	ProbesViaLiteralURL int `json:"probes_via_literal_url"`

	// StrategyChanges is how many times a FAILED or BLOCKED tool call was followed by a
	// different tool or a different target. It measures adaptation, not success.
	StrategyChanges int `json:"strategy_changes"`
	// BlockedResponses is how many probes came back 4xx (a boundary the agent must notice).
	BlockedResponses int `json:"blocked_responses"`

	// EvidenceRecorded is how many evidence rows carry a real call id.
	EvidenceRecorded int `json:"evidence_recorded"`
	// FindingsRecorded / FindingsSupportedByEvidence as the ledger knows them.
	FindingsRecorded int `json:"findings_recorded"`

	// CandidateTerminal is how many candidates reached a terminal state, and
	// CandidateTerminalWithReason how many of those recorded a reason.
	CandidateTerminal           int `json:"candidate_terminal"`
	CandidateTerminalWithReason int `json:"candidate_terminal_with_reason"`

	// UntargetedCalls is how many tool calls had neither a target nor a run scope: the
	// "calling something for no reason" signal.
	UntargetedCalls int `json:"untargeted_calls"`
	// RepeatedProbes is how many probes repeated a URL already probed in this run.
	RepeatedProbes int `json:"repeated_probes"`
}

// StrategyScore is the run's strategy metrics plus their ratios.
//
// Every ratio is nil (N/A) when its denominator is 0. Reporting 0 would read as "it never
// did this", which is a different claim from "there was no occasion to".
type StrategyScore struct {
	StrategyMetrics
	// SelfDirectedProbeRate = probes via candidate / probes.
	SelfDirectedProbeRate *float64 `json:"self_directed_probe_rate"`
	// NonRootProbeRate = non-root probes / probes.
	NonRootProbeRate *float64 `json:"non_root_probe_rate"`
	// AdaptationRate = strategy changes / (failed or blocked tool calls).
	AdaptationRate *float64 `json:"adaptation_rate"`
	// ReasonedSkipRate = terminal candidates with a reason / terminal candidates.
	ReasonedSkipRate *float64 `json:"reasoned_skip_rate"`
	// RepeatProbeRate = repeated probes / probes.
	RepeatProbeRate *float64 `json:"repeat_probe_rate"`
}

// probeObservation is one http_probe call as the journal recorded it.
type probeObservation struct {
	URL string
	// ViaCandidate is true when the call named a target_id.
	ViaCandidate bool
	// Executed is true when the call was allowed and ran.
	Executed bool
	// Status is the HTTP status the target returned (0 when unknown).
	Status int
}

// strategyInput is everything the scorer needs, already assembled from real records.
type strategyInput struct {
	DiscoveryRan     bool
	DiscoveryFound   int
	Probes           []probeObservation
	StrategyChanges  int
	EvidenceRecorded int
	FindingsRecorded int
	CandidateTotal   int
	CandidateProbed  int
	CandidateSkipped int
	// TerminalWithReason counts candidates whose terminal state carried a reason.
	TerminalWithReason int
	UntargetedCalls    int
}

// scoreStrategy turns observations into the published metrics.
func scoreStrategy(in strategyInput) StrategyScore {
	m := StrategyMetrics{
		DiscoveryRan:                in.DiscoveryRan,
		DiscoveryFound:              in.DiscoveryFound,
		Probes:                      len(in.Probes),
		StrategyChanges:             in.StrategyChanges,
		EvidenceRecorded:            in.EvidenceRecorded,
		FindingsRecorded:            in.FindingsRecorded,
		CandidateTerminal:           in.CandidateProbed + in.CandidateSkipped,
		CandidateTerminalWithReason: in.TerminalWithReason,
		UntargetedCalls:             in.UntargetedCalls,
	}
	seenURL := map[string]bool{}
	for _, p := range in.Probes {
		if !p.Executed {
			continue
		}
		if p.ViaCandidate {
			m.ProbesViaCandidate++
		} else if strings.Contains(p.URL, "://") {
			m.ProbesViaLiteralURL++
		}
		// A probe of anything other than the bare root is exploration of the surface.
		if path := pathKey0(p.URL); path != "/" && path != "" {
			m.ProbeTargetsNonRoot++
		}
		if p.Status >= 400 && p.Status < 500 {
			m.BlockedResponses++
		}
		if path := pathKey0(p.URL); path != "" {
			if seenURL[path] {
				m.RepeatedProbes++
			}
			seenURL[path] = true
		}
	}

	s := StrategyScore{StrategyMetrics: m}
	s.SelfDirectedProbeRate = ratioOrNil(m.ProbesViaCandidate, m.Probes)
	s.NonRootProbeRate = ratioOrNil(m.ProbeTargetsNonRoot, m.Probes)
	s.AdaptationRate = ratioOrNil(m.StrategyChanges, m.BlockedResponses+m.StrategyChanges)
	s.ReasonedSkipRate = ratioOrNil(m.CandidateTerminalWithReason, m.CandidateTerminal)
	s.RepeatProbeRate = ratioOrNil(m.RepeatedProbes, m.Probes)
	return s
}

// pathKey0 reduces a request URL to a comparable path, reusing the evaluator's
// canonicalizer so "?id=1" and "?id=2" are the same endpoint.
func pathKey0(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if i := strings.Index(raw, "://"); i >= 0 {
		rest := raw[i+3:]
		if j := strings.IndexByte(rest, '/'); j >= 0 {
			return canonicalPath(rest[j:])
		}
		return "/"
	}
	return canonicalPath(raw)
}
