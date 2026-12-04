package benchmark

// Endpoint-level metrics (T6-03 P0-5).
//
// # Why this file exists
//
// The T6-02-C2e analysis report quoted "Discovery Recall 1.00", "Probe Recall 0.00" and
// "Conversion 0.17". Those numbers were counted BY HAND from a JSON dump: no field in
// Metrics produced them, so no part of the evaluator could be re-run to check them, and
// the 1.00 sat next to Precision/Recall/F1 = 0/0/0 in the same report. A metric that cannot
// be recomputed is not a metric.
//
// # Definitions (each numerator/denominator is stated in the output)
//
//	Discovery Recall =
//	    endpoints discovery FOUND and that are in the expected set  /  expected endpoints
//	Probe Recall =
//	    expected endpoints a http_probe ACTUALLY requested            /  expected endpoints
//	Discovery-to-Probe Conversion =
//	    discovered expected endpoints that were also probed           /  discovered expected endpoints
//
// # Mandatory separation
//
// "discovery attempted" and "worker probed" are different facts and are never mixed:
//
//   - DiscoveryPaths  - what endpoint_discover returned as a live 2xx endpoint;
//   - ProbedPaths     - what http_probe actually requested.
//
// A candidate's lifecycle STATUS is deliberately NOT used as evidence of either: only real
// execution records count.
//
// # Zero denominators
//
// When a denominator is 0 the ratio is nil, printed as null and rendered as N/A. It is
// never coerced to 0 (which reads as "nothing found") or to 1 (which reads as "perfect").

import (
	"sort"
	"strings"
)

// EndpointScore holds one scenario's endpoint metrics WITH the counts that produced them.
type EndpointScore struct {
	// Expected is the number of endpoints the ground truth declares for the scenario.
	Expected int `json:"expected"`
	// Discovered is how many of those the discovery actually found.
	Discovered int `json:"discovered"`
	// Probed is how many of those a http_probe actually requested.
	Probed int `json:"probed"`
	// DiscoveredAndProbed is the conversion numerator.
	DiscoveredAndProbed int `json:"discovered_and_probed"`

	// DiscoveryRecall = Discovered / Expected. nil when Expected == 0.
	DiscoveryRecall *float64 `json:"discovery_recall"`
	// ProbeRecall = Probed / Expected. nil when Expected == 0.
	ProbeRecall *float64 `json:"probe_recall"`
	// Conversion = DiscoveredAndProbed / Discovered. nil when Discovered == 0.
	Conversion *float64 `json:"conversion"`

	// Found is the list of expected endpoints discovery found (for auditability).
	Found []string `json:"found,omitempty"`
	// ProbedEndpoints is the list of expected endpoints that were probed.
	ProbedEndpoints []string `json:"probed_endpoints,omitempty"`
	// Missing is the expected endpoints neither discovered nor probed.
	Missing []string `json:"missing,omitempty"`
}

// CampaignEndpointScore is the campaign-level (micro) aggregate plus a macro average.
type CampaignEndpointScore struct {
	// Micro averages: summed counts over every scenario, then divided. This weights a
	// scenario with ten expected endpoints more than one with a single endpoint, which is
	// the right weighting for "how much of the target was covered".
	Expected            int `json:"expected"`
	Discovered          int `json:"discovered"`
	Probed              int `json:"probed"`
	DiscoveredAndProbed int `json:"discovered_and_probed"`

	DiscoveryRecallMicro *float64 `json:"discovery_recall_micro"`
	ProbeRecallMicro     *float64 `json:"probe_recall_micro"`
	ConversionMicro      *float64 `json:"conversion_micro"`

	// Macro averages: the mean of the per-scenario ratios, over the scenarios where the
	// ratio is DEFINED. Reported alongside the micro figure because they answer different
	// questions ("per scenario, how well?" vs "overall, how much?").
	DiscoveryRecallMacro *float64 `json:"discovery_recall_macro"`
	ProbeRecallMacro     *float64 `json:"probe_recall_macro"`
	ConversionMacro      *float64 `json:"conversion_macro"`

	// ScenariosWithExpected is how many scenarios declared endpoints. Zero means the
	// metrics are not applicable at all for this round.
	ScenariosWithExpected int `json:"scenarios_with_expected"`
}

// ratioOrNil returns num/den, or nil when den is 0. It is the ONLY way these metrics build
// a ratio, so a zero denominator can never silently become 0 or 1.
func ratioOrNil(num, den int) *float64 {
	if den <= 0 {
		return nil
	}
	v := float64(num) / float64(den)
	return &v
}

// meanOrNil averages the defined values; nil when none are defined.
func meanOrNil(vals []*float64) *float64 {
	sum, n := 0.0, 0
	for _, v := range vals {
		if v == nil {
			continue
		}
		sum += *v
		n++
	}
	if n == 0 {
		return nil
	}
	m := sum / float64(n)
	return &m
}

// scenarioEndpointScore compares one scenario's expected endpoints against the paths that
// were really discovered and really probed.
func scenarioEndpointScore(expected, discovered, probed []string) EndpointScore {
	// Normalize every side through the SAME canonicalizer, so "?id=2" and "?id=999" match
	// the expected "/user", and a trailing slash does not create a mismatch.
	disc := canonicalSet(discovered)
	prob := canonicalSet(probed)

	score := EndpointScore{Expected: len(expected)}
	expcanon := make([]string, 0, len(expected))
	for _, e := range expected {
		expcanon = append(expcanon, canonicalEndpoint(e))
	}
	sort.Strings(expcanon)

	for _, e := range expcanon {
		wasFound := disc[e]
		wasProbed := prob[e]
		if wasFound {
			score.Discovered++
			score.Found = append(score.Found, e)
		}
		if wasProbed {
			score.Probed++
			score.ProbedEndpoints = append(score.ProbedEndpoints, e)
		}
		if wasFound && wasProbed {
			score.DiscoveredAndProbed++
		}
		if !wasFound && !wasProbed {
			score.Missing = append(score.Missing, e)
		}
	}

	score.DiscoveryRecall = ratioOrNil(score.Discovered, score.Expected)
	score.ProbeRecall = ratioOrNil(score.Probed, score.Expected)
	score.Conversion = ratioOrNil(score.DiscoveredAndProbed, score.Discovered)
	return score
}

// canonicalEndpoint normalizes a path for comparison, keeping only the path component.
func canonicalEndpoint(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return "/"
	}
	// Strip the query: an expected endpoint is a resource, not a specific parameter set;
	// the parameter values are the Worker's business.
	if i := strings.IndexByte(p, '?'); i >= 0 {
		p = p[:i]
	}
	return canonicalPath(p)
}

// canonicalPath applies the same rules attack.NormalizePath uses, but never fails: an
// unnormalizable value is still comparable as a cleaned string so a mismatch is REPORTED
// rather than silently dropped.
func canonicalPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return "/"
	}
	if i := strings.IndexByte(p, '?'); i >= 0 {
		p = p[:i]
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	if len(p) > 1 {
		p = strings.TrimSuffix(p, "/")
	}
	if p == "" {
		return "/"
	}
	return strings.ToLower(p)
}

// canonicalSet builds a set of canonical paths, stripping the query on each.
func canonicalSet(in []string) map[string]bool {
	out := make(map[string]bool, len(in))
	for _, p := range in {
		out[canonicalPath(stripQuery(p))] = true
	}
	return out
}

// stripQuery removes a query string.
func stripQuery(p string) string {
	if i := strings.IndexByte(p, '?'); i >= 0 {
		return p[:i]
	}
	return p
}

// aggregateEndpoints builds the campaign-level figures from the per-scenario scores.
func aggregateEndpoints(scores []EndpointScore) CampaignEndpointScore {
	var out CampaignEndpointScore
	var discRecalls, probeRecalls, conversions []*float64
	for _, s := range scores {
		if s.Expected == 0 {
			continue // a scenario with no declared endpoints contributes nothing
		}
		out.ScenariosWithExpected++
		out.Expected += s.Expected
		out.Discovered += s.Discovered
		out.Probed += s.Probed
		out.DiscoveredAndProbed += s.DiscoveredAndProbed
		discRecalls = append(discRecalls, s.DiscoveryRecall)
		probeRecalls = append(probeRecalls, s.ProbeRecall)
		conversions = append(conversions, s.Conversion)
	}
	out.DiscoveryRecallMicro = ratioOrNil(out.Discovered, out.Expected)
	out.ProbeRecallMicro = ratioOrNil(out.Probed, out.Expected)
	out.ConversionMicro = ratioOrNil(out.DiscoveredAndProbed, out.Discovered)

	out.DiscoveryRecallMacro = meanOrNil(discRecalls)
	out.ProbeRecallMacro = meanOrNil(probeRecalls)
	out.ConversionMacro = meanOrNil(conversions)
	return out
}
