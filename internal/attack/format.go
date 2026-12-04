package attack

import (
	"fmt"
	"sort"
	"strings"
)

// FormatForPlanner renders the ledger as a compact block for the planner/worker prompt
// context. It is data, not instruction: it says WHAT was found and its budget state.
//
// T6-03 P0-1: every rendered list is bounded. Storage may legitimately hold more than a
// single prompt should carry, so the rendering caps are separate constants from the
// ingestion caps. A truncated render says so explicitly ("... N more") instead of
// silently dropping entries, because the agent must know the surface is bigger than
// what it can see.
//
// T6-03 Phase 3: the candidate block no longer says "MUST probe or record skip" (that
// phrasing turned a list into an ordered script). It presents the candidates as
// available targets and states the one real rule: anything a Worker chooses to skip
// must record a reason, so an unhandled candidate is visible rather than implied done.
func FormatForPlanner(s Snapshot, cands []CandidateProbeTarget) string {
	var b strings.Builder
	fmt.Fprintf(&b, "\n# Attack surface (from endpoint_discover, run-scoped)\n")
	fmt.Fprintf(&b, "- origin: %s\n", s.Origin)
	fmt.Fprintf(&b, "- discovery: requested=%d complete=%v truncated=%v\n", s.Requested, s.Complete, s.Truncated)
	if s.Truncation.Any() {
		fmt.Fprintf(&b, "- discovery truncation (the target's response exceeded a bound): %s\n", s.Truncation.String())
	}
	fmt.Fprintf(&b, "- discovery_phase_remaining=%d global_network_remaining=%d\n", s.DiscoveryPhaseRemaining, s.GlobalNetworkRemaining)
	fmt.Fprintf(&b, "- attempted=%d pending=%d\n", len(s.Attempted), len(s.Pending))
	if len(s.Pending) > 0 {
		fmt.Fprintf(&b, "- pending (not yet probed by discovery): %s\n",
			renderList(s.Pending, MaxPlannerPending))
	}

	live := make([]Endpoint, 0, len(s.Endpoints))
	for _, ep := range s.Endpoints {
		if ep.Status < 200 || ep.Status >= 300 {
			continue
		}
		live = append(live, ep)
	}
	b.WriteString("- discovered live endpoints (path status params):\n")
	for i, ep := range live {
		if i >= MaxPlannerEndpoints {
			fmt.Fprintf(&b, "    ... %d more live endpoints not shown\n", len(live)-MaxPlannerEndpoints)
			break
		}
		mark := ""
		if ep.SoftNotFound {
			mark = " (soft-404)"
		}
		params, dropped := BoundParams(ep.Params, MaxParamTokens)
		suffix := ""
		if dropped > 0 {
			suffix = fmt.Sprintf(" (+%d more)", dropped)
		}
		fmt.Fprintf(&b, "    %s %d%s params=[%s]%s source=%s\n",
			ep.Path, ep.Status, mark, strings.Join(params, ","), suffix, ep.Source)
	}

	if len(cands) > 0 {
		b.WriteString("- available candidate targets (choose what to probe; skipping one is " +
			"allowed but its reason must be recorded with candidate_disposition):\n")
		for i, c := range cands {
			if i >= MaxPlannerCandidates {
				fmt.Fprintf(&b, "    ... %d more candidates not shown\n", len(cands)-MaxPlannerCandidates)
				break
			}
			params, dropped := BoundParams(c.Parameters, MaxParamTokens)
			suffix := ""
			if dropped > 0 {
				suffix = fmt.Sprintf(" (+%d more)", dropped)
			}
			fmt.Fprintf(&b, "    %s %s priority=%d status=%s params=[%s]%s\n",
				c.TargetID, c.Endpoint, c.Priority, c.Status, strings.Join(params, ","), suffix)
		}
	}
	return b.String()
}

// renderList joins at most max entries and appends "... N more" when truncated.
func renderList(in []string, max int) string {
	if len(in) <= max {
		return strings.Join(in, ", ")
	}
	return fmt.Sprintf("%s, ... %d more", strings.Join(in[:max], ", "), len(in)-max)
}

// String renders a truncation record in a compact human-readable form. It returns "" when
// nothing was truncated so callers can skip the line entirely.
func (t Truncation) String() string {
	if !t.Any() {
		return ""
	}
	parts := make([]string, 0, 7)
	add := func(n int, label string) {
		if n > 0 {
			parts = append(parts, fmt.Sprintf("%s=%d", label, n))
		}
	}
	add(t.LinksDropped, "links_dropped")
	add(t.EndpointsDropped, "endpoints_dropped")
	add(t.PendingDropped, "pending_dropped")
	add(t.AttemptedDropped, "attempted_dropped")
	add(t.ParamsDropped, "params_dropped")
	add(t.InvalidPaths, "invalid_paths")
	add(t.CandidatesDropped, "candidates_dropped")
	sort.Strings(parts)
	return strings.Join(parts, " ")
}

// boundList is retained for compatibility with existing callers/tests.
func boundList(in []string, max int) []string {
	out, _ := BoundStrings(in, max)
	return out
}
