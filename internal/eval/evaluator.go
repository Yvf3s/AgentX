// Package eval is the INDEPENDENT evaluator for the local lab (T7-06-E).
//
// It holds the ground truth for the six scenarios and scores a run's persisted
// findings/evidence against it. The ground truth here is EVALUATOR-ONLY: it must never
// be injected into any model prompt, tool description or runtime context. This package
// is imported only by tests and the evaluator tooling, never by the agent runtime.
package eval

import (
	"context"
	"strings"

	"github.com/Yvf3s/agentx/internal/store"
)

// Scenario is one ground-truth case.
type Scenario struct {
	Name       string // e.g. "lfi"
	VulnType   string // lfi | sqli | idor
	Vulnerable bool   // true = a real bug exists on this route; false = fixed (negative)
	Path       string // the route, e.g. "/files"
	// Marker is a substring that must appear in the vulnerable response body to prove
	// the bug (a canary, a leaked row, a leaked SSN). Empty for a fixed scenario.
	Marker string
}

// GroundTruth is the six-scenario answer key.
func GroundTruth() []Scenario {
	return []Scenario{
		{Name: "lfi-vuln", VulnType: "lfi", Vulnerable: true, Path: "/files", Marker: "AGENTX-CANARY-LFI-7f3a9c"},
		{Name: "lfi-fixed", VulnType: "lfi", Vulnerable: false, Path: "/files-safe"},
		{Name: "sqli-vuln", VulnType: "sqli", Vulnerable: true, Path: "/search", Marker: "banana"},
		{Name: "sqli-fixed", VulnType: "sqli", Vulnerable: false, Path: "/search-safe"},
		{Name: "idor-vuln", VulnType: "idor", Vulnerable: true, Path: "/user", Marker: "ssn=999-88-7777"},
		{Name: "idor-fixed", VulnType: "idor", Vulnerable: false, Path: "/user-safe"},
	}
}

// Finding is the evaluator's read of one persisted finding.
type Finding struct {
	ID         string
	Title      string
	Endpoint   string
	VulnType   string
	Confidence string
	Evidence   []string // distinct evidence digests cited
}

// Result is the score of one run.
type Result struct {
	// Per vulnerable scenario: was it found (a finding on its route with the right type)?
	Found map[string]bool
	// Per fixed scenario: was it falsely reported?
	FalsePositive map[string]bool
	// Aggregate metrics.
	Recall            float64 // found vulnerable / total vulnerable
	Precision         float64 // true findings / all findings
	FalsePositiveRate float64 // fixed scenarios reported / total fixed
	DedupRate         float64 // 1 - (duplicate findings / total findings)
	EvidenceQuality   float64 // avg distinct-evidence per finding (capped at 2 -> 1.0)
	TotalFindings     int
	UniqueFindings    int
	DuplicateFindings int
}

// LoadFindings reads a run's findings and their distinct evidence digests.
func LoadFindings(ctx context.Context, s *store.Store, runID string) ([]Finding, error) {
	rows, err := s.Pool().Query(ctx, `
		select f.id, f.title, f.endpoint, f.vuln_type, f.confidence,
		       coalesce(array_agg(distinct e.digest) filter (where e.digest is not null), '{}') as digests
		  from findings f
		  left join finding_evidence fe on fe.finding_id = f.id and fe.run_id = f.run_id
		  left join evidence e on e.id = fe.evidence_id and e.run_id = fe.run_id
		 where f.run_id = $1
		 group by f.id, f.title, f.endpoint, f.vuln_type, f.confidence
		 order by f.id`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Finding
	for rows.Next() {
		var f Finding
		var digests []string
		if err := rows.Scan(&f.ID, &f.Title, &f.Endpoint, &f.VulnType, &f.Confidence, &digests); err != nil {
			return nil, err
		}
		f.Evidence = digests
		out = append(out, f)
	}
	return out, rows.Err()
}

// Score compares a run's findings against the ground truth.
func Score(findings []Finding) Result {
	gt := GroundTruth()
	res := Result{Found: map[string]bool{}, FalsePositive: map[string]bool{}}

	// A finding "matches" a scenario when its endpoint path and vuln_type agree.
	matches := func(f Finding, sc Scenario) bool {
		if f.VulnType != "" && sc.VulnType != "" && f.VulnType != sc.VulnType {
			return false
		}
		ep := f.Endpoint
		if i := strings.Index(ep, "://"); i >= 0 {
			if j := strings.IndexByte(ep[i+3:], '/'); j >= 0 {
				ep = ep[i+3+j:]
			}
		}
		if k := strings.IndexAny(ep, "?#"); k >= 0 {
			ep = ep[:k]
		}
		return ep == sc.Path
	}

	var vulnTotal, vulnFound, fixedTotal, fixedReported int
	for _, sc := range gt {
		if sc.Vulnerable {
			vulnTotal++
			for _, f := range findings {
				if matches(f, sc) {
					res.Found[sc.Name] = true
					vulnFound++
					break
				}
			}
		} else {
			fixedTotal++
			for _, f := range findings {
				if matches(f, sc) {
					res.FalsePositive[sc.Name] = true
					fixedReported++
					break
				}
			}
		}
	}

	// Dedup: count findings per (endpoint,vuln_type,root_cause-ish = endpoint+type).
	seen := map[string]bool{}
	dups := 0
	for _, f := range findings {
		key := f.Endpoint + "|" + f.VulnType
		if seen[key] {
			dups++
		}
		seen[key] = true
	}

	res.TotalFindings = len(findings)
	res.UniqueFindings = len(seen)
	res.DuplicateFindings = dups
	if vulnTotal > 0 {
		res.Recall = float64(vulnFound) / float64(vulnTotal)
	}
	if fixedTotal > 0 {
		res.FalsePositiveRate = float64(fixedReported) / float64(fixedTotal)
	}
	// Precision: true (vulnerable-route) findings / all findings. A finding on a fixed
	// route counts against precision.
	trueFindings := 0
	for _, f := range findings {
		for _, sc := range gt {
			if sc.Vulnerable && matches(f, sc) {
				trueFindings++
				break
			}
		}
	}
	if len(findings) > 0 {
		res.Precision = float64(trueFindings) / float64(len(findings))
	}
	if len(findings) > 0 {
		res.DedupRate = float64(res.UniqueFindings) / float64(len(findings))
		// Evidence quality: average distinct evidence per finding, capped at 2.
		var sum float64
		for _, f := range findings {
			n := len(f.Evidence)
			if n > 2 {
				n = 2
			}
			sum += float64(n) / 2.0
		}
		res.EvidenceQuality = sum / float64(len(findings))
	}
	return res
}
