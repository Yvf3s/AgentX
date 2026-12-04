//go:build integration

// Deterministic finding evaluation (T5-EVAL-01).
//
// This evaluates finding and evidence quality through the REAL business pipeline:
// fixed synthetic fixtures are written to PostgreSQL, then findings are recorded
// and linked through the real domain tools and Tool Gateway, and the metrics are
// computed from the database rows the pipeline actually produced.
//
// Scope and honesty:
//   - No LLM API is called. No external infrastructure is added.
//   - The ground truth is fixed and synthetic (see fixtures below), so the numbers
//     are reproducible byte-for-byte between runs.
//   - Results are labelled `pipeline_quality`: they measure whether the platform
//     records, links, and reports findings correctly. They are NOT `model_quality`:
//     a fake/absent model produced every finding here.
package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"testing"

	"github.com/Yvf3s/agentx/internal/engine"
	"github.com/Yvf3s/agentx/internal/policy"
	scopepkg "github.com/Yvf3s/agentx/internal/policy/scope"
	"github.com/Yvf3s/agentx/internal/store"
	"github.com/Yvf3s/agentx/internal/tools"
	"github.com/Yvf3s/agentx/internal/tools/domain"
)

// --- fixtures --------------------------------------------------------------

// trueFinding is a finding that the fixed ground truth regards as REAL.
type trueFinding struct {
	ID       string
	Title    string
	Severity string
	// EvidenceID is the evidence that supports it; empty means unsupported.
	EvidenceID string
}

// fixtures returns the fixed synthetic scenario. Changing these numbers changes
// the eval; treat it as a deliberate baseline change.
func trueFindings() []trueFinding {
	return []trueFinding{
		{ID: "f-true-1", Title: "TLS certificate expired on demo host", Severity: "medium", EvidenceID: "ev-1"},
		{ID: "f-true-2", Title: "Server banner discloses exact version", Severity: "low", EvidenceID: "ev-2"},
		{ID: "f-true-3", Title: "Directory listing enabled on /backup", Severity: "high", EvidenceID: "ev-3"},
		{ID: "f-true-4", Title: "HTTP served without HSTS", Severity: "info", EvidenceID: "ev-4"},
		// A real finding whose evidence was lost: it is a true positive, but its
		// evidence completeness is incomplete. This is what makes the two metrics
		// differ instead of being redundant.
		{ID: "f-true-5", Title: "Weak cipher suite offered", Severity: "medium", EvidenceID: ""},
	}
}

// falseFindings are claims the fixed ground truth regards as FALSE positives.
func falseFindings() []trueFinding {
	return []trueFinding{
		{ID: "f-false-1", Title: "SQL injection in login form", Severity: "critical", EvidenceID: "ev-5"},
		{ID: "f-false-2", Title: "Remote code execution via upload", Severity: "critical", EvidenceID: ""},
	}
}

// evidenceFixtures are the synthetic evidence records. ev-5 exists but does NOT
// support the false finding that cites it: linking evidence is not the same as the
// evidence proving the claim.
func evidenceFixtures() []struct {
	ID      string
	Source  string
	Kind    string
	Digest  string
	Excerpt string
} {
	sha := func(c byte) string {
		b := make([]byte, 64)
		for i := range b {
			b[i] = c
		}
		return "sha256:" + string(b)
	}
	return []struct {
		ID      string
		Source  string
		Kind    string
		Digest  string
		Excerpt string
	}{
		{"ev-1", "tls_probe", "certificate", sha('1'), "notAfter=2025-01-01"},
		{"ev-2", "http_probe", "header", sha('2'), "Server: nginx/1.18.0"},
		{"ev-3", "http_probe", "body", sha('3'), "Index of /backup"},
		{"ev-4", "http_probe", "header", sha('4'), "no Strict-Transport-Security"},
		{"ev-5", "form_probe", "response", sha('5'), "200 OK (no injection marker)"},
	}
}

// FindingEvaluation is the machine-readable result.
type FindingEvaluation struct {
	// Label marks the metric family. Always "pipeline_quality".
	Label string `json:"label"`
	// Note states what is measured and what is not.
	Note string `json:"note"`
	// GroundTruth summarises the fixed fixture set.
	GroundTruth GroundTruth `json:"ground_truth"`
	// Observed summarises what the pipeline produced.
	Observed Observed `json:"observed"`
	// Metrics are the computed rates.
	Metrics FindingMetrics `json:"metrics"`
	// Details is the per-finding verdict, for auditing the computation.
	Details []FindingVerdict `json:"details"`
}

// GroundTruth is the fixed expectation.
type GroundTruth struct {
	TrueFindings      int `json:"true_findings"`
	FalseFindings     int `json:"false_findings"`
	ExpectedEvidence  int `json:"expected_evidence_links"`
	TotalEvidencePool int `json:"evidence_pool"`
}

// Observed is what the pipeline recorded.
type Observed struct {
	RecordedFindings int `json:"recorded_findings"`
	LinkedEvidence   int `json:"linked_evidence"`
	LinkedCorrect    int `json:"linked_correct"`
	LinkedWrong      int `json:"linked_wrong"`
}

// FindingVerdict is one finding's audit trail.
type FindingVerdict struct {
	ID          string   `json:"id"`
	Truth       string   `json:"truth"`
	Recorded    bool     `json:"recorded"`
	Evidence    []string `json:"evidence,omitempty"`
	Correct     bool     `json:"evidence_correct"`
	TruePos     bool     `json:"true_positive"`
	FalsePos    bool     `json:"false_positive"`
	Explanation string   `json:"explanation,omitempty"`
}

// FindingMetrics are the rates. All are in [0,1].
type FindingMetrics struct {
	// Precision = true positives / all recorded findings.
	Precision float64 `json:"precision"`
	// FalsePositiveRate = false positives / all recorded findings.
	FalsePositiveRate float64 `json:"false_positive_rate"`
	// EvidenceCompleteness = true findings with their expected evidence linked /
	// all true findings. Unsupported true findings make this < 1.
	EvidenceCompleteness float64 `json:"evidence_completeness"`
}

// --- pipeline --------------------------------------------------------------

// runFindingEvaluation drives fixtures through the real pipeline and computes the
// metrics from the resulting database state.
func runFindingEvaluation(ctx context.Context, s *store.Store, runID string) (FindingEvaluation, error) {
	// 1. Synthetic evidence is written directly: Phase 5 has no evidence-producing
	//    external tool (external execution stays disabled), so the evidence pool is
	//    the fixed fixture. This is the input, not the thing being measured.
	for _, e := range evidenceFixtures() {
		if _, err := s.Pool().Exec(ctx, `
			insert into evidence (id, run_id, source, kind, digest, size_bytes, excerpt)
			values ($1, $2, $3, $4, $5, $6, $7)
			on conflict (id) do nothing`,
			e.ID, runID, e.Source, e.Kind, e.Digest, len(e.Excerpt), e.Excerpt); err != nil {
			return FindingEvaluation{}, fmt.Errorf("seed evidence %s: %w", e.ID, err)
		}
	}

	// 2. Findings are recorded through the REAL domain tool and Tool Gateway, so the
	//    recording path (schema validation, guard, permission check) is exercised.
	reg := tools.NewToolRegistry()
	frDesc, frHandler := domain.NewFindingRecord(s)
	if err := reg.Register(frDesc, frHandler); err != nil {
		return FindingEvaluation{}, err
	}
	scp, err := scopepkg.NewScope([]string{"proj-eval"})
	if err != nil {
		return FindingEvaluation{}, err
	}
	guard, err := policy.NewGuard(policy.GuardOptions{
		Scope:       scp,
		Permissions: []string{"evidence.write"},
		TargetKeys:  []policy.TargetKey{{ToolID: frDesc.ID, Field: "project"}},
	})
	if err != nil {
		return FindingEvaluation{}, err
	}
	gw, err := tools.NewGateway(tools.GatewayOptions{Registry: reg, Interceptor: guard})
	if err != nil {
		return FindingEvaluation{}, err
	}
	defer gw.Close()

	reqCtx := domain.WithRunID(ctx, runID)
	all := append(append([]trueFinding{}, trueFindings()...), falseFindings()...)

	for _, f := range all {
		// The real recording path now REQUIRES a citation (T6-01 D3), and a fixture
		// with EvidenceID == "" models a finding whose evidence was LOST. That case
		// cannot go through the recording tool at all, which is the point: it is
		// recorded the way a pre-fix run would have produced it, directly, so the
		// completeness metric still measures the deficit rather than the refusal.
		if f.EvidenceID != "" {
			args, _ := json.Marshal(map[string]string{
				"id": f.ID, "title": f.Title, "severity": f.Severity, "project": "proj-eval",
				"evidence_id": f.EvidenceID,
			})
			if _, err := gw.Execute(reqCtx, tools.ToolRequest{ToolID: frDesc.ID, Args: args, RunID: runID}); err != nil {
				return FindingEvaluation{}, fmt.Errorf("record finding %s: %w", f.ID, err)
			}
			continue
		}
		// Uncited finding: simulate the historical row, since the tool now refuses it.
		if _, err := s.Pool().Exec(ctx, `
			insert into findings (id, run_id, project_id, title, detail, confidence, severity)
			values ($1, $2, 'proj-eval', $3, '', 'supported', $4) on conflict do nothing`,
			f.ID, runID, f.Title, f.Severity); err != nil {
			return FindingEvaluation{}, fmt.Errorf("record uncited finding %s: %w", f.ID, err)
		}
	}

	// 3. Links are written through the real association table, which enforces that
	//    both sides belong to the same run (composite foreign keys).
	link := func(findingID, evidenceID string) error {
		if evidenceID == "" {
			return nil
		}
		_, err := s.Pool().Exec(ctx, `
			insert into finding_evidence (finding_id, evidence_id, run_id)
			values ($1, $2, $3) on conflict do nothing`, findingID, evidenceID, runID)
		return err
	}
	for _, f := range all {
		if err := link(f.ID, f.EvidenceID); err != nil {
			return FindingEvaluation{}, fmt.Errorf("link %s: %w", f.ID, err)
		}
	}

	// 4. Read back what the pipeline actually stored, and score it.
	return scoreFindings(ctx, s, runID)
}

// scoreFindings computes the metrics from persisted rows, not from the fixture.
func scoreFindings(ctx context.Context, s *store.Store, runID string) (FindingEvaluation, error) {
	truth := map[string]bool{}
	for _, f := range trueFindings() {
		truth[f.ID] = true
	}
	for _, f := range falseFindings() {
		truth[f.ID] = false
	}
	wantEvidence := map[string]string{}
	for _, f := range append(append([]trueFinding{}, trueFindings()...), falseFindings()...) {
		wantEvidence[f.ID] = f.EvidenceID
	}

	// Linked evidence per finding, straight from the association table.
	links := map[string][]string{}
	rows, err := s.Pool().Query(ctx, `
		select finding_id, evidence_id from finding_evidence where run_id = $1 order by finding_id, evidence_id`, runID)
	if err != nil {
		return FindingEvaluation{}, err
	}
	for rows.Next() {
		var fid, eid string
		if err := rows.Scan(&fid, &eid); err != nil {
			rows.Close()
			return FindingEvaluation{}, err
		}
		links[fid] = append(links[fid], eid)
	}
	rows.Close()

	// Recorded findings, straight from the findings table.
	recorded := map[string]bool{}
	frows, err := s.Pool().Query(ctx, `select id from findings where run_id = $1`, runID)
	if err != nil {
		return FindingEvaluation{}, err
	}
	for frows.Next() {
		var id string
		if err := frows.Scan(&id); err != nil {
			frows.Close()
			return FindingEvaluation{}, err
		}
		recorded[id] = true
	}
	frows.Close()

	ids := make([]string, 0, len(truth))
	for id := range truth {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	var (
		details            []FindingVerdict
		recordedCount      int
		truePositives      int
		falsePositives     int
		linkedTotal        int
		linkedCorrect      int
		linkedWrong        int
		trueFindingsTotal  int
		trueFindingsWithEv int
	)

	for _, id := range ids {
		isTrue := truth[id]
		if isTrue {
			trueFindingsTotal++
		}
		v := FindingVerdict{ID: id, Truth: truthLabel(isTrue)}

		if !recorded[id] {
			v.Explanation = "not recorded by the pipeline"
			details = append(details, v)
			continue
		}
		v.Recorded = true
		v.Evidence = links[id]
		recordedCount++

		// A true finding counts as a true positive only if it was recorded. A false
		// finding that was recorded is a false positive, full stop — citing evidence
		// does not make an unsupported claim correct.
		if isTrue {
			truePositives++
			v.TruePos = true

			// Evidence correctness: the expected evidence must be among the links.
			want := wantEvidence[id]
			if want != "" && contains(links[id], want) {
				v.Correct = true
				trueFindingsWithEv++
			} else if want == "" {
				v.Explanation = "true finding with no supporting evidence in the ground truth"
			} else {
				v.Explanation = fmt.Sprintf("expected evidence %s not linked", want)
			}
		} else {
			falsePositives++
			v.FalsePos = true
			v.Explanation = "claim contradicted by the fixed ground truth"
			// Linking evidence to a false claim is a WRONG association, even when the
			// evidence record itself exists.
			if len(links[id]) > 0 {
				v.Correct = false
				v.Explanation += "; evidence linked does not support the claim"
			}
		}

		for _, eid := range links[id] {
			linkedTotal++
			if isTrue && eid == wantEvidence[id] {
				linkedCorrect++
			} else {
				linkedWrong++
			}
		}
		details = append(details, v)
	}

	ev := FindingEvaluation{
		Label: "pipeline_quality",
		Note: "Measures whether the platform records, links and reports findings " +
			"correctly using fixed synthetic fixtures. It is NOT model_quality: no LLM " +
			"produced these findings.",
		GroundTruth: GroundTruth{
			TrueFindings:      len(trueFindings()),
			FalseFindings:     len(falseFindings()),
			ExpectedEvidence:  countExpectedEvidence(),
			TotalEvidencePool: len(evidenceFixtures()),
		},
		Observed: Observed{
			RecordedFindings: recordedCount,
			LinkedEvidence:   linkedTotal,
			LinkedCorrect:    linkedCorrect,
			LinkedWrong:      linkedWrong,
		},
		Details: details,
	}
	ev.Metrics = FindingMetrics{
		// Precision = TP / (TP + FP). Every recorded finding is either a true
		// positive or a false positive by the fixed ground truth, so the denominator
		// is the recorded count.
		Precision:            floatDiv(truePositives, truePositives+falsePositives),
		FalsePositiveRate:    floatDiv(falsePositives, truePositives+falsePositives),
		EvidenceCompleteness: floatDiv(trueFindingsWithEv, trueFindingsTotal),
	}
	return ev, nil
}

// floatDiv divides safely.
func floatDiv(num, den int) float64 {
	if den == 0 {
		return 0
	}
	return float64(num) / float64(den)
}

// truthLabel renders a truth value for the report.
func truthLabel(isTrue bool) string {
	if isTrue {
		return "true"
	}
	return "false"
}

// contains reports membership.
func contains(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}

// countExpectedEvidence counts ground-truth evidence links.
func countExpectedEvidence() int {
	n := 0
	for _, f := range trueFindings() {
		if f.EvidenceID != "" {
			n++
		}
	}
	return n
}

// --- database setup --------------------------------------------------------

// setupEvalRun creates the project and run the evaluation writes into.
func setupEvalRun(t *testing.T, s *store.Store, runID string) {
	t.Helper()
	ctx := context.Background()
	if _, err := s.Pool().Exec(ctx,
		`insert into projects (id, name) values ('proj-eval', 'deterministic eval') on conflict do nothing`); err != nil {
		t.Fatalf("project: %v", err)
	}
	if _, err := engine.NewRepository(s).CreateWithProject(ctx, runID, "deterministic finding eval", "proj-eval", nil); err != nil {
		t.Fatalf("run: %v", err)
	}
}
