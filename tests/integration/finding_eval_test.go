//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"math"
	"os"
	"strings"
	"testing"

	"github.com/Yvf3s/agentx/internal/store"
)

// TestT5Eval01FindingEvaluation runs the deterministic finding evaluation through
// the real pipeline and asserts the computed metrics against hand-derived
// expectations from the fixed fixtures.
//
// Expected arithmetic (see fixtures):
//
//	true findings: 5, of which 4 have supporting evidence (f-true-5 has none)
//	false findings: 2
//	recorded: all 7
//	precision    = 5 / (5 + 2)   = 0.714285…
//	FP rate      = 2 / 7         = 0.285714…
//	evidence completeness = 4/5  = 0.8
func TestT5Eval01FindingEvaluation(t *testing.T) {
	dsn := testDSN(t)
	resetSchema(t, dsn)
	db := testDBConfig(dsn)
	if _, err := store.MigrateUp(context.Background(), db); err != nil {
		t.Fatalf("MigrateUp: %v", err)
	}
	s, err := store.Open(context.Background(), db)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(s.Close)

	ctx := context.Background()
	runID := "run-t5eval01"
	setupEvalRun(t, s, runID)

	ev, err := runFindingEvaluation(ctx, s, runID)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}

	// Label must never claim model quality.
	if ev.Label != "pipeline_quality" {
		t.Fatalf("label = %q, want pipeline_quality", ev.Label)
	}
	if strings.Contains(strings.ToLower(ev.Label), "model") {
		t.Fatalf("label must not claim model quality: %q", ev.Label)
	}

	// The pipeline must have recorded every fixture through the real tool.
	if ev.Observed.RecordedFindings != 7 {
		t.Fatalf("recorded = %d, want 7", ev.Observed.RecordedFindings)
	}

	approx := func(name string, got, want float64) {
		t.Helper()
		if math.Abs(got-want) > 1e-9 {
			t.Errorf("%s = %.6f, want %.6f", name, got, want)
		}
	}
	approx("precision", ev.Metrics.Precision, 5.0/7.0)
	approx("false positive rate", ev.Metrics.FalsePositiveRate, 2.0/7.0)
	approx("evidence completeness", ev.Metrics.EvidenceCompleteness, 4.0/5.0)

	// The association table must contain the correct links and the wrong one.
	if ev.Observed.LinkedCorrect != 4 {
		t.Errorf("correct links = %d, want 4", ev.Observed.LinkedCorrect)
	}
	if ev.Observed.LinkedWrong != 1 {
		t.Errorf("wrong links = %d, want 1 (false finding citing real evidence)", ev.Observed.LinkedWrong)
	}

	// Per-finding audit must reflect the ground truth.
	for _, d := range ev.Details {
		switch d.ID {
		case "f-true-5":
			if !d.TruePos || d.Correct {
				t.Errorf("f-true-5: truePos=%v correct=%v, want true/false (no evidence)", d.TruePos, d.Correct)
			}
		case "f-false-1":
			if !d.FalsePos || d.Correct {
				t.Errorf("f-false-1: falsePos=%v correct=%v, want true/false (evidence does not support it)", d.FalsePos, d.Correct)
			}
		case "f-false-2":
			if !d.FalsePos {
				t.Errorf("f-false-2 must be a false positive")
			}
		default:
			if !d.TruePos || !d.Correct {
				t.Errorf("%s: truePos=%v correct=%v, want true/true", d.ID, d.TruePos, d.Correct)
			}
		}
	}

	// Determinism: a second run on a clean database must produce identical metrics.
	if ev2, err := rerunOnFreshDB(t, dsn); err != nil {
		t.Fatalf("rerun: %v", err)
	} else if !sameMetrics(ev.Metrics, ev2.Metrics) || !sameObserved(ev.Observed, ev2.Observed) {
		t.Fatalf("evaluation is not deterministic: %+v vs %+v", ev.Metrics, ev2.Metrics)
	}

	writeFindingReport(t, ev)
}

// rerunOnFreshDB executes the evaluation again against a recreated schema.
//
// It uses resetSchemaUnlocked because the test already holds the cross-package
// advisory lock for its whole duration (taken by the outer resetSchema call).
func rerunOnFreshDB(t *testing.T, dsn string) (FindingEvaluation, error) {
	t.Helper()
	resetSchemaUnlocked(t, dsn)
	db := testDBConfig(dsn)
	if _, err := store.MigrateUp(context.Background(), db); err != nil {
		return FindingEvaluation{}, err
	}
	s, err := store.Open(context.Background(), db)
	if err != nil {
		return FindingEvaluation{}, err
	}
	defer s.Close()

	runID := "run-t5eval01-b"
	setupEvalRun(t, s, runID)
	return runFindingEvaluation(context.Background(), s, runID)
}

// sameMetrics compares two metric sets exactly (they are rational numbers computed
// the same way, so exact equality is the right check for determinism).
func sameMetrics(a, b FindingMetrics) bool {
	return a.Precision == b.Precision &&
		a.FalsePositiveRate == b.FalsePositiveRate &&
		a.EvidenceCompleteness == b.EvidenceCompleteness
}

// sameObserved compares observed counts.
func sameObserved(a, b Observed) bool {
	return a.RecordedFindings == b.RecordedFindings &&
		a.LinkedEvidence == b.LinkedEvidence &&
		a.LinkedCorrect == b.LinkedCorrect &&
		a.LinkedWrong == b.LinkedWrong
}

// writeFindingReport emits the machine-readable result the report builds on.
//
// It writes only when AGENTX_EVAL_OUT is set, so a normal test run does not mutate
// the tree. The report generator sets it.
func writeFindingReport(t *testing.T, ev FindingEvaluation) {
	t.Helper()
	out := os.Getenv("AGENTX_EVAL_OUT")
	if out == "" {
		return
	}
	b, err := json.MarshalIndent(ev, "", "  ")
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if err := os.WriteFile(out, append(b, '\n'), 0o644); err != nil {
		t.Fatalf("write %s: %v", out, err)
	}
}
