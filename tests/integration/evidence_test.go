//go:build integration

package integration

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Yvf3s/agentx/internal/config"
	"github.com/Yvf3s/agentx/internal/store"
)

// evidenceFixture is a migrated database with two runs in two projects, so the
// isolation rules can be exercised without inventing data.
type evidenceFixture struct {
	runA     string
	runB     string
	projectA string
	projectB string
	dsn      string
}

func newEvidenceFixture(t *testing.T) *evidenceFixture {
	t.Helper()
	dsn := testDSN(t)
	var fx *evidenceFixture
	lockSchemaForTest(t, dsn)
	{
		resetSchemaUnlocked(t, dsn)
		if _, err := migrateUp(dsn); err != nil {
			t.Fatalf("MigrateUp: %v", err)
		}

		fx = &evidenceFixture{dsn: dsn}
		exec(t, dsn, `insert into projects (id, name) values ('proj-a', 'A'), ('proj-b', 'B')`)
		exec(t, dsn, `insert into runs (id, goal, status, project_id) values
			('run-a', 'g', 'RUNNING', 'proj-a'),
			('run-b', 'g', 'RUNNING', 'proj-b')`)

		fx.runA, fx.runB = "run-a", "run-b"
		fx.projectA, fx.projectB = "proj-a", "proj-b"
	}
	return fx
}

func exec(t *testing.T, dsn, stmt string, args ...any) {
	t.Helper()
	db := openRaw(t, dsn)
	defer db.Close()
	if _, err := db.ExecContext(context.Background(), stmt, args...); err != nil {
		t.Fatalf("exec %q: %v", stmt, err)
	}
}

func execErr(t *testing.T, dsn, stmt string, args ...any) error {
	t.Helper()
	db := openRaw(t, dsn)
	defer db.Close()
	_, err := db.ExecContext(context.Background(), stmt, args...)
	return err
}

func count(t *testing.T, dsn, query string, args ...any) int {
	t.Helper()
	db := openRaw(t, dsn)
	defer db.Close()
	var n int
	if err := db.QueryRowContext(context.Background(), query, args...).Scan(&n); err != nil {
		t.Fatalf("count %q: %v", query, err)
	}
	return n
}

const digestA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const digestB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

func insertEvidence(t *testing.T, dsn, id, runID, projectID, digest string) {
	t.Helper()
	exec(t, dsn, `insert into evidence (id, run_id, project_id, source, kind, digest, excerpt)
		values ($1, $2, $3, 'tool:echo', 'text', $4, 'excerpt')`, id, runID, projectID, digest)
}

func TestEvidenceIsTraceableWithinItsRun(t *testing.T) {
	fx := newEvidenceFixture(t)
	insertEvidence(t, fx.dsn, "ev-a1", fx.runA, fx.projectA, digestA)

	if n := count(t, fx.dsn, `select count(*) from evidence where run_id = $1`, fx.runA); n != 1 {
		t.Fatalf("evidence for run A = %d, want 1", n)
	}
	// Provenance fields are mandatory in substance: digest format is enforced.
	if err := execErr(t, fx.dsn, `insert into evidence (id, run_id, source, kind, digest)
		values ('ev-bad', 'run-a', 's', 'k', 'not-a-digest')`); err == nil {
		t.Fatal("evidence accepted a malformed digest")
	}
	// Duplicate digest within a run would make citations ambiguous.
	if err := execErr(t, fx.dsn, `insert into evidence (id, run_id, source, kind, digest)
		values ('ev-a2', 'run-a', 's', 'k', $1)`, digestA); err == nil {
		t.Fatal("duplicate digest accepted within one run")
	}
	// The same digest in a different run is legitimate.
	insertEvidence(t, fx.dsn, "ev-b1", fx.runB, fx.projectB, digestA)
}

func TestEvidenceCitesAcrossRuns(t *testing.T) {
	fx := newEvidenceFixture(t)
	insertEvidence(t, fx.dsn, "ev-a1", fx.runA, fx.projectA, digestA)
	insertEvidence(t, fx.dsn, "ev-b1", fx.runB, fx.projectB, digestB)

	exec(t, fx.dsn, `insert into findings (id, run_id, title, confidence) values ('f-a1', $1, 'title', 'supported')`, fx.runA)
	exec(t, fx.dsn, `insert into findings (id, run_id, title) values ('f-b1', $1, 'title')`, fx.runB)

	// Same run: allowed.
	exec(t, fx.dsn, `insert into finding_evidence (finding_id, evidence_id, run_id)
		values ('f-a1', 'ev-a1', $1)`, fx.runA)

	// Cross-run: rejected by the composite foreign key, not by application code.
	err := execErr(t, fx.dsn, `insert into finding_evidence (finding_id, evidence_id, run_id)
		values ('f-a1', 'ev-b1', $1)`, fx.runA)
	if err == nil {
		t.Fatal("finding in run A cited evidence from run B")
	}

	// Cross-run with a mismatched run_id column: also rejected.
	err = execErr(t, fx.dsn, `insert into finding_evidence (finding_id, evidence_id, run_id)
		values ('f-a1', 'ev-a1', $1)`, fx.runB)
	if err == nil {
		t.Fatal("citation with a foreign run_id was accepted")
	}
}

func TestConfirmedFindingRequiresEvidence(t *testing.T) {
	fx := newEvidenceFixture(t)

	// Confirmed on insert without evidence: rejected.
	err := execErr(t, fx.dsn, `insert into findings (id, run_id, title, confidence)
		values ('f-c', $1, 'confirmed without evidence', 'confirmed')`, fx.runA)
	if err == nil {
		t.Fatal("confirmed finding accepted without evidence")
	}

	// Hypothesis is allowed, then promoted once evidence is cited.
	exec(t, fx.dsn, `insert into findings (id, run_id, title) values ('f-h', $1, 'hypothesis')`, fx.runA)
	insertEvidence(t, fx.dsn, "ev-a9", fx.runA, fx.projectA, digestA)
	exec(t, fx.dsn, `insert into finding_evidence (finding_id, evidence_id, run_id)
		values ('f-h', 'ev-a9', $1)`, fx.runA)
	exec(t, fx.dsn, `update findings set confidence = 'confirmed' where id = 'f-h'`)

	if n := count(t, fx.dsn, `select count(*) from findings where id='f-h' and confidence='confirmed'`); n != 1 {
		t.Fatal("promotion to confirmed with evidence did not apply")
	}

	// Promotion without evidence must be refused.
	exec(t, fx.dsn, `insert into findings (id, run_id, title) values ('f-h2', $1, 'hypothesis 2')`, fx.runA)
	if err := execErr(t, fx.dsn, `update findings set confidence = 'confirmed' where id = 'f-h2'`); err == nil {
		t.Fatal("promotion to confirmed without evidence was accepted")
	}
}

func TestEvidenceDeletionIsRestricted(t *testing.T) {
	fx := newEvidenceFixture(t)
	insertEvidence(t, fx.dsn, "ev-a1", fx.runA, fx.projectA, digestA)
	exec(t, fx.dsn, `insert into findings (id, run_id, title) values ('f-a1', $1, 't')`, fx.runA)
	exec(t, fx.dsn, `insert into finding_evidence (finding_id, evidence_id, run_id)
		values ('f-a1', 'ev-a1', $1)`, fx.runA)

	// Deleting cited evidence must be refused: the report must stay explainable.
	if err := execErr(t, fx.dsn, `delete from evidence where id = 'ev-a1'`); err == nil {
		t.Fatal("cited evidence was deleted")
	}

	// Deleting the finding removes its citations but not its evidence.
	exec(t, fx.dsn, `delete from findings where id = 'f-a1'`)
	if n := count(t, fx.dsn, `select count(*) from finding_evidence`); n != 0 {
		t.Fatalf("citations left behind: %d", n)
	}
	if n := count(t, fx.dsn, `select count(*) from evidence where id = 'ev-a1'`); n != 1 {
		t.Fatal("evidence disappeared with its finding")
	}
}

func TestRunDeletionDoesNotDestroySharedEvidence(t *testing.T) {
	fx := newEvidenceFixture(t)
	insertEvidence(t, fx.dsn, "ev-a1", fx.runA, fx.projectA, digestA)

	// Evidence is ON DELETE RESTRICT from runs: archiving a run must not silently
	// delete evidence that a report may still cite.
	if err := execErr(t, fx.dsn, `delete from runs where id = 'run-a'`); err == nil {
		t.Fatal("deleting a run deleted or orphaned its evidence")
	}
}

func TestFindingSeverityAndConfidenceVocabulary(t *testing.T) {
	fx := newEvidenceFixture(t)

	for _, bad := range []struct{ confidence, severity string }{
		{"maybe", "info"},
		{"hypothesis", "apocalyptic"},
	} {
		err := execErr(t, fx.dsn, `insert into findings (id, run_id, title, confidence, severity)
			values ($1, $2, 't', $3, $4)`, "f-"+bad.confidence+bad.severity, fx.runA, bad.confidence, bad.severity)
		if err == nil {
			t.Errorf("vocabulary accepted confidence=%q severity=%q", bad.confidence, bad.severity)
		}
		if err != nil && !strings.Contains(strings.ToLower(err.Error()), "check") &&
			!strings.Contains(strings.ToLower(err.Error()), "constraint") {
			t.Logf("rejected as expected: %v", err)
		}
	}
}

// TestGraphTablesExistAfterApproval replaces the earlier "absent until approved"
// guard. P2-3/P2-4 are now approved (ADR-0006 §7), so the tables must exist with
// their isolation constraints. The guard is inverted, not removed: a future
// migration that drops them would fail here.
func TestGraphTablesExistAfterApproval(t *testing.T) {
	fx := newEvidenceFixture(t)
	for _, table := range []string{"asset_nodes", "asset_edges", "exploration_nodes", "exploration_edges", "anchors"} {
		n := count(t, fx.dsn, `select count(*) from information_schema.tables
			where table_schema='public' and table_name = $1`, table)
		if n != 1 {
			t.Errorf("approved table %q is missing", table)
		}
	}

	// The isolation constraints must be present, not just the tables.
	for _, constraint := range []string{
		"asset_edges_src_fk", "asset_edges_dst_fk",
		"exploration_edges_src_fk", "exploration_edges_dst_fk",
		"anchors_exploration_fk", "anchors_asset_fk",
	} {
		n := count(t, fx.dsn, `select count(*) from pg_constraint where conname = $1`, constraint)
		if n != 1 {
			t.Errorf("isolation constraint %q is missing", constraint)
		}
	}
}
func migrateUp(dsn string) (store.MigrationStatus, error) {
	return store.MigrateUp(context.Background(), config.DB{URL: dsn, MaxConns: 2, ConnectTimeout: 5 * time.Second})
}
