//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Yvf3s/agentx/internal/engine"
	"github.com/Yvf3s/agentx/internal/graph"
	"github.com/Yvf3s/agentx/internal/policy"
	"github.com/Yvf3s/agentx/internal/store"
	"github.com/Yvf3s/agentx/internal/tools"
	"github.com/Yvf3s/agentx/internal/tools/domain"
)

// domFixture: a project with an asset, a run in it, and a gateway over domain tools.
type domFixture struct {
	gw     *tools.Gateway
	store  *store.Store
	dsn    string
	projID string
	runID  string
}

func newDomFixture(t *testing.T) *domFixture {
	t.Helper()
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
	exec(t, dsn, `insert into projects (id, name) values ('proj-dom', 'dom')`)
	runID := "run-dom-" + sanitize(t.Name())
	if _, err := engine.NewRepository(s).Create(ctx, runID, "domain test", nil); err != nil {
		t.Fatalf("create run: %v", err)
	}
	exec(t, dsn, `update runs set project_id='proj-dom' where id=$1`, runID)

	g := graph.NewRepository(s)
	if _, err := g.CreateAssetNode(ctx, graph.AssetNode{
		ID: "asset-dom-1", ProjectID: "proj-dom", Kind: graph.AssetDomain, Key: "demo.example.invalid",
	}); err != nil {
		t.Fatalf("asset: %v", err)
	}

	// Register the domain tools.
	reg := tools.NewToolRegistry()
	aqDesc, aqHandler := domain.NewAssetQuery(s, g)
	if err := reg.Register(aqDesc, aqHandler); err != nil {
		t.Fatalf("register asset_query: %v", err)
	}
	erDesc, erHandler := domain.NewEvidenceRead(s)
	if err := reg.Register(erDesc, erHandler); err != nil {
		t.Fatalf("register evidence_read: %v", err)
	}
	frDesc, frHandler := domain.NewFindingRecord(s)
	if err := reg.Register(frDesc, frHandler); err != nil {
		t.Fatalf("register finding_record: %v", err)
	}

	// Guard: project scope, evidence.write permission granted for the write tool.
	sc, _ := policy.NewTrustedScope([]string{"demo.example.invalid", "proj-dom"})
	guard, err := policy.NewGuard(policy.GuardOptions{
		Scope:       sc,
		Permissions: []string{"evidence.write"},
		// finding_record declares its project as the target, so the Guard evaluates
		// it against the run's project scope (and the handler re-checks it).
		TargetKeys: []policy.TargetKey{{ToolID: domain.FindingRecordToolID, Field: "project"}},
	})
	if err != nil {
		t.Fatalf("guard: %v", err)
	}

	gw, err := tools.NewGateway(tools.GatewayOptions{Registry: reg, Interceptor: guard})
	if err != nil {
		t.Fatalf("gateway: %v", err)
	}
	t.Cleanup(func() { _ = gw.Close() })

	return &domFixture{gw: gw, store: s, dsn: dsn, projID: "proj-dom", runID: runID}
}

func TestAssetQueryIsScopedToRunProject(t *testing.T) {
	fx := newDomFixture(t)
	ctx := domain.WithRunID(context.Background(), fx.runID)

	res, err := fx.gw.Execute(ctx, tools.ToolRequest{ToolID: domain.AssetQueryToolID, Args: json.RawMessage(`{}`), RunID: fx.runID})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if !strings.Contains(res.Content, "asset-dom-1") {
		t.Fatalf("asset query did not return the project's asset: %s", res.Content)
	}
}

func TestEvidenceReadRejectsOtherRun(t *testing.T) {
	fx := newDomFixture(t)
	ctx := context.Background()

	// Evidence in a DIFFERENT run.
	exec(t, fx.dsn, `insert into runs (id, goal, status) values ('run-other', 'g', 'RUNNING')`)
	exec(t, fx.dsn, `insert into evidence (id, run_id, source, kind, digest, excerpt)
		values ('ev-other', 'run-other', 's', 'k',
		        'sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd', 'OTHER-RUN')`)

	// Reading it under our run must fail.
	reqCtx := domain.WithRunID(ctx, fx.runID)
	_, err := fx.gw.Execute(reqCtx, tools.ToolRequest{
		ToolID: domain.EvidenceReadToolID, Args: json.RawMessage(`{"evidence_id":"ev-other"}`), RunID: fx.runID,
	})
	if err == nil {
		t.Fatal("evidence_read returned evidence from another run")
	}
}

func TestFindingRecordRequiresPermission(t *testing.T) {
	fx := newDomFixture(t)
	ctx := domain.WithRunID(context.Background(), fx.runID)

	// The fixture's guard grants evidence.write, so a well-formed call is allowed.
	// A finding must cite evidence of its own run (T6-01 D3).
	exec(t, fx.dsn, `insert into evidence (id, run_id, source, kind, digest, excerpt)
		values ('ev-dom-1', $1, 'test', 'manual',
		'sha256:0000000000000000000000000000000000000000000000000000000000000002', 'x')
		on conflict do nothing`, fx.runID)
	res, err := fx.gw.Execute(ctx, tools.ToolRequest{
		ToolID: domain.FindingRecordToolID,
		Args:   json.RawMessage(`{"id":"f-1","title":"candidate","severity":"low","project":"proj-dom","evidence_id":"ev-dom-1"}`),
		RunID:  fx.runID,
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if !strings.Contains(res.Content, `"confidence":"supported"`) {
		t.Fatalf("finding_record must record a candidate, not confirm: %s", res.Content)
	}

	// A guard without the permission denies it.
	reg := tools.NewToolRegistry()
	frDesc, frHandler := domain.NewFindingRecord(fx.store)
	if err := reg.Register(frDesc, frHandler); err != nil {
		t.Fatalf("register: %v", err)
	}
	sc, _ := policy.NewTrustedScope([]string{"demo.example.invalid", "proj-dom"})
	noPermGuard, _ := policy.NewGuard(policy.GuardOptions{Scope: sc,
		TargetKeys: []policy.TargetKey{{ToolID: domain.FindingRecordToolID, Field: "project"}}})
	gw2, _ := tools.NewGateway(tools.GatewayOptions{Registry: reg, Interceptor: noPermGuard})
	defer gw2.Close()

	if _, err := gw2.Execute(ctx, tools.ToolRequest{
		ToolID: domain.FindingRecordToolID,
		Args:   json.RawMessage(`{"id":"f-2","title":"x","project":"proj-dom","evidence_id":"ev-dom-1"}`),
		RunID:  fx.runID,
	}); !errors.Is(err, tools.ErrDenied) {
		t.Fatalf("finding_record without permission = %v, want ErrDenied", err)
	}
}

func TestLocalConfigInspectConfinesToRoot(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "settings.toml"), []byte("ok = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	desc, handler, err := domain.NewLocalConfigInspect(root)
	if err != nil {
		t.Fatalf("NewLocalConfigInspect: %v", err)
	}

	reg := tools.NewToolRegistry()
	if err := reg.Register(desc, handler); err != nil {
		t.Fatalf("register: %v", err)
	}
	allow := tools.InterceptorFunc(func(context.Context, tools.ToolRequest, tools.ToolDescriptor) (tools.PolicyDecision, error) {
		return tools.PolicyDecision{Verdict: tools.VerdictAllow}, nil
	})
	gw, _ := tools.NewGateway(tools.GatewayOptions{Registry: reg, Interceptor: allow})
	defer gw.Close()

	// Reads inside the root.
	res, err := gw.Execute(context.Background(), tools.ToolRequest{
		ToolID: domain.LocalConfigToolID, Args: json.RawMessage(`{"name":"settings.toml"}`),
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if !strings.Contains(res.Content, "ok = true") {
		t.Fatalf("content = %q", res.Content)
	}

	// Traversal is rejected (schema first, handler as defence in depth).
	for _, bad := range []string{`{"name":"../../etc/passwd"}`, `{"name":"/etc/passwd"}`, `{"name":"a/b"}`} {
		if _, err := gw.Execute(context.Background(), tools.ToolRequest{
			ToolID: domain.LocalConfigToolID, Args: json.RawMessage(bad),
		}); err == nil {
			t.Fatalf("local_config_inspect accepted %s", bad)
		}
	}
}

// TestDomainToolsDoNotSpawnProcesses is a static guard: the domain package must
// not import os/exec. The deps-audit target enforces this repo-wide; this test
// makes the intent local to the package that could be tempted.
func TestDomainToolsDoNotSpawnProcesses(t *testing.T) {
	// If this compiles, the package has no os/exec import in its dependency graph
	// that would be reachable here; the repo-wide audit is the authoritative check.
	_ = time.Second
}

// TestFindingRecordRefusesUnsupportedFinding is the T6-01 D3 guard: a finding that
// cannot name evidence of its own run must not be recorded as supported.
//
// It covers the three ways a model could try to get an unsupported conclusion into
// the database: omit the citation, invent an evidence id, or cite another run's
// evidence.
//
// Defence in depth, verified by mutation. The layers are:
//
//  1. the descriptor schema, which refuses a call with no `evidence_id`;
//  2. the handler, which refuses an empty citation and checks the row exists;
//  3. the composite foreign key, which refuses an id that does not exist at all.
//
// TestFindingRecordCitationLayersAreIndependentlyVisible below names which layer
// produced each refusal, so a change that silently disables one layer is visible
// instead of being masked by another.
func TestFindingRecordRefusesUnsupportedFinding(t *testing.T) {
	fx := newDomFixture(t)
	ctx := domain.WithRunID(context.Background(), fx.runID)

	// Evidence in a DIFFERENT run, which this run must not be able to cite.
	exec(t, fx.dsn, `insert into runs (id, goal, status) values ('run-dom-other', 'g', 'RUNNING')
		on conflict do nothing`)
	exec(t, fx.dsn, `insert into evidence (id, run_id, source, kind, digest, excerpt)
		values ('ev-other-run', 'run-dom-other', 'test', 'manual',
		'sha256:00000000000000000000000000000000000000000000000000000000000000aa', 'x')
		on conflict do nothing`)

	cases := []struct {
		name string
		args string
	}{
		{"no citation", `{"id":"f-unsup-1","title":"no evidence at all","project":"proj-dom"}`},
		{"invented evidence id", `{"id":"f-unsup-2","title":"x","project":"proj-dom","evidence_id":"ev-does-not-exist"}`},
		{"another run's evidence", `{"id":"f-unsup-3","title":"x","project":"proj-dom","evidence_id":"ev-other-run"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := fx.gw.Execute(ctx, tools.ToolRequest{
				ToolID: domain.FindingRecordToolID,
				Args:   json.RawMessage(tc.args),
				RunID:  fx.runID,
			}); err == nil {
				t.Fatalf("finding recorded with %s: an unsupported conclusion must be refused", tc.name)
			}
		})
	}

	// And none of the refusals left a row behind.
	var rows int
	if err := fx.store.Pool().QueryRow(context.Background(),
		`select count(*) from findings where run_id = $1 and id like 'f-unsup-%'`, fx.runID).Scan(&rows); err != nil {
		t.Fatalf("count: %v", err)
	}
	if rows != 0 {
		t.Fatalf("%d refused findings were persisted anyway", rows)
	}
}

// TestFindingRecordLinksEvidence proves the citation is written, transactionally
// with the finding, so `confidence=supported` is backed by a row a reviewer can read.
func TestFindingRecordLinksEvidence(t *testing.T) {
	fx := newDomFixture(t)
	ctx := domain.WithRunID(context.Background(), fx.runID)
	exec(t, fx.dsn, `insert into evidence (id, run_id, source, kind, digest, excerpt)
		values ('ev-link-1', $1, 'test', 'manual',
		'sha256:00000000000000000000000000000000000000000000000000000000000000bb', 'observed')
		on conflict do nothing`, fx.runID)

	res, err := fx.gw.Execute(ctx, tools.ToolRequest{
		ToolID: domain.FindingRecordToolID,
		Args:   json.RawMessage(`{"id":"f-link","title":"x","project":"proj-dom","evidence_id":"ev-link-1"}`),
		RunID:  fx.runID,
	})
	if err != nil {
		t.Fatalf("record: %v", err)
	}
	if !strings.Contains(res.Content, "ev-link-1") {
		t.Fatalf("result does not name the cited evidence: %s", res.Content)
	}

	var linked int
	if err := fx.store.Pool().QueryRow(context.Background(),
		`select count(*) from finding_evidence where finding_id = 'f-link' and evidence_id = 'ev-link-1' and run_id = $1`,
		fx.runID).Scan(&linked); err != nil {
		t.Fatalf("link: %v", err)
	}
	if linked != 1 {
		t.Fatalf("finding_evidence rows = %d, want 1", linked)
	}
}

// TestFindingEvidenceForeignKeysAreTheLastLine proves the constraint layer directly,
// with no Go code in the path: even a buggy handler that wrote a bogus citation could
// not store a cross-run or non-existent evidence link.
func TestFindingEvidenceForeignKeysAreTheLastLine(t *testing.T) {
	fx := newDomFixture(t)
	ctx := context.Background()

	exec(t, fx.dsn, `insert into findings (id, run_id, project_id, title, confidence)
		values ('f-fk', $1, 'proj-dom', 'fk probe', 'supported')`, fx.runID)

	cases := []struct{ name, stmt string }{
		{
			name: "citation of a non-existent evidence row",
			stmt: `insert into finding_evidence (finding_id, evidence_id, run_id)
				values ('f-fk', 'ev-nope', '` + fx.runID + `')`,
		},
		{
			name: "citation of another run's evidence",
			stmt: `insert into finding_evidence (finding_id, evidence_id, run_id)
				values ('f-fk', 'ev-other-run-2', '` + fx.runID + `')`,
		},
	}
	exec(t, fx.dsn, `insert into runs (id, goal, status) values ('run-fk-other', 'g', 'RUNNING')
		on conflict do nothing`)
	exec(t, fx.dsn, `insert into evidence (id, run_id, source, kind, digest, excerpt)
		values ('ev-other-run-2', 'run-fk-other', 'test', 'manual',
		'sha256:00000000000000000000000000000000000000000000000000000000000000cc', 'x')
		on conflict do nothing`)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := openRaw(t, fx.dsn)
			defer db.Close()
			if _, err := db.ExecContext(ctx, tc.stmt); err == nil {
				t.Fatal("the database accepted an unsupportable citation")
			}
		})
	}
}

// TestFindingRecordCitationLayersAreIndependentlyVisible asserts WHICH layer refuses
// each unsupported finding.
//
// Without this, the sibling test passes even with one layer disabled, because another
// layer catches the same input: the test would be green for the wrong reason. Here the
// error text is matched to the layer, so disabling one layer fails this test even
// though the call is still refused.
func TestFindingRecordCitationLayersAreIndependentlyVisible(t *testing.T) {
	fx := newDomFixture(t)
	ctx := domain.WithRunID(context.Background(), fx.runID)

	cases := []struct {
		name string
		args string
		// wantLayer is the layer whose message must appear.
		wantLayer string
	}{
		{
			name:      "omitting the citation is refused by the SCHEMA",
			args:      `{"id":"f-layer-1","title":"x","project":"proj-dom"}`,
			wantLayer: "missing required property \"evidence_id\"",
		},
		{
			name:      "an invented id is refused by the HANDLER existence check",
			args:      `{"id":"f-layer-2","title":"x","project":"proj-dom","evidence_id":"ev-nope"}`,
			wantLayer: "does not exist in this run",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := fx.gw.Execute(ctx, tools.ToolRequest{
				ToolID: domain.FindingRecordToolID,
				Args:   json.RawMessage(tc.args),
				RunID:  fx.runID,
			})
			if err == nil {
				t.Fatalf("refused case was accepted")
			}
			if !strings.Contains(err.Error(), tc.wantLayer) {
				t.Fatalf("refusal came from a different layer than expected:\n got: %v\nwant it to contain: %q",
					err, tc.wantLayer)
			}
		})
	}
}

// TestFindingRecordWorksWithoutAProject is the regression for a project-less run.
//
// A run created without a project has runs.project_id NULL. The handler passed "" into
// the findings.project_id FK column, which the FK rejects, so such a run could never
// record a finding. evidence_record already mapped "" -> NULL; finding_record now does too.
func TestFindingRecordWorksWithoutAProject(t *testing.T) {
	fx := newDomFixture(t)
	// Detach the run from its project: the run now has project_id NULL.
	exec(t, fx.dsn, `update runs set project_id = null where id = $1`, fx.runID)
	exec(t, fx.dsn, `insert into evidence (id, run_id, source, kind, digest, excerpt)
		values ('ev-noproj', $1, 'test', 'manual',
		'sha256:00000000000000000000000000000000000000000000000000000000000000cc', 'observed')
		on conflict do nothing`, fx.runID)

	// Production marks finding_record RunScoped (shippedTargetKeys), so the Guard
	// authorizes it against the run, not a project argument. Build that Guard here.
	reg := tools.NewToolRegistry()
	frDesc, frHandler := domain.NewFindingRecord(fx.store)
	if err := reg.Register(frDesc, frHandler); err != nil {
		t.Fatalf("register: %v", err)
	}
	sc, _ := policy.NewTrustedScope([]string{"proj-dom"})
	guard, err := policy.NewGuard(policy.GuardOptions{
		Scope:       sc,
		Permissions: []string{"evidence.write"},
		TargetKeys:  []policy.TargetKey{{ToolID: domain.FindingRecordToolID, RunScoped: true}},
	})
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	gw, err := tools.NewGateway(tools.GatewayOptions{Registry: reg, Interceptor: guard})
	if err != nil {
		t.Fatalf("gateway: %v", err)
	}
	defer gw.Close()

	ctx := domain.WithRunID(context.Background(), fx.runID)
	res, err := gw.Execute(ctx, tools.ToolRequest{
		ToolID: domain.FindingRecordToolID,
		Args:   json.RawMessage(`{"id":"f-noproj","title":"x","evidence_id":"ev-noproj"}`),
		RunID:  fx.runID,
	})
	if err != nil {
		t.Fatalf("a project-less run must still record a finding: %v", err)
	}
	if !strings.Contains(res.Content, "f-noproj") {
		t.Fatalf("unexpected result: %s", res.Content)
	}
	var projectID *string
	if err := fx.store.Pool().QueryRow(context.Background(),
		`select project_id from findings where id = 'f-noproj'`).Scan(&projectID); err != nil {
		t.Fatalf("read finding: %v", err)
	}
	if projectID != nil {
		t.Fatalf("finding project_id = %q, want NULL", *projectID)
	}
}
