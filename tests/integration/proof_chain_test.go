//go:build integration

package integration

// P0: a VERIFIED goal must be traceable to the observation that proved it.
//
// THE DEFECT THESE TESTS PIN
// --------------------------
// prove_goal wrote exploration_edges(src = evidence node, dst = goals.id, rel = 'proves').
// exploration_edges has a composite foreign key (dst_id, run_id) -> exploration_nodes, and a
// goal had no node, so EVERY proves edge was rejected by the database. The writer does not
// fail the proof on an edge error (the verdict already landed), so the rejection only showed
// up inside the tool result. Measured on the development database: 12 VERIFIED goals and 0
// rows in exploration_edges — the audit edge the whole design rests on had never been
// written once.
//
// These tests drive the REAL tools against real PostgreSQL and assert on ROWS, because the
// existing unit test only greps the source for the string 'proves' and passed throughout.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Yvf3s/agentx/internal/api"
	"github.com/Yvf3s/agentx/internal/approval"
	"github.com/Yvf3s/agentx/internal/control"
	"github.com/Yvf3s/agentx/internal/engine"
	"github.com/Yvf3s/agentx/internal/events"
	"github.com/Yvf3s/agentx/internal/graph"
	"github.com/Yvf3s/agentx/internal/policy"
	"github.com/Yvf3s/agentx/internal/store"
	"github.com/Yvf3s/agentx/internal/tools"
	"github.com/Yvf3s/agentx/internal/tools/domain"
	"github.com/Yvf3s/agentx/internal/work"
)

// proofFixture builds a project + run and registers the goal/evidence tools.
func proofFixture(t *testing.T) (gw *tools.Gateway, s *store.Store, dsn, projID, runID string) {
	t.Helper()
	dsn = testDSN(t)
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

	projID = "proj-proof"
	runID = "run-proof-" + sanitize(t.Name())
	exec(t, dsn, `insert into projects (id, name) values ($1, 'proof')`, projID)
	if _, err := engine.NewRepository(s).Create(context.Background(), runID, "proof test", nil); err != nil {
		t.Fatalf("create run: %v", err)
	}
	exec(t, dsn, `update runs set project_id=$1 where id=$2`, projID, runID)

	reg := tools.NewToolRegistry()
	for _, mk := range []func(*store.Store) (tools.ToolDescriptor, tools.ToolHandler){
		domain.NewSetGoals, domain.NewProveGoal, domain.NewRecordFact, domain.NewInsertAssets,
	} {
		desc, h := mk(s)
		if err := reg.Register(desc, h); err != nil {
			t.Fatalf("register %s: %v", desc.ID, err)
		}
	}
	sc, _ := policy.NewTrustedScope([]string{"demo.example.invalid", projID})
	guard, err := policy.NewGuard(policy.GuardOptions{
		Scope:       sc,
		Permissions: []string{"evidence.write"},
		TargetKeys: []policy.TargetKey{
			{ToolID: domain.SetGoalsToolID, RunScoped: true},
			{ToolID: domain.ProveGoalToolID, RunScoped: true},
			{ToolID: domain.RecordFactToolID, RunScoped: true},
			{ToolID: domain.InsertAssetsToolID, RunScoped: true},
		},
	})
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	gw, err = tools.NewGateway(tools.GatewayOptions{Registry: reg, Interceptor: guard})
	if err != nil {
		t.Fatalf("gateway: %v", err)
	}
	t.Cleanup(func() { _ = gw.Close() })
	return gw, s, dsn, projID, runID
}

// newAPIFixtureOver builds an authenticated API server over an ALREADY-migrated database,
// without resetting the schema. The proof tests need this: they create rows through the real
// tools first, then read them back over HTTP, and a reset in between would erase the run.
func newAPIFixtureOver(t *testing.T, dsn string) *apiFixture {
	t.Helper()
	db := testDBConfig(dsn)
	s, err := store.Open(context.Background(), db)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(s.Close)

	srv, err := api.New(api.Deps{
		Store:     s,
		Engine:    engine.NewRepository(s),
		Work:      work.NewRepository(s),
		Graph:     graph.NewRepository(s),
		Control:   control.NewRepository(s),
		Approvals: approval.NewRepository(s),
		Events:    events.NewRepository(s),
		Runner:    &noopRunner{},
		Sessions:  api.NewSessionStore(time.Hour),
	})
	if err != nil {
		t.Fatalf("api.New: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	fx := &apiFixture{srv: ts, store: s, dsn: dsn, client: ts.Client()}
	fx.token = fx.login(t)
	return fx
}

func execTool(t *testing.T, gw *tools.Gateway, runID, toolID, args string) string {
	t.Helper()
	ctx := domain.WithRunID(context.Background(), runID)
	res, err := gw.Execute(ctx, tools.ToolRequest{ToolID: toolID, Args: json.RawMessage(args), RunID: runID})
	if err != nil {
		t.Fatalf("%s: %v", toolID, err)
	}
	return res.Content
}

// TestProveGoalWritesAProvesEdgeThatTheDatabaseAccepts is the regression that matters: the
// edge row must EXIST, not merely be attempted.
func TestProveGoalWritesAProvesEdgeThatTheDatabaseAccepts(t *testing.T) {
	gw, s, _, _, runID := proofFixture(t)

	execTool(t, gw, runID, domain.SetGoalsToolID, `{"text":"拿到 demo.example.invalid 的 flag"}`)
	factOut := execTool(t, gw, runID, domain.RecordFactToolID,
		`{"summary":"flag captured: DEMO{proof}","evidence":"GET /flag -> DEMO{proof}","confidence":"observed"}`)
	var fact struct {
		FactID int64 `json:"fact_id"`
	}
	if err := json.Unmarshal([]byte(factOut), &fact); err != nil || fact.FactID == 0 {
		t.Fatalf("record_fact: %s", factOut)
	}

	var goalSeq int64
	if err := s.Pool().QueryRow(context.Background(),
		`select seq from goals where run_id=$1`, runID).Scan(&goalSeq); err != nil {
		t.Fatalf("read goal seq: %v", err)
	}
	proofOut := execTool(t, gw, runID, domain.ProveGoalToolID,
		`{"goal_id":`+jsonInt(goalSeq)+`,"evidence_id":`+jsonInt(fact.FactID)+`}`)
	if !strings.Contains(proofOut, `"verdict":"verified"`) {
		t.Fatalf("prove_goal did not verify: %s", proofOut)
	}
	// The old code reported the rejection here instead of failing, which is exactly why the
	// gap survived: the proof landed and the audit edge silently did not.
	if strings.Contains(proofOut, "proves_edge_error") {
		t.Fatalf("the proves edge was rejected: %s", proofOut)
	}

	var edges int
	if err := s.Pool().QueryRow(context.Background(),
		`select count(*) from exploration_edges where run_id=$1 and relation='proves'`, runID).Scan(&edges); err != nil {
		t.Fatalf("count edges: %v", err)
	}
	if edges != 1 {
		t.Fatalf("proves edges = %d, want 1", edges)
	}

	// The destination must be the goal's NODE, and the source the citing fact node.
	var src, dst string
	if err := s.Pool().QueryRow(context.Background(),
		`select src_id, dst_id from exploration_edges where run_id=$1 and relation='proves'`, runID).Scan(&src, &dst); err != nil {
		t.Fatalf("read edge: %v", err)
	}
	var wantDst string
	if err := s.Pool().QueryRow(context.Background(),
		`select id from exploration_nodes where run_id=$1 and kind='goal'`, runID).Scan(&wantDst); err != nil {
		t.Fatalf("goal node missing: %v", err)
	}
	if dst != wantDst {
		t.Fatalf("edge dst = %q, want the goal node %q", dst, wantDst)
	}
	if src == "" {
		t.Fatal("edge src is empty")
	}
}

// TestProofsEndpointTracesGoalToObservationAndAsset drives the HTTP endpoint an operator
// would use: goal -> cited observation -> the asset it was observed on.
func TestProofsEndpointTracesGoalToObservationAndAsset(t *testing.T) {
	gw, s, dsn, _, runID := proofFixture(t)

	execTool(t, gw, runID, domain.SetGoalsToolID, `{"text":"拿到 demo.example.invalid 的 flag"}`)
	assetOut := execTool(t, gw, runID, domain.InsertAssetsToolID,
		`{"assets":[{"type":"endpoint","url":"http://demo.example.invalid/flag","status_code":200}]}`)
	var assets struct {
		Results []struct {
			ID int64 `json:"id"`
		} `json:"results"`
	}
	if err := json.Unmarshal([]byte(assetOut), &assets); err != nil || len(assets.Results) != 1 {
		t.Fatalf("insert_assets: %s", assetOut)
	}
	factOut := execTool(t, gw, runID, domain.RecordFactToolID,
		`{"asset_ids":[`+jsonInt(assets.Results[0].ID)+`],"summary":"flag captured: DEMO{proof}",
		  "evidence":"GET /flag -> DEMO{proof}","confidence":"observed"}`)
	var fact struct {
		FactID int64 `json:"fact_id"`
	}
	if err := json.Unmarshal([]byte(factOut), &fact); err != nil || fact.FactID == 0 {
		t.Fatalf("record_fact: %s", factOut)
	}
	var goalSeq int64
	if err := s.Pool().QueryRow(context.Background(),
		`select seq from goals where run_id=$1`, runID).Scan(&goalSeq); err != nil {
		t.Fatalf("goal seq: %v", err)
	}
	execTool(t, gw, runID, domain.ProveGoalToolID,
		`{"goal_id":`+jsonInt(goalSeq)+`,"evidence_id":`+jsonInt(fact.FactID)+`}`)

	// Now read it the way an operator does.
	fx := newAPIFixtureOver(t, dsn)
	resp, body := fx.do(t, http.MethodGet, "/api/v1/runs/"+runID+"/proofs", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("proofs = %d: %s", resp.StatusCode, body)
	}
	var out struct {
		Items []api.ProofDTO `json:"items"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode proofs: %v (%s)", err, body)
	}
	if len(out.Items) != 1 {
		t.Fatalf("proofs = %d, want 1: %s", len(out.Items), body)
	}
	p := out.Items[0]
	if p.Trace != "traceable" {
		t.Fatalf("trace = %q (%s), want traceable", p.Trace, p.Note)
	}
	if !p.ProvesEdge {
		t.Error("the proves edge should be reported as present")
	}
	if p.Source == nil || p.Source.Seq != fact.FactID {
		t.Fatalf("source = %+v, want the citing fact %d", p.Source, fact.FactID)
	}
	if p.Source.Excerpt == "" {
		t.Error("the observation excerpt must be shown, or the operator cannot judge it")
	}
	if len(p.Assets) != 1 || p.Assets[0].Key == "" {
		t.Fatalf("assets = %+v, want the observed endpoint", p.Assets)
	}
}

// A goal whose citation does not resolve must be reported as such, not smoothed over.
func TestProofsEndpointFlagsAnUnresolvableCitation(t *testing.T) {
	_, s, dsn, _, runID := proofFixture(t)
	exec(t, dsn, `insert into goals (id, run_id, goal_key, description, status, verified_evidence)
		values ('goal-hist', $1, 'legacy', 'a goal from before the fix', 'VERIFIED', '99999')`, runID)

	fx := newAPIFixtureOver(t, dsn)
	resp, body := fx.do(t, http.MethodGet, "/api/v1/runs/"+runID+"/proofs", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("proofs = %d: %s", resp.StatusCode, body)
	}
	var out struct {
		Items []api.ProofDTO `json:"items"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(out.Items) != 1 || out.Items[0].Trace != "unresolved" {
		t.Fatalf("want one unresolved proof, got %s", body)
	}
	if out.Items[0].Note == "" {
		t.Error("an unresolved trace must explain itself")
	}
	_ = s
}

// TestVerifiedGoalIsNotUnverifiedByALaterBadCitation pins the monotonicity rule with a real
// database instead of by grepping the source.
//
// The original guard for this read goalstools.go and looked for a status comparison — it
// would have passed no matter what the handler actually did with a bad citation. The rule
// itself matters: a run once lost a captured flag because a third prove_goal call cited a
// node from another run and reset the verdict to INSUFFICIENT.
func TestVerifiedGoalIsNotUnverifiedByALaterBadCitation(t *testing.T) {
	gw, s, _, _, runID := proofFixture(t)

	execTool(t, gw, runID, domain.SetGoalsToolID, `{"text":"拿到 demo.example.invalid 的 flag"}`)
	factOut := execTool(t, gw, runID, domain.RecordFactToolID,
		`{"summary":"flag captured: DEMO{mono}","evidence":"GET /flag -> DEMO{mono}","confidence":"observed"}`)
	var fact struct {
		FactID int64 `json:"fact_id"`
	}
	if err := json.Unmarshal([]byte(factOut), &fact); err != nil || fact.FactID == 0 {
		t.Fatalf("record_fact: %s", factOut)
	}
	var goalSeq int64
	if err := s.Pool().QueryRow(context.Background(),
		`select seq from goals where run_id=$1`, runID).Scan(&goalSeq); err != nil {
		t.Fatalf("goal seq: %v", err)
	}

	// Verify with real evidence.
	execTool(t, gw, runID, domain.ProveGoalToolID,
		`{"goal_id":`+jsonInt(goalSeq)+`,"evidence_id":`+jsonInt(fact.FactID)+`}`)

	// Now cite a node that does not exist. The verdict must survive.
	bad := execTool(t, gw, runID, domain.ProveGoalToolID,
		`{"goal_id":`+jsonInt(goalSeq)+`,"evidence_id":999999}`)
	if strings.Contains(bad, `"verdict":"insufficient"`) {
		t.Fatalf("a bad citation downgraded a verified goal: %s", bad)
	}

	var status string
	if err := s.Pool().QueryRow(context.Background(),
		`select status from goals where run_id=$1`, runID).Scan(&status); err != nil {
		t.Fatalf("read status: %v", err)
	}
	if status != "VERIFIED" {
		t.Fatalf("status = %q, want VERIFIED (a bad call is not new information)", status)
	}
}
