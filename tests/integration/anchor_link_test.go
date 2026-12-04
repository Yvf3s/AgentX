//go:build integration

package integration

// T9 fix: record_fact and report_finding must LINK the node to its assets.
//
// Both tools accepted `asset_ids` from the beginning, but only copied the list into the
// node's properties JSON. The anchors table — which is what the coverage query and
// GET /runs/{id}/anchors read — stayed empty. Measured on the development database before
// this fix: 169 exploration nodes, 7 asset nodes, 0 anchors. Two tables of nodes with no
// link between them, which is not a dual graph.
//
// These tests drive the REAL tools through the REAL gateway against a real PostgreSQL, so
// they fail if the link is only written in the properties blob again.

import (
	"context"
	"encoding/json"
	"github.com/Yvf3s/agentx/internal/api"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/Yvf3s/agentx/internal/engine"
	"github.com/Yvf3s/agentx/internal/policy"
	"github.com/Yvf3s/agentx/internal/store"
	"github.com/Yvf3s/agentx/internal/tools"
	"github.com/Yvf3s/agentx/internal/tools/domain"
)

// jsonInt renders a numeric id for embedding in a hand-built JSON argument.
func jsonInt(v int64) string { return strconv.FormatInt(v, 10) }

// anchorFixture builds a project + run and registers the three write tools, with no Guard
// permissions beyond what those tools need. It returns the gateway and the run id.
func anchorFixture(t *testing.T) (gw *tools.Gateway, s *store.Store, dsn, projID, runID string) {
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

	projID = "proj-anchor"
	runID = "run-anchor-" + sanitize(t.Name())
	exec(t, dsn, `insert into projects (id, name) values ($1, 'anchor')`, projID)
	if _, err := engine.NewRepository(s).Create(context.Background(), runID, "anchor test", nil); err != nil {
		t.Fatalf("create run: %v", err)
	}
	exec(t, dsn, `update runs set project_id=$1 where id=$2`, projID, runID)

	reg := tools.NewToolRegistry()
	for _, mk := range []func(*store.Store) (tools.ToolDescriptor, tools.ToolHandler){
		domain.NewInsertAssets, domain.NewRecordFact, domain.NewReportFinding,
	} {
		desc, h := mk(s)
		if err := reg.Register(desc, h); err != nil {
			t.Fatalf("register %s: %v", desc.ID, err)
		}
	}

	sc, _ := policy.NewTrustedScope([]string{"demo.example.invalid", projID})
	// The three write tools are RunScoped in production (cmd/agent/run.go
	// shippedTargetKeys): ADR-0005 rule 6 refuses a non-read tool that declares no target,
	// so omitting these entries makes the Guard deny every write. The test must run the
	// SHIPPED configuration, not a looser one.
	guard, err := policy.NewGuard(policy.GuardOptions{
		Scope:       sc,
		Permissions: []string{"evidence.write"},
		TargetKeys: []policy.TargetKey{
			{ToolID: domain.InsertAssetsToolID, RunScoped: true},
			{ToolID: domain.RecordFactToolID, RunScoped: true},
			{ToolID: domain.ReportFindingToolID, RunScoped: true},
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

// insertOneAsset drives insert_assets and returns the numeric id the model would cite.
func insertOneAsset(t *testing.T, gw *tools.Gateway, runID, typ, url string) int64 {
	t.Helper()
	ctx := domain.WithRunID(context.Background(), runID)
	args := json.RawMessage(`{"assets":[{"type":"` + typ + `","url":"` + url + `","status_code":200}]}`)
	res, err := gw.Execute(ctx, tools.ToolRequest{ToolID: domain.InsertAssetsToolID, Args: args, RunID: runID})
	if err != nil {
		t.Fatalf("insert_assets: %v", err)
	}
	var out struct {
		Results []struct {
			ID int64 `json:"id"`
		} `json:"results"`
	}
	if err := json.Unmarshal([]byte(res.Content), &out); err != nil {
		t.Fatalf("decode insert_assets: %v (content=%s)", err, res.Content)
	}
	if len(out.Results) != 1 || out.Results[0].ID == 0 {
		t.Fatalf("insert_assets returned no id: %s", res.Content)
	}
	return out.Results[0].ID
}

func countAnchors(t *testing.T, s *store.Store, runID string) int {
	t.Helper()
	var n int
	if err := s.Pool().QueryRow(context.Background(),
		`select count(*) from anchors where run_id = $1`, runID).Scan(&n); err != nil {
		t.Fatalf("count anchors: %v", err)
	}
	return n
}

func TestRecordFactAnchorsTheNodeToItsAssets(t *testing.T) {
	gw, s, dsn, _, runID := anchorFixture(t)
	ctx := domain.WithRunID(context.Background(), runID)
	assetID := insertOneAsset(t, gw, runID, "endpoint", "http://demo.example.invalid/login")

	args := json.RawMessage(`{"asset_ids":[` + jsonInt(assetID) + `],
		"summary":"login page returns 200 and sets a session cookie","confidence":"observed"}`)
	res, err := gw.Execute(ctx, tools.ToolRequest{ToolID: domain.RecordFactToolID, Args: args, RunID: runID})
	if err != nil {
		t.Fatalf("record_fact: %v", err)
	}
	if !strings.Contains(res.Content, `"anchored":1`) {
		t.Fatalf("record_fact did not report an anchor: %s", res.Content)
	}

	// The ROW is the assertion: properties alone would pass a content check while leaving
	// coverage blind, which is the bug this test exists to prevent.
	if got := countAnchors(t, s, runID); got != 1 {
		t.Fatalf("anchors = %d, want 1", got)
	}
	var nodeID, anchoredAsset, relation string
	if err := s.Pool().QueryRow(context.Background(), `
		select a.exploration_node_id, a.asset_id, a.relation
		  from anchors a where a.run_id = $1`, runID).Scan(&nodeID, &anchoredAsset, &relation); err != nil {
		t.Fatalf("read anchor: %v", err)
	}
	if relation != "observed_on" {
		t.Errorf("relation = %q, want observed_on", relation)
	}
	// The anchor must point at the asset insert_assets actually created, not at a copy.
	var wantAsset string
	if err := s.Pool().QueryRow(context.Background(),
		`select id from asset_nodes where seq = $1`, assetID).Scan(&wantAsset); err != nil {
		t.Fatalf("read asset: %v", err)
	}
	if anchoredAsset != wantAsset {
		t.Errorf("anchored asset = %q, want %q", anchoredAsset, wantAsset)
	}
	_ = dsn
}

func TestReportFindingAnchorsTheNodeToItsAssets(t *testing.T) {
	gw, s, _, _, runID := anchorFixture(t)
	ctx := domain.WithRunID(context.Background(), runID)
	assetID := insertOneAsset(t, gw, runID, "endpoint", "http://demo.example.invalid/upload")

	args := json.RawMessage(`{"asset_ids":[` + jsonInt(assetID) + `],
		"vulnclass":"unrestricted-file-upload","severity":"high","name":"PHP uploaded as .jpg is executed",
		"endpoint":"http://demo.example.invalid/upload","root_cause":"extension check only",
		"evidence":"POST /upload shell.php.jpg -> 200, GET /uploads/shell.php -> uid=33(www-data)"}`)
	res, err := gw.Execute(ctx, tools.ToolRequest{ToolID: domain.ReportFindingToolID, Args: args, RunID: runID})
	if err != nil {
		t.Fatalf("report_finding: %v", err)
	}
	if !strings.Contains(res.Content, `"anchored":1`) {
		t.Fatalf("report_finding did not report an anchor: %s", res.Content)
	}
	if got := countAnchors(t, s, runID); got != 1 {
		t.Fatalf("anchors = %d, want 1", got)
	}
}

// An asset id the model invented must not silently produce zero anchors: the tool says how
// many were skipped, and the fact still lands.
func TestRecordFactReportsUnknownAssetInsteadOfDroppingTheFact(t *testing.T) {
	gw, s, _, _, runID := anchorFixture(t)
	ctx := domain.WithRunID(context.Background(), runID)

	args := json.RawMessage(`{"asset_ids":[999999],
		"summary":"observed something on an asset that is not in this project"}`)
	res, err := gw.Execute(ctx, tools.ToolRequest{ToolID: domain.RecordFactToolID, Args: args, RunID: runID})
	if err != nil {
		t.Fatalf("record_fact must not fail on an unknown asset: %v", err)
	}
	if !strings.Contains(res.Content, `"anchors_skipped":1`) {
		t.Fatalf("an unknown asset must be reported as skipped: %s", res.Content)
	}
	if got := countAnchors(t, s, runID); got != 0 {
		t.Fatalf("anchors = %d, want 0 (the asset does not exist)", got)
	}
	// The observation itself is still recorded — losing real work over a bad id would be
	// the worse failure.
	var n int
	if err := s.Pool().QueryRow(context.Background(),
		`select count(*) from exploration_nodes where run_id=$1 and kind='fact'`, runID).Scan(&n); err != nil {
		t.Fatalf("count facts: %v", err)
	}
	if n != 1 {
		t.Fatalf("facts = %d, want 1", n)
	}
}

// Re-recording the same fact with the same asset is one anchor, not two: the UNIQUE
// (exploration_node_id, asset_id, relation) constraint is the real guarantee.
func TestAnchorIsIdempotent(t *testing.T) {
	gw, s, _, _, runID := anchorFixture(t)
	ctx := domain.WithRunID(context.Background(), runID)
	assetID := insertOneAsset(t, gw, runID, "endpoint", "http://demo.example.invalid/api")

	args := json.RawMessage(`{"asset_ids":[` + jsonInt(assetID) + `],"summary":"same fact twice"}`)
	for i := 0; i < 3; i++ {
		if _, err := gw.Execute(ctx,
			tools.ToolRequest{ToolID: domain.RecordFactToolID, Args: args, RunID: runID}); err != nil {
			t.Fatalf("record_fact attempt %d: %v", i, err)
		}
	}
	if got := countAnchors(t, s, runID); got != 1 {
		t.Fatalf("anchors = %d, want 1 after three identical recordings", got)
	}
}

func TestStoredAnchorIsVisibleThroughAPI(t *testing.T) {
	fx := newAPIFixture(t)
	resp, body := fx.do(t, http.MethodPost, "/api/v1/runs", `{"goal":"review a stored observation","project_id":"proj-default"}`)
	var run api.RunDTO
	if resp.StatusCode != http.StatusCreated || json.Unmarshal(body, &run) != nil || run.ID == "" {
		t.Fatalf("create test run: status=%d body=%s", resp.StatusCode, body)
	}
	ctx := domain.WithRunID(context.Background(), run.ID)
	exec(t, fx.dsn, `insert into asset_nodes (id,project_id,kind,key) values ('asset-review','proj-default','domain','example.invalid')`)
	var seq int64
	if err := fx.store.Pool().QueryRow(ctx, `select seq from asset_nodes where id='asset-review'`).Scan(&seq); err != nil {
		t.Fatal(err)
	}
	_, record := domain.NewRecordFact(fx.store)
	if _, err := record.Execute(ctx, tools.Arguments(`{"summary":"offline inventory review","asset_ids":[`+jsonInt(seq)+`]}`)); err != nil {
		t.Fatal(err)
	}
	resp, body = fx.do(t, http.MethodGet, "/api/v1/runs/"+run.ID+"/anchors", "")
	var result api.ListResponse[api.AnchorDTO]
	if resp.StatusCode != http.StatusOK || json.Unmarshal(body, &result) != nil || len(result.Items) != 1 {
		t.Fatalf("read anchors: status=%d body=%s", resp.StatusCode, body)
	}
	a := result.Items[0]
	if a.RunID != run.ID || a.AssetID != "asset-review" || a.ProjectID != "proj-default" || a.Relation != "observed_on" || a.ExplorationNodeID == "" {
		t.Fatalf("unexpected anchor: %+v", a)
	}
}
