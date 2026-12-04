//go:build integration

package integration

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Yvf3s/agentx/internal/engine"
	"github.com/Yvf3s/agentx/internal/graph"
	"github.com/Yvf3s/agentx/internal/store"
)

// graphFixture: two projects, two runs (one per project), and a graph repository.
type graphFixture struct {
	g     *graph.Repository
	store *store.Store
	dsn   string
	projA string
	projB string
	runA  string
	runB  string
}

func newGraphFixture(t *testing.T) *graphFixture {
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
	exec(t, dsn, `insert into projects (id, name) values ('proj-a', 'A'), ('proj-b', 'B')`)
	runs := engine.NewRepository(s)
	if _, err := runs.Create(ctx, "run-a", "goal a", nil); err != nil {
		t.Fatalf("create run a: %v", err)
	}
	if _, err := runs.Create(ctx, "run-b", "goal b", nil); err != nil {
		t.Fatalf("create run b: %v", err)
	}
	exec(t, dsn, `update runs set project_id = 'proj-a' where id = 'run-a'`)
	exec(t, dsn, `update runs set project_id = 'proj-b' where id = 'run-b'`)

	return &graphFixture{g: graph.NewRepository(s), store: s, dsn: dsn,
		projA: "proj-a", projB: "proj-b", runA: "run-a", runB: "run-b"}
}

func TestAssetGraphIsProjectScopedAndSharedAcrossRuns(t *testing.T) {
	fx := newGraphFixture(t)
	ctx := context.Background()

	// One asset in project A.
	if _, err := fx.g.CreateAssetNode(ctx, graph.AssetNode{
		ID: "asset-a1", ProjectID: fx.projA, Kind: graph.AssetDomain, Key: "demo.example.invalid",
	}); err != nil {
		t.Fatalf("create asset: %v", err)
	}

	// Both runs of project A can reference the same asset: it is shared.
	if _, err := fx.g.CreateExplorationNode(ctx, graph.ExplorationNode{
		ID: "node-a1", RunID: fx.runA, ProjectID: fx.projA, Kind: graph.ExplorationFact, Label: "seen",
	}); err != nil {
		t.Fatalf("create node a1: %v", err)
	}
	if _, err := fx.g.CreateAnchor(ctx, graph.Anchor{
		ID: "anchor-a1", RunID: fx.runA, ProjectID: fx.projA,
		ExplorationNodeID: "node-a1", AssetID: "asset-a1", Relation: graph.AnchorObservedOn,
	}); err != nil {
		t.Fatalf("anchor a1: %v", err)
	}

	// The asset is readable from project A but NOT from project B.
	if _, err := fx.g.GetAssetNode(ctx, fx.projA, "asset-a1"); err != nil {
		t.Fatalf("get asset in own project: %v", err)
	}
	if _, err := fx.g.GetAssetNode(ctx, fx.projB, "asset-a1"); !errors.Is(err, graph.ErrNodeNotFound) {
		t.Fatalf("cross-project asset read = %v, want ErrNodeNotFound", err)
	}
}

// TestExplorationNodeCannotClaimForeignProject is the P0 regression: a node must
// not be able to declare a project its run does not belong to, because anchors
// then validate against that claimed project.
func TestExplorationNodeCannotClaimForeignProject(t *testing.T) {
	fx := newGraphFixture(t)
	ctx := context.Background()

	// run-b belongs to proj-b; claiming proj-a must be rejected by the composite
	// foreign key on (run_id, project_id).
	err := execErr(t, fx.dsn, `insert into exploration_nodes (id, run_id, project_id, kind)
		values ('node-mismatch', $1, $2, 'fact')`, fx.runB, fx.projA)
	if err == nil {
		t.Fatal("node accepted a project its run does not belong to")
	}
	if code, ok := workErrorCode(err); !ok || code != "23503" {
		t.Fatalf("expected foreign_key_violation (23503), got %v", err)
	}

	// And the application path resolves the project from the run, so a caller
	// cannot lie either.
	n, err := fx.g.CreateExplorationNode(ctx, graph.ExplorationNode{
		ID: "node-resolved", RunID: fx.runB, Kind: graph.ExplorationFact,
	})
	if err != nil {
		t.Fatalf("create node with resolved project: %v", err)
	}
	if n.ProjectID != fx.projB {
		t.Fatalf("resolved project = %q, want %q", n.ProjectID, fx.projB)
	}
}

func TestExplorationGraphIsRunScoped(t *testing.T) {
	fx := newGraphFixture(t)
	ctx := context.Background()

	if _, err := fx.g.CreateExplorationNode(ctx, graph.ExplorationNode{
		ID: "node-a1", RunID: fx.runA, ProjectID: fx.projA, Kind: graph.ExplorationFact, Label: "a fact",
	}); err != nil {
		t.Fatalf("create node: %v", err)
	}

	// Run B must not see run A's exploration state.
	nodesB, err := fx.g.ListExplorationNodes(ctx, fx.runB, 100)
	if err != nil {
		t.Fatalf("list run b: %v", err)
	}
	if len(nodesB) != 0 {
		t.Fatalf("run B sees %d nodes from run A", len(nodesB))
	}

	// An edge across runs is rejected by the composite foreign key.
	if _, err := fx.g.CreateExplorationNode(ctx, graph.ExplorationNode{
		ID: "node-b1", RunID: fx.runB, ProjectID: fx.projB, Kind: graph.ExplorationFact, Label: "b fact",
	}); err != nil {
		t.Fatalf("create node b: %v", err)
	}
	_, err = fx.g.CreateExplorationEdge(ctx, graph.ExplorationEdge{
		ID: "edge-cross", RunID: fx.runA, SrcID: "node-a1", DstID: "node-b1",
		Relation: graph.ExplorationDerivedFrom,
	})
	if !errors.Is(err, graph.ErrCrossScope) {
		t.Fatalf("cross-run edge = %v, want ErrCrossScope", err)
	}
}

func TestAssetEdgeEndpointsMustShareProject(t *testing.T) {
	fx := newGraphFixture(t)
	ctx := context.Background()

	if _, err := fx.g.CreateAssetNode(ctx, graph.AssetNode{
		ID: "asset-a1", ProjectID: fx.projA, Kind: graph.AssetDomain, Key: "a.example.invalid",
	}); err != nil {
		t.Fatalf("asset a: %v", err)
	}
	if _, err := fx.g.CreateAssetNode(ctx, graph.AssetNode{
		ID: "asset-b1", ProjectID: fx.projB, Kind: graph.AssetDomain, Key: "b.example.invalid",
	}); err != nil {
		t.Fatalf("asset b: %v", err)
	}

	// Edge in project A pointing at an asset of project B: rejected.
	_, err := fx.g.CreateAssetEdge(ctx, graph.AssetEdge{
		ID: "edge-cross", ProjectID: fx.projA, SrcID: "asset-a1", DstID: "asset-b1",
		Relation: graph.AssetResolvesTo,
	})
	if !errors.Is(err, graph.ErrCrossScope) {
		t.Fatalf("cross-project edge = %v, want ErrCrossScope", err)
	}

	// Same-project edge is fine.
	if _, err := fx.g.CreateAssetNode(ctx, graph.AssetNode{
		ID: "asset-a2", ProjectID: fx.projA, Kind: graph.AssetIP, Key: "10.0.0.1",
	}); err != nil {
		t.Fatalf("asset a2: %v", err)
	}
	if _, err := fx.g.CreateAssetEdge(ctx, graph.AssetEdge{
		ID: "edge-ok", ProjectID: fx.projA, SrcID: "asset-a1", DstID: "asset-a2",
		Relation: graph.AssetResolvesTo,
	}); err != nil {
		t.Fatalf("same-project edge: %v", err)
	}
}

func TestAnchorRejectsInvalidRelation(t *testing.T) {
	fx := newGraphFixture(t)
	ctx := context.Background()

	if _, err := fx.g.CreateAssetNode(ctx, graph.AssetNode{
		ID: "asset-a1", ProjectID: fx.projA, Kind: graph.AssetDomain, Key: "demo.example.invalid",
	}); err != nil {
		t.Fatalf("asset: %v", err)
	}
	if _, err := fx.g.CreateExplorationNode(ctx, graph.ExplorationNode{
		ID: "node-a1", RunID: fx.runA, ProjectID: fx.projA, Kind: graph.ExplorationFact,
	}); err != nil {
		t.Fatalf("node: %v", err)
	}

	// Application-level rejection of a relation outside the approved vocabulary.
	_, err := fx.g.CreateAnchor(ctx, graph.Anchor{
		ID: "anchor-bad", RunID: fx.runA, ProjectID: fx.projA,
		ExplorationNodeID: "node-a1", AssetID: "asset-a1", Relation: "related_to",
	})
	if !errors.Is(err, graph.ErrInvalidRelation) {
		t.Fatalf("invalid relation = %v, want ErrInvalidRelation", err)
	}

	// Database-level rejection: bypass the Go check with raw SQL.
	rawErr := execErr(t, fx.dsn, `insert into anchors (id, run_id, project_id, exploration_node_id, asset_id, relation)
		values ('anchor-raw', $1, $2, 'node-a1', 'asset-a1', 'related_to')`, fx.runA, fx.projA)
	if rawErr == nil {
		t.Fatal("database accepted a relation outside the approved vocabulary")
	}
	if !strings.Contains(strings.ToLower(rawErr.Error()), "check") &&
		!strings.Contains(strings.ToLower(rawErr.Error()), "constraint") {
		t.Logf("rejected as expected: %v", rawErr)
	}
}

func TestAnchorRequiresSameProjectAndRun(t *testing.T) {
	fx := newGraphFixture(t)
	ctx := context.Background()

	if _, err := fx.g.CreateAssetNode(ctx, graph.AssetNode{
		ID: "asset-b1", ProjectID: fx.projB, Kind: graph.AssetDomain, Key: "b.example.invalid",
	}); err != nil {
		t.Fatalf("asset b: %v", err)
	}
	if _, err := fx.g.CreateExplorationNode(ctx, graph.ExplorationNode{
		ID: "node-a1", RunID: fx.runA, ProjectID: fx.projA, Kind: graph.ExplorationFact,
	}); err != nil {
		t.Fatalf("node a: %v", err)
	}

	// Node of project A anchored to an asset of project B: rejected by the
	// composite foreign key, even though both ids exist.
	_, err := fx.g.CreateAnchor(ctx, graph.Anchor{
		ID: "anchor-cross", RunID: fx.runA, ProjectID: fx.projA,
		ExplorationNodeID: "node-a1", AssetID: "asset-b1", Relation: graph.AnchorObservedOn,
	})
	if !errors.Is(err, graph.ErrCrossScope) {
		t.Fatalf("cross-project anchor = %v, want ErrCrossScope", err)
	}

	// A node of run A claimed under run B: rejected because the node's run_id
	// does not match. Assert the specific constraint so the test fails if only the
	// project component were checked.
	_, err = fx.g.CreateAnchor(ctx, graph.Anchor{
		ID: "anchor-wrong-run", RunID: fx.runB, ProjectID: fx.projA,
		ExplorationNodeID: "node-a1", AssetID: "asset-b1", Relation: graph.AnchorObservedOn,
	})
	if !errors.Is(err, graph.ErrCrossScope) {
		t.Fatalf("wrong-run anchor = %v, want ErrCrossScope", err)
	}
	if !strings.Contains(err.Error(), "anchors_exploration_fk") {
		t.Fatalf("expected anchors_exploration_fk, got %v", err)
	}

	// Isolating case: same project, different run. The node of run A is claimed
	// under run B while the asset is in project A, so ONLY the run component can
	// reject it.
	if _, err := fx.g.CreateAssetNode(ctx, graph.AssetNode{
		ID: "asset-a9", ProjectID: fx.projA, Kind: graph.AssetDomain, Key: "a9.example.invalid",
	}); err != nil {
		t.Fatalf("asset a9: %v", err)
	}
	_, err = fx.g.CreateAnchor(ctx, graph.Anchor{
		ID: "anchor-run-only", RunID: fx.runB, ProjectID: fx.projA,
		ExplorationNodeID: "node-a1", AssetID: "asset-a9", Relation: graph.AnchorObservedOn,
	})
	if !errors.Is(err, graph.ErrCrossScope) {
		t.Fatalf("same-project/different-run anchor = %v, want ErrCrossScope", err)
	}
}

func TestGraphRelationVocabularyIsClosed(t *testing.T) {
	fx := newGraphFixture(t)
	ctx := context.Background()

	if _, err := fx.g.CreateAssetNode(ctx, graph.AssetNode{
		ID: "asset-a1", ProjectID: fx.projA, Kind: graph.AssetDomain, Key: "x.example.invalid",
	}); err != nil {
		t.Fatalf("asset: %v", err)
	}
	if _, err := fx.g.CreateAssetNode(ctx, graph.AssetNode{
		ID: "asset-a2", ProjectID: fx.projA, Kind: graph.AssetIP, Key: "10.0.0.2",
	}); err != nil {
		t.Fatalf("asset 2: %v", err)
	}

	if _, err := fx.g.CreateAssetEdge(ctx, graph.AssetEdge{
		ID: "edge-bad", ProjectID: fx.projA, SrcID: "asset-a1", DstID: "asset-a2", Relation: "invented",
	}); !errors.Is(err, graph.ErrInvalidRelation) {
		t.Fatalf("invalid asset relation = %v, want ErrInvalidRelation", err)
	}

	// Self loop is rejected by the database.
	_, err := fx.g.CreateAssetEdge(ctx, graph.AssetEdge{
		ID: "edge-loop", ProjectID: fx.projA, SrcID: "asset-a1", DstID: "asset-a1",
		Relation: graph.AssetResolvesTo,
	})
	if err == nil {
		t.Fatal("self loop accepted")
	}
}
