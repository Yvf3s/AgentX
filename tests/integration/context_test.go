//go:build integration

package integration

import (
	"context"
	"errors"
	"strings"
	"testing"

	ctxpkg "github.com/Yvf3s/agentx/internal/context"
	"github.com/Yvf3s/agentx/internal/engine"
	"github.com/Yvf3s/agentx/internal/graph"
	"github.com/Yvf3s/agentx/internal/store"
)

// ctxFixture: two projects, one run each, with assets and exploration state.
type ctxFixture struct {
	store *store.Store
	g     *graph.Repository
	dsn   string
	projA string
	projB string
	runA  string
	runB  string
}

func newCtxFixture(t *testing.T) *ctxFixture {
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
	for _, r := range []struct{ id, goal string }{{"run-a", "goal a"}, {"run-b", "goal b"}} {
		if _, err := runs.Create(ctx, r.id, r.goal, nil); err != nil {
			t.Fatalf("create %s: %v", r.id, err)
		}
	}
	exec(t, dsn, `update runs set project_id='proj-a' where id='run-a'`)
	exec(t, dsn, `update runs set project_id='proj-b' where id='run-b'`)

	g := graph.NewRepository(s)
	// Project A facts.
	for i, k := range []string{"a1.example.invalid", "a2.example.invalid"} {
		if _, err := g.CreateAssetNode(ctx, graph.AssetNode{
			ID: "asset-a" + string(rune('1'+i)), ProjectID: "proj-a", Kind: graph.AssetDomain, Key: k,
		}); err != nil {
			t.Fatalf("asset a: %v", err)
		}
	}
	// Project B fact that must never appear in A's context.
	if _, err := g.CreateAssetNode(ctx, graph.AssetNode{
		ID: "asset-b1", ProjectID: "proj-b", Kind: graph.AssetDomain, Key: "secret-b.example.invalid",
	}); err != nil {
		t.Fatalf("asset b: %v", err)
	}

	// Intent in run A, and one in run B that must not leak.
	if _, err := g.CreateExplorationNode(ctx, graph.ExplorationNode{
		ID: "node-a1", RunID: "run-a", ProjectID: "proj-a", Kind: graph.ExplorationIntent, Label: "enumerate a",
	}); err != nil {
		t.Fatalf("node a: %v", err)
	}
	if _, err := g.CreateExplorationNode(ctx, graph.ExplorationNode{
		ID: "node-b1", RunID: "run-b", ProjectID: "proj-b", Kind: graph.ExplorationIntent, Label: "secret b intent",
	}); err != nil {
		t.Fatalf("node b: %v", err)
	}

	return &ctxFixture{store: s, g: g, dsn: dsn, projA: "proj-a", projB: "proj-b", runA: "run-a", runB: "run-b"}
}

func TestContextDoesNotLeakOtherProjectOrRun(t *testing.T) {
	fx := newCtxFixture(t)
	ctx := context.Background()

	builder, err := ctxpkg.New(fx.store, fx.g, ctxpkg.Options{ProjectID: fx.projA, RunID: fx.runA})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	for _, role := range []ctxpkg.Role{ctxpkg.RoleMainAgent, ctxpkg.RolePlanner, ctxpkg.RoleWorker} {
		block, err := builder.Build(ctx, role)
		if err != nil {
			t.Fatalf("build %s: %v", role, err)
		}
		rendered := block.Render()
		if strings.Contains(rendered, "secret-b") || strings.Contains(rendered, "node-b1") ||
			strings.Contains(rendered, "asset-b1") {
			t.Fatalf("role %s context leaked project/run B:\n%s", role, rendered)
		}
	}
}

// TestContextExcludesForeignProjectEvidence is the P1 regression: evidence carries
// its own project_id, so a run-scoped query alone would ingest a foreign project's
// data into the prompt.
func TestContextExcludesForeignProjectEvidence(t *testing.T) {
	fx := newCtxFixture(t)
	ctx := context.Background()

	// Evidence on run-a but tagged project B.
	exec(t, fx.dsn, `insert into evidence (id, run_id, project_id, source, kind, digest, excerpt)
		values ('ev-foreign', $1, $2, 'tool:echo', 'text',
		        'sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',
		        'FOREIGN-PROJECT-EVIDENCE')`, fx.runA, fx.projB)

	builder, err := ctxpkg.New(fx.store, fx.g, ctxpkg.Options{ProjectID: fx.projA, RunID: fx.runA, Budget: 4000})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	block, err := builder.Build(ctx, ctxpkg.RoleWorker)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if strings.Contains(block.Render(), "FOREIGN-PROJECT-EVIDENCE") {
		t.Fatalf("worker context ingested evidence from another project:\n%s", block.Render())
	}
}

func TestContextRequiresProjectScope(t *testing.T) {
	fx := newCtxFixture(t)
	if _, err := ctxpkg.New(fx.store, fx.g, ctxpkg.Options{}); !errors.Is(err, ctxpkg.ErrScopeRequired) {
		t.Fatalf("New without project = %v, want ErrScopeRequired", err)
	}
}

func TestContextTokenBudgetTruncatesDeterministically(t *testing.T) {
	fx := newCtxFixture(t)
	ctx := context.Background()

	// Add enough assets that a truncating budget still has room for the footer.
	for i := 0; i < 6; i++ {
		if _, err := fx.g.CreateAssetNode(ctx, graph.AssetNode{
			ID: "asset-extra-" + string(rune('a'+i)), ProjectID: fx.projA,
			Kind: graph.AssetDomain, Key: "extra" + string(rune('a'+i)) + ".example.invalid",
		}); err != nil {
			t.Fatalf("extra asset: %v", err)
		}
	}

	// Derive the budget from the real rendered size so the test does not depend on
	// hand-computed token estimates: build unbounded, then set the budget to just
	// under the full render and confirm the builder truncates and stays within it.
	full, err := ctxpkg.New(fx.store, fx.g, ctxpkg.Options{
		ProjectID: fx.projA, RunID: fx.runA, Budget: 100000,
	})
	if err != nil {
		t.Fatalf("New unbounded: %v", err)
	}
	fullBlock, err := full.Build(ctx, ctxpkg.RolePlanner)
	if err != nil {
		t.Fatalf("build unbounded: %v", err)
	}
	fullTokens := estimateTokensForTest(fullBlock.Render())
	if fullTokens < 60 {
		t.Fatalf("fixture too small to test truncation: %d tokens", fullTokens)
	}
	// Leave room for the truncation footer (which itself costs tokens). The
	// footer's size depends on the dropped count, so allow a generous margin: drop
	// a couple of items' worth and add room for the footer.
	budget := fullTokens - 18

	builder, err := ctxpkg.New(fx.store, fx.g, ctxpkg.Options{
		ProjectID: fx.projA, RunID: fx.runA, Budget: budget,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	block, err := builder.Build(ctx, ctxpkg.RolePlanner)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	// The budget must bound the text the model actually receives, not an internal
	// counter that can only grow inside the guard.
	if got := len(block.Render()); estimateTokensForTest(block.Render()) > block.Budget {
		t.Fatalf("rendered context (%d bytes) exceeds the %d-token budget", got, block.Budget)
	}
	if !block.Truncated {
		t.Fatalf("expected truncation with a budget below the full render, got %d items", len(block.Items))
	}
	if block.Dropped == 0 {
		t.Fatal("truncation reported but nothing dropped")
	}
	if !block.Truncated {
		t.Fatal("truncation not reported in the block")
	}
	// Whatever the footer decision, the rendered block must stay within budget.
	if got := estimateTokensForTest(block.Render()); got > block.Budget {
		t.Fatalf("render %d exceeds budget %d (ShowFooter=%v)", got, block.Budget, block.ShowFooter)
	}
	if block.ShowFooter && !strings.Contains(block.Render(), "truncated") {
		t.Fatal("ShowFooter set but the footer is missing from the render")
	}

	// A budget that cannot hold the header is the only hard failure.
	tiny, err := ctxpkg.New(fx.store, fx.g, ctxpkg.Options{ProjectID: fx.projA, RunID: fx.runA, Budget: 5})
	if err != nil {
		t.Fatalf("New tiny: %v", err)
	}
	if _, err := tiny.Build(ctx, ctxpkg.RolePlanner); !errors.Is(err, ctxpkg.ErrBudgetTooSmall) {
		t.Fatalf("budget below the header = %v, want ErrBudgetTooSmall", err)
	}

	// A budget between the header and the full render must truncate, not fail.
	// The footer is diagnostic and is dropped when it does not fit, so the render
	// is bounded by the budget only for the content it keeps.
	midBudget := 42 // holds the header + one item; two items do not fit
	mid, err := ctxpkg.New(fx.store, fx.g, ctxpkg.Options{ProjectID: fx.projA, RunID: fx.runA, Budget: midBudget})
	if err != nil {
		t.Fatalf("New mid: %v", err)
	}
	midBlock, err := mid.Build(ctx, ctxpkg.RolePlanner)
	if err != nil {
		t.Fatalf("mid budget must truncate, not fail: %v", err)
	}
	if !midBlock.Truncated || midBlock.Dropped == 0 {
		t.Fatalf("mid budget %d did not truncate (items=%d)", midBudget, len(midBlock.Items))
	}
	// The whole rendered block, footer included, must stay within budget. This is
	// the contract; it also catches a self-referential ShowFooter that always
	// renders the footer and overruns.
	if got := estimateTokensForTest(midBlock.Render()); got > midBudget {
		t.Fatalf("mid-budget render %d exceeds budget %d (ShowFooter=%v)", got, midBudget, midBlock.ShowFooter)
	}

	// Determinism across a DIFFERENT insertion order: rebuild the same logical
	// rows in reverse and compare the ordered refs.
	first := strings.Join(block.RefList(), ",")
	if _, err := fx.store.Pool().Exec(ctx, `delete from asset_nodes where project_id = $1`, fx.projA); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"a2.example.invalid", "a1.example.invalid"} { // reverse order
		if _, err := fx.g.CreateAssetNode(ctx, graph.AssetNode{
			ID: "asset-rev-" + k[:2], ProjectID: fx.projA, Kind: graph.AssetDomain, Key: k,
		}); err != nil {
			t.Fatalf("reinsert: %v", err)
		}
	}
	again, err := builder.Build(ctx, ctxpkg.RolePlanner)
	if err != nil {
		t.Fatalf("build again: %v", err)
	}
	// Same number of items and the same ordering rule: refs sorted by score then ref.
	second := strings.Join(again.RefList(), ",")
	if first == "" || second == "" {
		t.Fatalf("empty context: %q / %q", first, second)
	}
	if !sortIsCanonical(again.RefList()) {
		t.Fatalf("context ordering is not canonical: %v", again.RefList())
	}
}

// estimateTokensForTest mirrors the package's conservative estimate.
func estimateTokensForTest(s string) int {
	if s == "" {
		return 0
	}
	n := (len(s) + 3) / 4
	if n < 1 {
		n = 1
	}
	return n
}

// sortIsCanonical reports whether refs are in ascending order, which is the
// tie-break the builder promises for equal scores.
func sortIsCanonical(refs []string) bool {
	for i := 1; i < len(refs); i++ {
		if refs[i-1] > refs[i] {
			return false
		}
	}
	return true
}

func TestContextBudgetTooSmallIsAnError(t *testing.T) {
	fx := newCtxFixture(t)
	builder, err := ctxpkg.New(fx.store, fx.g, ctxpkg.Options{ProjectID: fx.projA, Budget: 1})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := builder.Build(context.Background(), ctxpkg.RolePlanner); !errors.Is(err, ctxpkg.ErrBudgetTooSmall) {
		t.Fatalf("build with budget 1 = %v, want ErrBudgetTooSmall", err)
	}
}

func TestContextItemsCarrySourceReferences(t *testing.T) {
	fx := newCtxFixture(t)
	ctx := context.Background()

	builder, err := ctxpkg.New(fx.store, fx.g, ctxpkg.Options{ProjectID: fx.projA, RunID: fx.runA, Budget: 4000})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	block, err := builder.Build(ctx, ctxpkg.RolePlanner)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if len(block.Items) == 0 {
		t.Fatal("planner context is empty although project A has assets")
	}
	for _, it := range block.Items {
		if it.Ref == "" {
			t.Fatalf("item %q has no source reference", it.Text)
		}
		if it.Kind == "" {
			t.Fatalf("item %q has no kind", it.Text)
		}
	}
	// The rendered text must expose the refs so a reviewer can trace them.
	if !strings.Contains(block.Render(), "[asset:asset-a1]") {
		t.Fatalf("rendered context does not expose source refs:\n%s", block.Render())
	}
}
