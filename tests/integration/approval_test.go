//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Yvf3s/agentx/internal/approval"
	"github.com/Yvf3s/agentx/internal/engine"
	"github.com/Yvf3s/agentx/internal/policy"
	"github.com/Yvf3s/agentx/internal/store"
	"github.com/Yvf3s/agentx/internal/tools"
	"github.com/Yvf3s/agentx/internal/tools/simulated"
)

// apprFixture: a migrated database with one run and an approval repository.
type apprFixture struct {
	repo  *approval.Repository
	store *store.Store
	dsn   string
	runID string
}

func newApprFixture(t *testing.T) *apprFixture {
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

	runID := "run-appr-" + sanitize(t.Name())
	if _, err := engine.NewRepository(s).Create(context.Background(), runID, "approval test", nil); err != nil {
		t.Fatalf("create run: %v", err)
	}
	return &apprFixture{repo: approval.NewRepository(s), store: s, dsn: dsn, runID: runID}
}

func echoDesc() tools.ToolDescriptor {
	d, _ := simulated.NewEcho()
	return d
}

func TestApprovalLookupAndConsume(t *testing.T) {
	fx := newApprFixture(t)
	ctx := context.Background()
	desc := echoDesc()
	req := tools.ToolRequest{ToolID: desc.ID, Args: json.RawMessage(`{"message":"hi"}`), RunID: fx.runID}

	a, err := fx.repo.Create(ctx, policy.Approval{
		ID: "appr-1", RunID: fx.runID, ToolID: desc.ID,
		ArgsDigest: tools.ArgsDigest(req.Args), GrantedBy: "operator",
		ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if a.ID != "appr-1" {
		t.Fatalf("id = %q", a.ID)
	}

	// Lookup finds it without consuming.
	found, ok, err := fx.repo.Lookup(ctx, req, desc)
	if err != nil || !ok {
		t.Fatalf("Lookup = %v %v", ok, err)
	}
	if found.ID != "appr-1" {
		t.Fatalf("lookup id = %q", found.ID)
	}

	// Consume succeeds once.
	if _, err := fx.repo.Consume(ctx, req, desc); err != nil {
		t.Fatalf("Consume: %v", err)
	}
	// Second consume is refused. The consuming query selects only the live row, so
	// a consumed approval is simply not found: ErrNotFound (or ErrAlreadyConsumed
	// if a row is still visible) both mean "cannot consume again".
	if _, err := fx.repo.Consume(ctx, req, desc); !errors.Is(err, approval.ErrAlreadyConsumed) && !errors.Is(err, approval.ErrNotFound) {
		t.Fatalf("second consume = %v, want ErrAlreadyConsumed or ErrNotFound", err)
	}
	// Lookup no longer finds a consumed approval.
	if _, ok, _ := fx.repo.Lookup(ctx, req, desc); ok {
		t.Fatal("consumed approval still returned by Lookup")
	}
}

func TestApprovalIsBoundToExactArguments(t *testing.T) {
	fx := newApprFixture(t)
	ctx := context.Background()
	desc := echoDesc()

	original := json.RawMessage(`{"message":"hi"}`)
	if _, err := fx.repo.Create(ctx, policy.Approval{
		ID: "appr-args", RunID: fx.runID, ToolID: desc.ID,
		ArgsDigest: tools.ArgsDigest(original), GrantedBy: "operator",
		ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatalf("Create: %v", err)
	}

	// A different argument set must not match the approval.
	tampered := json.RawMessage(`{"message":"rm -rf /"}`)
	_, err := fx.repo.Consume(ctx, tools.ToolRequest{ToolID: desc.ID, Args: tampered, RunID: fx.runID}, desc)
	if !errors.Is(err, approval.ErrNotFound) {
		t.Fatalf("consume with tampered args = %v, want ErrNotFound", err)
	}
	// The original still works.
	if _, err := fx.repo.Consume(ctx, tools.ToolRequest{ToolID: desc.ID, Args: original, RunID: fx.runID}, desc); err != nil {
		t.Fatalf("consume original: %v", err)
	}
}

func TestApprovalExpiryAndRevocation(t *testing.T) {
	fx := newApprFixture(t)
	ctx := context.Background()
	desc := echoDesc()
	req := tools.ToolRequest{ToolID: desc.ID, Args: json.RawMessage(`{"message":"x"}`), RunID: fx.runID}

	// Expired approval. The schema refuses an approval that is already expired at
	// creation, so simulate "granted, then lapsed" by inserting a valid row and
	// moving its expiry into the past.
	if _, err := fx.repo.Create(ctx, policy.Approval{
		ID: "appr-expired", RunID: fx.runID, ToolID: desc.ID,
		ArgsDigest: tools.ArgsDigest(req.Args), GrantedBy: "operator",
		ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatalf("Create expirable: %v", err)
	}
	if _, err := fx.store.Pool().Exec(ctx,
		`update approvals set granted_at = now() - interval '2 hours',
		        expires_at = now() - interval '1 minute'
		  where id = 'appr-expired'`); err != nil {
		t.Fatalf("expire approval: %v", err)
	}
	if _, err := fx.repo.Consume(ctx, req, desc); !errors.Is(err, approval.ErrExpired) {
		t.Fatalf("consume expired = %v, want ErrExpired", err)
	}

	// Revoked approval. A different argument set keeps it distinct from the
	// expired one under the live-call unique index.
	revokedArgs := json.RawMessage(`{"message":"revoke-me"}`)
	revokedReq := tools.ToolRequest{ToolID: desc.ID, Args: revokedArgs, RunID: fx.runID}
	if _, err := fx.repo.Create(ctx, policy.Approval{
		ID: "appr-revoked", RunID: fx.runID, ToolID: desc.ID,
		ArgsDigest: tools.ArgsDigest(revokedArgs), GrantedBy: "operator",
		ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatalf("Create revocable: %v", err)
	}
	if err := fx.repo.Revoke(ctx, "appr-revoked", "operator changed mind"); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if _, err := fx.repo.Consume(ctx, revokedReq, desc); !errors.Is(err, approval.ErrRevoked) && !errors.Is(err, approval.ErrNotFound) {
		t.Fatalf("consume revoked = %v, want ErrRevoked or ErrNotFound", err)
	}
}

// TestApprovalCannotBeConsumedTwiceConcurrently proves the atomic single-use rule
// under contention: exactly one of N concurrent consumers wins.
func TestApprovalCannotBeConsumedTwiceConcurrently(t *testing.T) {
	fx := newApprFixture(t)
	ctx := context.Background()
	desc := echoDesc()
	req := tools.ToolRequest{ToolID: desc.ID, Args: json.RawMessage(`{"message":"race"}`), RunID: fx.runID}

	if _, err := fx.repo.Create(ctx, policy.Approval{
		ID: "appr-race", RunID: fx.runID, ToolID: desc.ID,
		ArgsDigest: tools.ArgsDigest(req.Args), GrantedBy: "operator",
		ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatalf("Create: %v", err)
	}

	const consumers = 8
	var wins int64
	var wg sync.WaitGroup
	for i := 0; i < consumers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := fx.repo.Consume(ctx, req, desc); err == nil {
				atomic.AddInt64(&wins, 1)
			}
		}()
	}
	wg.Wait()

	if wins != 1 {
		t.Fatalf("%d consumers consumed the approval, want exactly 1", wins)
	}
}

// TestApprovalCannotOverrideScope is the security-critical case: an approval for a
// targeted tool does not let the call bypass Scope.
func TestApprovalCannotOverrideScope(t *testing.T) {
	fx := newApprFixture(t)
	ctx := context.Background()

	// A tool that takes a target, so the Guard evaluates Scope.
	desc := tools.ToolDescriptor{
		ID: "targeted", Version: "1.0.0", Description: "targeted",
		InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,
			"properties":{"target":{"type":"string","minLength":1}},"required":["target"]}`),
		Risk: tools.ToolRiskWrite, Enabled: true,
	}
	args := json.RawMessage(`{"target":"evil.example.invalid"}`)
	req := tools.ToolRequest{ToolID: desc.ID, Args: args, RunID: fx.runID}

	// Operator grants an approval for exactly this call.
	if _, err := fx.repo.Create(ctx, policy.Approval{
		ID: "appr-scope", RunID: fx.runID, ToolID: desc.ID,
		ArgsDigest: tools.ArgsDigest(args), GrantedBy: "operator",
		ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatalf("Create: %v", err)
	}

	// Guard with an empty scope (nothing authorized) and the approval store wired.
	sc, _ := policy.NewTrustedScope(nil)
	guard, err := policy.NewGuard(policy.GuardOptions{
		Scope:      sc,
		TargetKeys: []policy.TargetKey{{ToolID: desc.ID, Field: "target"}},
		Approvals:  fx.repo,
	})
	if err != nil {
		t.Fatalf("guard: %v", err)
	}

	decision, err := guard.Intercept(ctx, req, desc)
	if err != nil {
		t.Fatalf("intercept: %v", err)
	}
	// The approval must NOT turn an out-of-scope call into an allowed one.
	if decision.Verdict != tools.VerdictOutOfScope {
		t.Fatalf("verdict = %s, want OUT_OF_SCOPE even with an approval", decision.Verdict)
	}
}

// TestApprovalEnablesWriteToolWithinScope proves the positive path: a write tool
// inside scope requires an approval, and with one it is allowed.
func TestApprovalEnablesWriteToolWithinScope(t *testing.T) {
	fx := newApprFixture(t)
	ctx := context.Background()

	desc := tools.ToolDescriptor{
		ID: "write_tool", Version: "1.0.0", Description: "write",
		InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,
			"properties":{"target":{"type":"string","minLength":1}},"required":["target"]}`),
		Risk: tools.ToolRiskWrite, Enabled: true,
	}
	args := json.RawMessage(`{"target":"demo.example.invalid"}`)
	req := tools.ToolRequest{ToolID: desc.ID, Args: args, RunID: fx.runID}

	sc, _ := policy.NewTrustedScope([]string{"demo.example.invalid"})
	guard, err := policy.NewGuard(policy.GuardOptions{
		Scope:      sc,
		TargetKeys: []policy.TargetKey{{ToolID: desc.ID, Field: "target"}},
		Approvals:  fx.repo,
	})
	if err != nil {
		t.Fatalf("guard: %v", err)
	}

	// Without an approval: REQUIRE_APPROVAL.
	decision, err := guard.Intercept(ctx, req, desc)
	if err != nil {
		t.Fatalf("intercept: %v", err)
	}
	if decision.Verdict != tools.VerdictRequireApproval {
		t.Fatalf("without approval verdict = %s, want REQUIRE_APPROVAL", decision.Verdict)
	}

	// Grant and retry: ALLOW.
	if _, err := fx.repo.Create(ctx, policy.Approval{
		ID: "appr-write", RunID: fx.runID, ToolID: desc.ID,
		ArgsDigest: tools.ArgsDigest(args), GrantedBy: "operator",
		ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatalf("Create: %v", err)
	}
	decision, err = guard.Intercept(ctx, req, desc)
	if err != nil {
		t.Fatalf("intercept: %v", err)
	}
	if decision.Verdict != tools.VerdictAllow {
		t.Fatalf("with approval verdict = %s, want ALLOW", decision.Verdict)
	}
}

// TestApprovalAuthorizesExactlyOneExecution is the P0 regression: driving a grant
// through the real Gateway + Guard + approval store must execute the handler ONCE;
// a second call is refused because the approval was consumed.
func TestApprovalAuthorizesExactlyOneExecution(t *testing.T) {
	fx := newApprFixture(t)
	ctx := context.Background()

	desc := tools.ToolDescriptor{
		ID: "mutator", Version: "1.0.0", Description: "mutates platform state",
		InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,
			"properties":{"target":{"type":"string","minLength":1}},"required":["target"]}`),
		Risk: tools.ToolRiskWrite, Enabled: true,
	}
	args := json.RawMessage(`{"target":"demo.example.invalid"}`)
	req := tools.ToolRequest{ToolID: desc.ID, Args: args, RunID: fx.runID}

	var handlerCalls int64
	handler := countingToolHandler{calls: &handlerCalls}
	reg := tools.NewToolRegistry()
	if err := reg.Register(desc, handler); err != nil {
		t.Fatalf("register: %v", err)
	}

	sc, _ := policy.NewTrustedScope([]string{"demo.example.invalid"})
	guard, err := policy.NewGuard(policy.GuardOptions{
		Scope:      sc,
		TargetKeys: []policy.TargetKey{{ToolID: desc.ID, Field: "target"}},
		Approvals:  fx.repo,
	})
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	gw, err := tools.NewGateway(tools.GatewayOptions{
		Registry: reg, Interceptor: guard, Approvals: fx.repo,
	})
	if err != nil {
		t.Fatalf("gateway: %v", err)
	}
	defer gw.Close()

	// Without an approval: refused, no handler call.
	if _, err := gw.Execute(ctx, req); !errors.Is(err, tools.ErrDenied) {
		t.Fatalf("without approval = %v, want ErrDenied", err)
	}
	if atomic.LoadInt64(&handlerCalls) != 0 {
		t.Fatal("handler ran without an approval")
	}

	// Grant, then execute: exactly one handler call.
	if _, err := fx.repo.Create(ctx, policy.Approval{
		ID: "appr-once", RunID: fx.runID, ToolID: desc.ID,
		ArgsDigest: tools.ArgsDigest(args), GrantedBy: "operator",
		ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := gw.Execute(ctx, req); err != nil {
		t.Fatalf("first execute: %v", err)
	}
	if got := atomic.LoadInt64(&handlerCalls); got != 1 {
		t.Fatalf("handler calls after one execute = %d, want 1", got)
	}

	// Second execute: the approval is consumed, so it is refused and the handler
	// does not run again.
	if _, err := gw.Execute(ctx, req); !errors.Is(err, tools.ErrDenied) {
		t.Fatalf("second execute = %v, want ErrDenied", err)
	}
	if got := atomic.LoadInt64(&handlerCalls); got != 1 {
		t.Fatalf("handler calls after second execute = %d, want still 1", got)
	}
}

// countingToolHandler counts executions for the one-shot approval test.
type countingToolHandler struct{ calls *int64 }

func (h countingToolHandler) Execute(context.Context, tools.Arguments) (tools.ToolResult, error) {
	atomic.AddInt64(h.calls, 1)
	return tools.ToolResult{Content: "done"}, nil
}

// TestReadOnlyToolIsNotForcedThroughApprovals is the R1 regression: with an
// approval store wired into the Gateway, a read-only tool that the Guard ALLOWs
// must execute WITHOUT any approval row.
func TestReadOnlyToolIsNotForcedThroughApprovals(t *testing.T) {
	fx := newApprFixture(t)
	ctx := context.Background()

	desc := tools.ToolDescriptor{
		ID: "reader", Version: "1.0.0", Description: "read-only",
		InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,
			"properties":{"target":{"type":"string","minLength":1}},"required":["target"]}`),
		Risk: tools.ToolRiskRead, Enabled: true,
	}
	req := tools.ToolRequest{ToolID: desc.ID, Args: json.RawMessage(`{"target":"demo.example.invalid"}`), RunID: fx.runID}

	var calls int64
	reg := tools.NewToolRegistry()
	if err := reg.Register(desc, countingToolHandler{calls: &calls}); err != nil {
		t.Fatalf("register: %v", err)
	}
	sc, _ := policy.NewTrustedScope([]string{"demo.example.invalid"})
	guard, err := policy.NewGuard(policy.GuardOptions{
		Scope:      sc,
		TargetKeys: []policy.TargetKey{{ToolID: desc.ID, Field: "target"}},
		Approvals:  fx.repo,
	})
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	gw, err := tools.NewGateway(tools.GatewayOptions{Registry: reg, Interceptor: guard, Approvals: fx.repo})
	if err != nil {
		t.Fatalf("gateway: %v", err)
	}
	defer gw.Close()

	// No approval exists, but a read-only tool does not need one.
	if _, err := gw.Execute(ctx, req); err != nil {
		t.Fatalf("read-only tool with an approval store wired = %v, want success", err)
	}
	if got := atomic.LoadInt64(&calls); got != 1 {
		t.Fatalf("read-only handler calls = %d, want 1", got)
	}
}
