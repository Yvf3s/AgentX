//go:build integration

package integration

// T6-01 §9: the recon tools must be reachable ONLY through the real Gateway, and an
// unauthorized call must never reach the handler. These tests use a local test
// server only; no public network access.

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Yvf3s/agentx/internal/policy"
	scopepkg "github.com/Yvf3s/agentx/internal/policy/scope"
	"github.com/Yvf3s/agentx/internal/tools"
	"github.com/Yvf3s/agentx/internal/tools/domain"
	"github.com/Yvf3s/agentx/internal/tools/recon"
	"github.com/Yvf3s/agentx/internal/tools/recon/netbudget"
	"github.com/Yvf3s/agentx/internal/tools/recon/target"
)

// reconPolicy builds the scope policy the way production does: scope.Contains.
func reconPolicy(t *testing.T, targets ...string) target.Policy {
	t.Helper()
	sc, err := scopepkg.NewScope(targets)
	if err != nil {
		t.Fatalf("scope: %v", err)
	}
	return func(tt target.Target) error {
		if !sc.Contains(tt.Host) {
			return tools.ErrDenied
		}
		for _, a := range tt.Addrs {
			if !sc.Contains(a.String()) {
				return tools.ErrDenied
			}
		}
		return nil
	}
}

// TestReconThroughGatewayAuthorized proves a scope-authorized call executes end to
// end through the shipped Gateway.
//
// It uses dns_lookup: http_probe is restricted to the scheme's default port (D1
// option B) and a test server cannot bind 80 unprivileged, so the probe's port
// policy is covered separately by TestReconRejectsNonStandardPort.
func TestReconThroughGatewayAuthorized(t *testing.T) {
	addr := netip.MustParseAddr("203.0.113.7")

	reg := tools.NewToolRegistry()
	opts := recon.Options{
		Budget:  netbudget.NewRegistry(),
		Resolve: fixedResolver(map[string]netip.Addr{"recon.test": addr}),
		// The scope authorizes BOTH the name and the address it resolves to.
		Authorize: reconPolicy(t, "recon.test", addr.String()),
		Allow:     target.MetadataPolicy{AllowLoopback: true, AllowPrivate: true},
	}
	if err := recon.Register(reg, opts); err != nil {
		t.Fatalf("register: %v", err)
	}

	sc, _ := scopepkg.NewScope(nil) // the Guard's own scope is separate from recon's
	guard, err := policy.NewGuard(policy.GuardOptions{Scope: sc, Permissions: []string{"recon.network"}})
	if err != nil {
		t.Fatalf("guard: %v", err)
	}

	var audited atomic.Int64
	gw, err := tools.NewGateway(tools.GatewayOptions{
		Registry: reg, Interceptor: guard,
		Audit: func(tools.AuditEvent) { audited.Add(1) },
	})
	if err != nil {
		t.Fatalf("gateway: %v", err)
	}
	defer gw.Close()

	ctx := domain.WithRunID(context.Background(), "run-recon-auth")
	res, err := gw.Execute(ctx, tools.ToolRequest{
		ToolID: recon.DNSLookupToolID,
		Args:   []byte(`{"host":"recon.test"}`),
		RunID:  "run-recon-auth",
	})
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if !strings.Contains(res.Content, `"authorized":true`) {
		t.Fatalf("authorized lookup not reported: %s", res.Content)
	}
	if audited.Load() == 0 {
		t.Error("no audit event: the gateway did not record the call")
	}
}

// TestReconUnauthorizedNeverReachesHandler is the security-critical wiring test:
// an out-of-scope target must be refused, and the server must never be contacted.
func TestReconUnauthorizedNeverReachesHandler(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
	}))
	defer srv.Close()

	addr, port := listenerOf(t, srv)

	reg := tools.NewToolRegistry()
	opts := recon.Options{
		Budget:  netbudget.NewRegistry(),
		Resolve: fixedResolver(map[string]netip.Addr{"evil.test": addr}),
		// Scope authorizes a DIFFERENT host: the call must be refused.
		Authorize: reconPolicy(t, "good.test"),
		Allow:     target.MetadataPolicy{AllowLoopback: true},
	}
	if err := recon.Register(reg, opts); err != nil {
		t.Fatalf("register: %v", err)
	}

	allow := tools.InterceptorFunc(func(context.Context, tools.ToolRequest, tools.ToolDescriptor) (tools.PolicyDecision, error) {
		return tools.PolicyDecision{Verdict: tools.VerdictAllow}, nil
	})
	gw, err := tools.NewGateway(tools.GatewayOptions{Registry: reg, Interceptor: allow})
	if err != nil {
		t.Fatalf("gateway: %v", err)
	}
	defer gw.Close()

	ctx := domain.WithRunID(context.Background(), "run-recon-deny")
	_, err = gw.Execute(ctx, tools.ToolRequest{
		ToolID: recon.HTTPProbeToolID,
		Args:   []byte(`{"url":"http://evil.test:` + itoa(port) + `/","host":"evil.test"}`),
		RunID:  "run-recon-deny",
	})
	if err == nil {
		t.Fatal("out-of-scope target was executed")
	}
	if hits.Load() != 0 {
		t.Fatalf("the target server was contacted %d times despite refusal", hits.Load())
	}
}

// TestReconResolvedAddressOutsideScopeRefused proves approving a NAME is not enough:
// when the name resolves outside the authorized address set, the call is refused.
func TestReconResolvedAddressOutsideScopeRefused(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
	}))
	defer srv.Close()

	addr, port := listenerOf(t, srv)

	reg := tools.NewToolRegistry()
	opts := recon.Options{
		Budget:  netbudget.NewRegistry(),
		Resolve: fixedResolver(map[string]netip.Addr{"mixed.test": addr}),
		// The HOST is authorized but its address is not.
		Authorize: reconPolicy(t, "mixed.test", "203.0.113.9"),
		Allow:     target.MetadataPolicy{AllowLoopback: true},
	}
	if err := recon.Register(reg, opts); err != nil {
		t.Fatalf("register: %v", err)
	}
	allow := tools.InterceptorFunc(func(context.Context, tools.ToolRequest, tools.ToolDescriptor) (tools.PolicyDecision, error) {
		return tools.PolicyDecision{Verdict: tools.VerdictAllow}, nil
	})
	gw, err := tools.NewGateway(tools.GatewayOptions{Registry: reg, Interceptor: allow})
	if err != nil {
		t.Fatalf("gateway: %v", err)
	}
	defer gw.Close()

	ctx := domain.WithRunID(context.Background(), "run-recon-mixed")
	if _, err := gw.Execute(ctx, tools.ToolRequest{
		ToolID: recon.HTTPProbeToolID,
		Args:   []byte(`{"url":"http://mixed.test:` + itoa(port) + `/","host":"mixed.test"}`),
		RunID:  "run-recon-mixed",
	}); err == nil {
		t.Fatal("a name resolving outside the authorized addresses was executed")
	}
	if hits.Load() != 0 {
		t.Fatal("target contacted despite the address being out of scope")
	}
}

// TestReconGuardDenyBlocksBeforeHandler proves the Guard gate is what stops the call
// when the tool declares a required permission the caller lacks.
func TestReconGuardDenyBlocksBeforeHandler(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
	}))
	defer srv.Close()

	addr, port := listenerOf(t, srv)
	reg := tools.NewToolRegistry()
	opts := recon.Options{
		Budget:    netbudget.NewRegistry(),
		Resolve:   fixedResolver(map[string]netip.Addr{"gated.test": addr}),
		Authorize: func(target.Target) error { return nil },
		Allow:     target.MetadataPolicy{AllowLoopback: true},
	}
	if err := recon.Register(reg, opts); err != nil {
		t.Fatalf("register: %v", err)
	}

	// A guard with an EMPTY scope denies every target. The TargetKeys entry is what
	// makes the Guard evaluate the target instead of returning allow-by-default.
	emptyScope, _ := scopepkg.NewScope(nil)
	guard, err := policy.NewGuard(policy.GuardOptions{
		Scope:      emptyScope,
		TargetKeys: []policy.TargetKey{{ToolID: recon.HTTPProbeToolID, Field: "host"}},
	})
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	gw, err := tools.NewGateway(tools.GatewayOptions{Registry: reg, Interceptor: guard})
	if err != nil {
		t.Fatalf("gateway: %v", err)
	}
	defer gw.Close()

	ctx := domain.WithRunID(context.Background(), "run-recon-guard")
	_, err = gw.Execute(ctx, tools.ToolRequest{
		ToolID: recon.HTTPProbeToolID,
		Args:   []byte(`{"url":"http://gated.test:` + itoa(port) + `","host":"gated.test"}`),
		RunID:  "run-recon-guard",
	})
	if !errors.Is(err, tools.ErrDenied) {
		t.Fatalf("guard result = %v, want ErrDenied", err)
	}
	if hits.Load() != 0 {
		t.Fatal("handler ran despite the guard denying")
	}
}

// helpers

// fixedResolver answers one host with one address.
func fixedResolver(m map[string]netip.Addr) target.ResolveFunc {
	return func(_ context.Context, host string) ([]netip.Addr, error) {
		if a, ok := m[host]; ok {
			return []netip.Addr{a}, nil
		}
		return nil, target.ErrResolveFailed
	}
}

// listenerOf extracts the address and port of a test server.
func listenerOf(t *testing.T, srv *httptest.Server) (netip.Addr, int) {
	t.Helper()
	host, portStr, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("split: %v", err)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		t.Fatalf("addr: %v", err)
	}
	var port int
	for _, c := range portStr {
		port = port*10 + int(c-'0')
	}
	return addr.Unmap(), port
}

// itoa renders a small positive int.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// TestReconGuardReturnsOutOfScopeDirectly asserts the Guard's own decision for a
// recon tool. This is the assertion that proves the Guard evaluates the target:
// with no TargetKeys entry the Guard returns ALLOW ("no target required").
func TestReconGuardReturnsOutOfScopeDirectly(t *testing.T) {
	emptyScope, _ := scopepkg.NewScope(nil)
	guard, err := policy.NewGuard(policy.GuardOptions{
		Scope: emptyScope,
		TargetKeys: []policy.TargetKey{
			{ToolID: recon.HTTPProbeToolID, Field: "host"},
		},
	})
	if err != nil {
		t.Fatalf("guard: %v", err)
	}

	desc := tools.ToolDescriptor{
		ID: recon.HTTPProbeToolID, Version: "1.0.0", Description: "probe",
		InputSchema: []byte(`{"type":"object","properties":{"host":{"type":"string"},"url":{"type":"string"}},"required":["host","url"]}`),
		Risk:        tools.ToolRiskRead,
	}

	dec, err := guard.Intercept(context.Background(), tools.ToolRequest{
		ToolID: recon.HTTPProbeToolID,
		Args:   []byte(`{"url":"http://gated.test/","host":"gated.test"}`),
	}, desc)
	if err != nil {
		t.Fatalf("intercept: %v", err)
	}

	// The Guard MUST refuse, and MUST refuse as OUT_OF_SCOPE (not as the
	// allow-by-default "no target required" path).
	if dec.Verdict == tools.VerdictAllow {
		t.Fatalf("Guard allowed a recon call with an empty scope: %+v", dec)
	}
	if dec.Verdict != tools.VerdictOutOfScope {
		t.Fatalf("verdict = %s, want OUT_OF_SCOPE (proves the target was evaluated)", dec.Verdict)
	}
	if len(dec.Targets) == 0 {
		t.Fatal("Guard reported no targets: it did not read the host argument")
	}
}

// TestReconRejectsNonStandardPort pins D1 option B at the tool layer: with a
// bare-host scope, a non-default port must be refused. Without this, one authorized
// host plus an explicit :port becomes an arbitrary-port banner scanner.
func TestReconRejectsNonStandardPort(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("SERVICE BANNER"))
	}))
	defer srv.Close()

	addr, port := listenerOf(t, srv)
	reg := tools.NewToolRegistry()
	opts := recon.Options{
		Budget:  netbudget.NewRegistry(),
		Resolve: fixedResolver(map[string]netip.Addr{"scoped.test": addr}),
		// A BARE host is authorized: D1 option B grants only 80/443.
		Authorize: reconPolicy(t, "scoped.test", addr.String()),
		Allow:     target.MetadataPolicy{AllowLoopback: true},
	}
	if err := recon.Register(reg, opts); err != nil {
		t.Fatalf("register: %v", err)
	}

	allow := tools.InterceptorFunc(func(context.Context, tools.ToolRequest, tools.ToolDescriptor) (tools.PolicyDecision, error) {
		return tools.PolicyDecision{Verdict: tools.VerdictAllow}, nil
	})
	gw, err := tools.NewGateway(tools.GatewayOptions{Registry: reg, Interceptor: allow})
	if err != nil {
		t.Fatalf("gateway: %v", err)
	}
	defer gw.Close()

	ctx := domain.WithRunID(context.Background(), "run-recon-port")
	_, err = gw.Execute(ctx, tools.ToolRequest{
		ToolID: recon.HTTPProbeToolID,
		Args:   []byte(`{"url":"http://scoped.test:` + itoa(port) + `/","host":"scoped.test"}`),
		RunID:  "run-recon-port",
	})
	if err == nil {
		t.Fatalf("non-default port %d was probed; the tool is an arbitrary-port scanner", port)
	}
	if !errors.Is(err, target.ErrPortNotAllowed) {
		t.Fatalf("error = %v, want ErrPortNotAllowed", err)
	}
	if hits != 0 {
		t.Fatal("the non-default port was actually contacted")
	}
}
