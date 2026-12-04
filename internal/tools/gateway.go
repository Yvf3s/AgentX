package tools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/Yvf3s/agentx/internal/redact"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Verdict is the machine-readable policy outcome. The set is closed: an
// interceptor that returns anything else is treated as DENY.
type Verdict string

const (
	// VerdictAllow executes now.
	VerdictAllow Verdict = "ALLOW"
	// VerdictRequireApproval needs a human decision before execution.
	// Phase 1 has no approval store, so the Gateway turns this into a refusal.
	VerdictRequireApproval Verdict = "REQUIRE_APPROVAL"
	// VerdictDeny refuses execution; the request was understood but forbidden.
	VerdictDeny Verdict = "DENY"
	// VerdictOutOfScope refuses execution because the target is not authorized.
	VerdictOutOfScope Verdict = "OUT_OF_SCOPE"
)

// PolicyDecision is the policy layer's machine-readable judgement about one
// concrete call.
//
// It lives in this package because the tool contract is what the Gateway and
// the Guard exchange; the policy package implements the interceptor.
type PolicyDecision struct {
	Verdict Verdict
	// Reason is a short, machine-stable explanation recorded in the audit
	// trail. It must not contain secrets or model-supplied prose.
	Reason string
	// Targets are the normalized targets the call would touch, for audit.
	Targets []string
	// RequiresApproval is set by the policy layer when the call needs a human
	// approval. The Gateway consumes an approval only when this is true, so a
	// read-only ALLOW is never forced through the approval store.
	RequiresApproval bool
}

// Allowed reports whether the decision permits execution.
func (d PolicyDecision) Allowed() bool { return d.Verdict == VerdictAllow }

// Interceptor makes the authorization decision for a call. It is the policy
// layer: it does not execute anything and must not call the model.
//
// Implementations must be safe for concurrent use, must not mutate the request,
// and must honour ctx cancellation.
type Interceptor interface {
	Intercept(ctx context.Context, req ToolRequest, desc ToolDescriptor) (PolicyDecision, error)
}

// InterceptorFunc adapts a function to Interceptor.
type InterceptorFunc func(ctx context.Context, req ToolRequest, desc ToolDescriptor) (PolicyDecision, error)

// Intercept implements Interceptor.
func (f InterceptorFunc) Intercept(ctx context.Context, req ToolRequest, desc ToolDescriptor) (PolicyDecision, error) {
	return f(ctx, req, desc)
}

// ApprovalConsumer consumes the single-use approval bound to a call, at execution
// time. The Gateway calls it after the policy layer returns ALLOW and immediately
// before the handler runs, so an approval authorizes exactly one execution.
//
// A nil consumer means the platform has no approval store: any tool that requires
// approval will already have been refused by the Guard, so the Gateway never
// reaches this seam for such a call.
type ApprovalConsumer interface {
	// ConsumeForCall atomically consumes the approval for this call. A non-nil
	// error (already consumed, expired, revoked, missing) refuses execution.
	ConsumeForCall(ctx context.Context, req ToolRequest, desc ToolDescriptor) error
}

// GatewayOptions configure a Gateway.
type GatewayOptions struct {
	// Registry is required. The gateway freezes it on construction.
	Registry *MapToolRegistry
	// Interceptor is required. A nil interceptor fails closed.
	Interceptor Interceptor
	// DefaultTimeout applies when a descriptor declares none.
	DefaultTimeout time.Duration
	// MaxResultBytes bounds ToolResult.Content to protect the context window
	// and the database. Zero means 16 KiB.
	MaxResultBytes int
	// Audit receives one event per call attempt. Optional but recommended.
	Audit AuditFunc
	// Clock is injectable for tests; defaults to time.Now.
	Clock func() time.Time
	// Approvals, when set, is consulted to consume a single-use approval at
	// execution time.
	Approvals ApprovalConsumer
}

// ToolGateway is the frozen execution interface. Gateway is its implementation.
//
// Thread safety: all methods are safe for concurrent use. Calls are independent;
// the gateway holds only counters and a frozen registry.
//
// Resource ownership: the gateway owns no connections and no goroutines. It
// owns the audit callback (invoked synchronously on the calling goroutine) and
// the per-call timers, which are always stopped.
//
// Lifecycle: construct with NewGateway, use concurrently, then Close. After
// Close, Execute returns ErrGatewayClosed and Close is idempotent.
type ToolGateway interface {
	Executor
	// Stats returns the current counters.
	Stats() GatewayStats
	// Close stops accepting calls. Idempotent; safe to call concurrently.
	Close() error
}

// Gateway is the only execution entry point for tools.
type Gateway struct {
	registry       *MapToolRegistry
	interceptor    Interceptor
	defaultTimeout time.Duration
	maxResultBytes int
	audit          AuditFunc
	clock          func() time.Time
	approvals      ApprovalConsumer

	closed atomic.Bool

	mu       sync.Mutex
	attempts int
	executed int
	refused  int
}

const defaultMaxResultBytes = 16 << 10 // 16 KiB

// NewGateway validates the options, freezes the registry and returns a Gateway.
func NewGateway(opts GatewayOptions) (*Gateway, error) {
	if opts.Registry == nil {
		return nil, fmt.Errorf("%w: registry required", ErrNoGuard)
	}
	if opts.Interceptor == nil {
		return nil, ErrNoGuard
	}
	g := &Gateway{
		registry:       opts.Registry,
		interceptor:    opts.Interceptor,
		defaultTimeout: opts.DefaultTimeout,
		maxResultBytes: opts.MaxResultBytes,
		audit:          opts.Audit,
		clock:          opts.Clock,
		approvals:      opts.Approvals,
	}
	if g.defaultTimeout <= 0 {
		g.defaultTimeout = 10 * time.Second
	}
	if g.maxResultBytes <= 0 {
		g.maxResultBytes = defaultMaxResultBytes
	}
	if g.clock == nil {
		g.clock = time.Now
	}
	// A running gateway must never gain a tool: freeze after validating options.
	g.registry.Freeze()
	return g, nil
}

// Stats implements ToolGateway.
func (g *Gateway) Stats() GatewayStats {
	g.mu.Lock()
	defer g.mu.Unlock()
	return GatewayStats{Attempts: g.attempts, Executed: g.executed, Refused: g.refused}
}

// Close implements ToolGateway. Idempotent.
func (g *Gateway) Close() error {
	g.closed.Store(true)
	return nil
}

// Execute implements ToolGateway and Executor.
//
// Order is deliberate and must not be reordered:
//  1. descriptor lookup (unknown -> deny, no handler is invoked)
//  2. enabled check
//  3. schema validation (before any policy hook or side effect)
//  4. policy interceptor
//  5. cancellation re-check, then execution under a bounded context
//
// Every outcome, including refusals, emits exactly one audit event.
func (g *Gateway) Execute(ctx context.Context, req ToolRequest) (ToolResult, error) {
	if g.closed.Load() {
		return ToolResult{}, ErrGatewayClosed
	}

	g.mu.Lock()
	g.attempts++
	g.mu.Unlock()

	started := g.clock()
	// ToolID is deliberately NOT taken from the request here.
	//
	// The audit names the descriptor the registry RESOLVED for this call, and that
	// identity is assigned after Lookup below. Seeding it from req.ToolID would make
	// the early-refusal paths (context already done, unknown tool) report a
	// caller-supplied string, and evidence kind mapping keys on this field.
	event := AuditEvent{
		RunID:      req.RunID,
		CallID:     req.CallID,
		ArgsDigest: ArgsDigest(req.Args),
		// Redacted at the producer: no journal reader can opt out of the masking.
		ArgsRedacted: redact.ToolArgs(string(req.Args)),
		Agent:        req.Agent,
		TaskKey:      req.TaskKey,

		At: started,
	}
	finish := func(verdict Verdict, reason string, res ToolResult, err error) (ToolResult, error) {
		event.Decision = string(verdict)
		if event.Decision == "" {
			event.Decision = "ERROR"
		}
		event.Reason = reason
		event.Duration = g.clock().Sub(started)
		if err != nil {
			event.Err = err.Error()
		}
		g.mu.Lock()
		if err != nil {
			g.refused++
		} else {
			g.executed++
		}
		g.mu.Unlock()
		g.emit(event)
		return res, err
	}

	desc, handler, ok := g.registry.Lookup(req.ToolID)
	if !ok {
		// Unregistered: there is no descriptor to name, and the request string is
		// untrusted text. Record it in the reason (bounded audit detail), not in the
		// provenance field.
		return finish(VerdictDeny, "tool not registered: "+truncateForAudit(req.ToolID),
			ToolResult{}, fmt.Errorf("%w: %s", ErrToolNotFound, req.ToolID))
	}
	// The audit names the descriptor the registry RESOLVED, not the request string.
	// The registry is the only authority on what a tool id means; evidence kind
	// mapping (T6-01 D3) keys on this value, so every path below — including the
	// context-already-done refusal — reports an identity the platform owned.
	event.ToolID = desc.ID
	event.Version = desc.Version
	event.Risk = desc.Risk
	event.Impact = desc.ImpactOf()

	// The context is re-checked AFTER the descriptor is known, so a cancelled call is
	// still attributed to the tool it would have run. Resolving first costs one map
	// lookup on a path that runs no handler either way.
	if err := ctx.Err(); err != nil {
		return finish(VerdictDeny, "context already done", ToolResult{}, fmt.Errorf("%w: %w", ErrTimeout, err))
	}

	if !desc.Enabled {
		return finish(VerdictDeny, "tool disabled", ToolResult{}, fmt.Errorf("%w: %s", ErrToolDisabled, req.ToolID))
	}

	sch, ok := g.registry.schemaFor(req.ToolID)
	if !ok {
		return finish(VerdictDeny, "tool not registered", ToolResult{}, fmt.Errorf("%w: %s", ErrToolNotFound, req.ToolID))
	}
	if err := sch.validate(req.Args); err != nil {
		return finish(VerdictDeny, "arguments rejected by schema", ToolResult{}, err)
	}

	decision, err := g.interceptor.Intercept(ctx, req, desc)
	if err != nil {
		// A failing policy layer is a refusal, never a pass-through.
		return finish(VerdictDeny, "policy error: "+sanitizeReason(err.Error()), ToolResult{},
			fmt.Errorf("%w: %w", ErrDenied, err))
	}
	switch decision.Verdict {
	case VerdictAllow:
		// proceed
	case VerdictRequireApproval:
		return finish(decision.Verdict, nonEmpty(decision.Reason, "approval required"),
			ToolResult{}, fmt.Errorf("%w: %s requires approval", ErrDenied, req.ToolID))
	case VerdictDeny:
		return finish(decision.Verdict, nonEmpty(decision.Reason, "denied"),
			ToolResult{}, fmt.Errorf("%w: %s", ErrDenied, nonEmpty(decision.Reason, "denied")))
	case VerdictOutOfScope:
		// Wrapped in BOTH sentinels: ErrDenied keeps every existing caller (and the
		// "denied" contract) working, while ErrOutOfScope is the typed fact a caller can
		// branch on without reading the message (T6-03 P1-1).
		return finish(decision.Verdict, nonEmpty(decision.Reason, "out of scope"),
			ToolResult{}, fmt.Errorf("%w: %w: %s", ErrDenied, ErrOutOfScope,
				nonEmpty(decision.Reason, "out of scope")))
	default:
		return finish(VerdictDeny, "unknown verdict "+string(decision.Verdict),
			ToolResult{}, fmt.Errorf("%w: unknown verdict", ErrDenied))
	}

	// The policy hook may block long enough for the run deadline to fire. A
	// decision that arrives after cancellation must not start a side effect.
	if err := ctx.Err(); err != nil {
		return finish(VerdictAllow, "context done before execution", ToolResult{}, fmt.Errorf("%w: %w", ErrTimeout, err))
	}

	// Consume a single-use approval at execution time, but ONLY when the policy
	// layer said this call needs one. A read-only ALLOW must never be forced
	// through the approval store: it has no approval row and would be refused.
	if decision.RequiresApproval && g.approvals != nil {
		if err := g.approvals.ConsumeForCall(ctx, req, desc); err != nil {
			return finish(VerdictDeny, "approval not consumable: "+sanitizeReason(err.Error()), ToolResult{},
				fmt.Errorf("%w: %w", ErrDenied, err))
		}
	}

	timeout := desc.Timeout
	if timeout <= 0 {
		timeout = g.defaultTimeout
	}
	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	res, execErr := runHandler(execCtx, handler, req.Args)
	if execErr != nil {
		if errors.Is(execErr, context.DeadlineExceeded) || errors.Is(execErr, context.Canceled) {
			return finish(VerdictAllow, "execution aborted", ToolResult{}, fmt.Errorf("%w: %w", ErrTimeout, execErr))
		}
		return finish(VerdictAllow, "handler error", ToolResult{}, fmt.Errorf("%w: %w", ErrHandler, execErr))
	}

	res.Content, res.Truncated = truncate(res.Content, g.maxResultBytes)
	res.Duration = event.Duration
	// The observation travels with the audit event so it can be journalled; a
	// refusal must never carry one.
	event.Observation = res.Content
	event.ObservationTruncated = res.Truncated
	return finish(VerdictAllow, "executed", res, nil)
}

// Call is a convenience alias for Execute, kept for readable call sites.
func (g *Gateway) Call(ctx context.Context, req ToolRequest) (ToolResult, error) {
	return g.Execute(ctx, req)
}

// Descriptors implements Executor.
func (g *Gateway) Descriptors() []ToolDescriptor { return g.registry.EnabledDescriptors() }

// Registry exposes the frozen registry (read-only usage expected).
func (g *Gateway) Registry() *MapToolRegistry { return g.registry }

// runHandler executes the handler and converts panics into errors so a broken
// tool cannot take the process down.
func runHandler(ctx context.Context, h ToolHandler, args Arguments) (res ToolResult, err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("handler panic: %v", p)
			res = ToolResult{}
		}
	}()
	return h.Execute(ctx, args)
}

func (g *Gateway) emit(e AuditEvent) {
	if g.audit == nil {
		return
	}
	// Audit must never crash a call path.
	defer func() { _ = recover() }()
	g.audit(e)
}

// ArgsDigest is a stable content digest used for audit and deduplication. It is
// not a security control: it does not prevent replay, it supports review.
func ArgsDigest(args []byte) string {
	if len(args) == 0 {
		args = []byte("{}")
	}
	sum := sha256.Sum256(args)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// maxAuditToolID bounds a caller-supplied tool name written into audit detail.
const maxAuditToolID = 64

// truncateForAudit bounds a model-supplied string for use in an audit reason.
func truncateForAudit(s string) string {
	if len(s) <= maxAuditToolID {
		return s
	}
	return s[:maxAuditToolID]
}

const truncationSuffix = "\n[truncated]"

func truncate(s string, max int) (string, bool) {
	if len(s) <= max {
		return s, false
	}
	// The marker counts toward the bound so callers can rely on len<=max.
	max -= len(truncationSuffix)
	if max < 0 {
		max = 0
	}
	// Cut on a rune boundary so the result stays valid UTF-8.
	cut := max
	for cut > 0 && !utf8Start(s[cut]) {
		cut--
	}
	return s[:cut] + truncationSuffix, true
}

func utf8Start(b byte) bool { return b&0xC0 != 0x80 }

func nonEmpty(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}

// sanitizeReason bounds a reason string so audit rows stay small and free of
// multi-line payloads injected by a failing policy implementation.
func sanitizeReason(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	const limit = 200
	if len(s) > limit {
		cut := limit
		for cut > 0 && !utf8Start(s[cut]) {
			cut--
		}
		s = s[:cut] + "..."
	}
	return s
}

var (
	_ ToolGateway = (*Gateway)(nil)
	_ Executor    = (*Gateway)(nil)
)
