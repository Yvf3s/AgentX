// Package tools defines the single tool entry point for every caller.
//
// # Frozen public contract (ADR-0005 §2)
//
// The frozen surface of this package is:
//
//	ToolDescriptor, ToolResponseImpact, ToolRisk
//	ToolHandler, Arguments, ToolResult
//	ToolRegistry (interface), NewToolRegistry, ImmutableToolRegistry, MapToolRegistry
//	ToolGateway (interface), Gateway, GatewayOptions, NewGateway
//	ToolRequest, Execute
//	AuditEvent, AuditFunc, GatewayStats
//	errors: ErrToolNotFound, ErrToolDisabled, ErrSchemaInvalid, ErrArgsInvalid,
//	        ErrDenied, ErrNoGuard, ErrDuplicateTool, ErrHandlerMissing, ErrHandler,
//	        ErrTimeout, ErrGatewayClosed
//
// Everything else is internal and may be refactored at any time.
//
// # Security model
//
//	model proposes -> descriptor lookup -> schema validation -> Guard decision
//	-> handler execution -> structured result + audit
//
// Invariants enforced here, not by convention:
//   - Nothing executes unless a descriptor is registered and Enabled.
//   - Nothing executes unless the Guard returns ALLOW. A missing Guard refuses
//     construction; a Guard that errors refuses the call.
//   - The model cannot widen a descriptor: impact, permissions and timeouts come
//     from the Go registration, never from model output. The model-visible
//     schema deliberately omits the `impact` property, so a model cannot even
//     attempt to declare its own risk level.
//   - Arguments are validated against the descriptor's restricted JSON Schema
//     before any policy hook or side effect.
//   - No interface here accepts a command string. Richer capabilities are added
//     as typed descriptors in Phase 3, after isolation is proven.
package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// ToolRisk classifies the blast radius of a tool. It feeds the Guard policy.
type ToolRisk string

const (
	// ToolRiskRead observes state without modifying the target or the platform.
	ToolRiskRead ToolRisk = "read"
	// ToolRiskWrite changes platform state (records, evidence metadata).
	ToolRiskWrite ToolRisk = "write"
	// ToolRiskDestructive may destroy data or alter a remote target.
	ToolRiskDestructive ToolRisk = "destructive"
)

// Valid reports whether the risk class is known. Unknown risk is denied.
func (r ToolRisk) Valid() bool {
	switch r {
	case ToolRiskRead, ToolRiskWrite, ToolRiskDestructive:
		return true
	default:
		return false
	}
}

// String returns the stable wire form used in audit records.
func (r ToolRisk) String() string { return string(r) }

// ToolResponseImpact declares what a call changes. Unlike ToolRisk it is not
// supplied by the tool author and is not registered: it is derived per call by
// the real descriptor configuration, so a tool cannot understate its own effect.
//
// The set is closed; an unknown value is a misuse and is rejected.
type ToolResponseImpact uint8

const (
	// ImpactReadOnly means the call changes neither the target nor the platform.
	ImpactReadOnly ToolResponseImpact = iota + 1
	// ImpactPlatformWrite means only platform state is modified (records,
	// evidence metadata). The target is untouched.
	ImpactPlatformWrite
	// ImpactTargetMutating means the target may be modified.
	ImpactTargetMutating
)

// Valid reports whether the impact value is part of the closed set.
func (i ToolResponseImpact) Valid() bool {
	switch i {
	case ImpactReadOnly, ImpactPlatformWrite, ImpactTargetMutating:
		return true
	default:
		return false
	}
}

// String returns the stable wire form.
func (i ToolResponseImpact) String() string {
	switch i {
	case ImpactReadOnly:
		return "read_only"
	case ImpactPlatformWrite:
		return "platform_write"
	case ImpactTargetMutating:
		return "target_mutating"
	default:
		return "invalid"
	}
}

// Arguments is the model-supplied argument object, already schema-checked by the
// Gateway before a handler sees it. Values remain untrusted data: a handler must
// never build a shell command from them or treat them as a credential.
type Arguments = json.RawMessage

// ToolResult is the structured outcome of an executed tool.
type ToolResult struct {
	// Content is the text returned to the model. Bounded by GatewayOptions.
	Content string
	// Data is optional structured output for programmatic consumers.
	Data json.RawMessage
	// Duration is the wall-clock execution time.
	Duration time.Duration
	// Truncated reports that Content was clipped by the output bound.
	Truncated bool
}

// ToolDescriptor is the immutable contract of a tool.
//
// The Go registration is the source of truth for impact, permissions and limits.
// Database metadata may later override a description, but must never grant a
// capability the registered handler does not have.
type ToolDescriptor struct {
	// ID is the stable tool identifier presented to the model.
	ID string
	// Version allows schema evolution without silently changing behaviour.
	Version string
	// Description is shown to the model. It must stay free of instructions that
	// could be interpreted as policy.
	Description string
	// InputSchema is a JSON Schema object restricted to the documented subset.
	// The `impact` property is reserved and rejected here.
	InputSchema json.RawMessage
	// Risk is asserted by the handler author and reviewed in code.
	Risk ToolRisk
	// RequiredPerms are permission strings the caller must hold.
	RequiredPerms []string
	// Timeout bounds a single execution. Zero means "use the gateway default".
	Timeout time.Duration
	// Enabled allows disabling without removing the registration.
	Enabled bool
}

// String renders the descriptor identity for logs.
func (d ToolDescriptor) String() string { return fmt.Sprintf("%s@%s", d.ID, d.Version) }

// ImpactOf maps the declared risk of a registration to the impact of a call.
//
// This is the only place risk becomes impact, and it is derived from the Go
// registration, never from model output.
func (d ToolDescriptor) ImpactOf() ToolResponseImpact {
	switch d.Risk {
	case ToolRiskRead:
		return ImpactReadOnly
	case ToolRiskWrite:
		return ImpactPlatformWrite
	case ToolRiskDestructive:
		return ImpactTargetMutating
	default:
		return 0
	}
}

// ToolHandler executes a validated request.
//
// Contract: safe for concurrent use; must honour ctx cancellation; must not
// retain the Arguments slice after returning.
type ToolHandler interface {
	Execute(ctx context.Context, args Arguments) (ToolResult, error)
}

// ToolRequest is one call request arriving at the Gateway.
type ToolRequest struct {
	ToolID string
	Args   Arguments
	RunID  string
	// CallID correlates the result with the model tool call that requested it.
	CallID string
	// Agent and TaskKey identify the party issuing the call (main | planner | worker) and
	// the plan-local task for a worker.
	//
	// The audit hook runs AFTER the call and receives only the AuditEvent, not the per-call
	// context, so a label that lives only on the context cannot reach the journal. It has to
	// travel on the request.
	//
	// Additive: callers that leave them empty still compile and behave as before.
	Agent   string
	TaskKey string
}

// Errors returned by the Gateway. Callers branch on these with errors.Is; no
// caller may branch on error text.
var (
	// ErrToolNotFound: the requested ID is not registered.
	ErrToolNotFound = errors.New("tools: tool not found")
	// ErrToolDisabled: registered but disabled.
	ErrToolDisabled = errors.New("tools: tool disabled")
	// ErrSchemaInvalid: the descriptor schema itself is unusable.
	ErrSchemaInvalid = errors.New("tools: invalid descriptor schema")
	// ErrArgsInvalid: the call arguments do not satisfy the schema.
	ErrArgsInvalid = errors.New("tools: arguments rejected by schema")
	// ErrDenied: the Guard refused the call.
	ErrDenied = errors.New("tools: denied by policy")
	// ErrOutOfScope: the Guard refused the call SPECIFICALLY because the target is
	// outside the authorized scope. It is a distinct sentinel (T6-03 P1-1) so callers can
	// tell "wrong target" from "not permitted" by errors.Is, never by matching message
	// text. A database outage reported as "not authorized" must not be classified as a
	// scope rejection, or a benchmark silently counts infrastructure failure as a policy
	// decision.
	ErrOutOfScope = errors.New("tools: target is outside the authorized scope")
	// ErrNoGuard: a guard was required but none was configured (fail closed).
	ErrNoGuard = errors.New("tools: no guard configured; refusing to execute")
	// ErrDuplicateTool: registration conflict.
	ErrDuplicateTool = errors.New("tools: duplicate tool id")
	// ErrHandlerMissing: descriptor registered without a handler.
	ErrHandlerMissing = errors.New("tools: descriptor registered without handler")
	// ErrHandler: the handler failed.
	ErrHandler = errors.New("tools: handler failed")
	// ErrTimeout: the handler exceeded its budget or the context was done.
	ErrTimeout = errors.New("tools: execution timed out")
	// ErrGatewayClosed: the gateway was closed before this call.
	ErrGatewayClosed = errors.New("tools: gateway closed")
)

// AuditEvent is emitted for every call attempt, allowed or not. The engine
// persists it; the Gateway itself performs no I/O.
type AuditEvent struct {
	RunID      string
	CallID     string
	ToolID     string
	Version    string
	Risk       ToolRisk
	Impact     ToolResponseImpact
	Decision   string
	Reason     string
	ArgsDigest string
	// ArgsRedacted is the call's arguments as the journal may keep them: credential-shaped
	// values masked (see cmd/agent/redact.go), bounded, structure preserved.
	//
	// It exists because an execution trace is only useful if the operator can see WHAT was
	// sent. A digest proves the arguments were recorded somewhere, not what they were, so
	// "the agent posted a credential" and "the agent posted an empty body" looked identical.
	//
	// Why the RAW arguments are not exposed: they are attacker- and operator-controlled and
	// routinely carry bearer tokens, cookies and API keys, and the journal is durable,
	// exported and read by people who should not hold them. Masking happens in the producer
	// before the value leaves the process, so no journal reader can opt out of it.
	//
	// Additive: existing AuditFunc implementations ignore it, and no signature changed.
	ArgsRedacted string
	// Agent names the party that issued the call (main | planner | worker), and TaskKey the
	// plan-local task for a worker. They are stamped by the dispatching code and carried on
	// the context, so attribution is a property of the CALL rather than an inference from
	// position in the journal — which is wrong as soon as two workers run concurrently.
	//
	// Additive: empty for callers that do not stamp a context.
	Agent    string
	TaskKey  string
	Duration time.Duration
	Err      string
	At       time.Time
	// Observation is the bounded, already-truncated tool output of a successful
	// call. It is empty for refusals and errors.
	//
	// It exists so an observation can be recorded as evidence and cited later
	// (T6-01 D3): the journal keeps only the digest, and evidence must be able to
	// reference what a tool actually returned rather than text a model typed.
	// It is the same content the model received, so it adds no new exposure surface.
	Observation string
	// ObservationTruncated reports whether the gateway cut Observation at its
	// result bound. It is the gateway's own flag rather than a length guess by the
	// journal writer, so the record states what actually happened.
	ObservationTruncated bool
}

// AuditFunc receives audit events. It must be fast and must not call back into
// the gateway.
type AuditFunc func(AuditEvent)

// GatewayStats reports call counters for diagnostics.
type GatewayStats struct {
	Attempts int
	Executed int
	Refused  int
}

// Executor is the minimal execution surface consumed by the agent loop.
// Declaring it here instead of importing the concrete gateway keeps the loop
// testable and keeps the dependency arrow pointing at the interface.
type Executor interface {
	// Execute validates, authorizes and runs one call. Implementations must be
	// safe for concurrent use and must return promptly when ctx is done.
	Execute(ctx context.Context, req ToolRequest) (ToolResult, error)
	// Descriptors returns the descriptors advertised to the model (enabled
	// only), sorted by ID.
	Descriptors() []ToolDescriptor
}
