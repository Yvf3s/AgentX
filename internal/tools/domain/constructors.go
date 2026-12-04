package domain

// readTool / writeTool constructors (T7-01-C).
//
// The two constructors give every domain tool a uniform shape so the tool system
// has ONE way to build a read tool and ONE way to build a write tool, instead of
// each handler re-deriving risk, timeout, permissions and scope rules.
//
//   - readTool:  Risk=read, concurrent-safe, no state change, no network. It runs
//     with no transaction and may be called from many workers at once.
//   - writeTool: Risk=write, requires the evidence.write permission, runs inside a
//     single database transaction so a partial write never lands, and (when an
//     approval store is configured) is subject to the same approval the Guard
//     already enforces for any write.
//
// Both wrap a plain function; the constructors own the descriptor boilerplate and
// the run/project scoping, so a handler body cannot accidentally widen scope.

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/Yvf3s/agentx/internal/store"
	"github.com/Yvf3s/agentx/internal/tools"
)

// ReadSpec describes one read tool.
type ReadSpec struct {
	ID          string
	Version     string
	Description string
	Schema      json.RawMessage
	Timeout     time.Duration
	// Handler runs the read. It receives the validated arguments and the run id
	// (from the tool context, never from arguments). It must be safe for concurrent
	// use and must not modify state.
	Handler func(ctx context.Context, runID string, args json.RawMessage) (tools.ToolResult, error)
}

// ReadTool builds a read-risk descriptor + handler pair.
func ReadTool(spec ReadSpec) (tools.ToolDescriptor, tools.ToolHandler) {
	if spec.Version == "" {
		spec.Version = "1.0.0"
	}
	if spec.Timeout <= 0 {
		spec.Timeout = 10 * time.Second
	}
	desc := tools.ToolDescriptor{
		ID:          spec.ID,
		Version:     spec.Version,
		Description: spec.Description,
		InputSchema: spec.Schema,
		Risk:        tools.ToolRiskRead,
		Timeout:     spec.Timeout,
		Enabled:     true,
	}
	return desc, &readToolHandler{spec: spec}
}

type readToolHandler struct{ spec ReadSpec }

func (h *readToolHandler) Execute(ctx context.Context, args tools.Arguments) (tools.ToolResult, error) {
	if err := ctx.Err(); err != nil {
		return tools.ToolResult{}, err
	}
	runID := RunIDFromContext(ctx)
	return h.spec.Handler(ctx, runID, args)
}

// WriteSpec describes one write tool.
type WriteSpec struct {
	ID          string
	Version     string
	Description string
	Schema      json.RawMessage
	Timeout     time.Duration
	// Store is required: a write tool always runs inside a transaction.
	Store *store.Store
	// Handler runs the write inside tx. It must use tx (not Store.Pool()) so the
	// whole call is atomic. It receives the run id from the tool context.
	Handler func(ctx context.Context, tx store.Tx, runID string, args json.RawMessage) (tools.ToolResult, error)
	// Idempotent, when set, is consulted before the transaction to short-circuit a
	// repeated call (e.g. the same finding id). It returns a cached result and true
	// when the call is a no-op repeat.
	Idempotent func(ctx context.Context, runID string, args json.RawMessage) (tools.ToolResult, bool, error)
}

// WriteTool builds a write-risk descriptor + handler pair that runs in a transaction.
func WriteTool(spec WriteSpec) (tools.ToolDescriptor, tools.ToolHandler) {
	if spec.Version == "" {
		spec.Version = "1.0.0"
	}
	if spec.Timeout <= 0 {
		spec.Timeout = 15 * time.Second
	}
	desc := tools.ToolDescriptor{
		ID:            spec.ID,
		Version:       spec.Version,
		Description:   spec.Description,
		InputSchema:   spec.Schema,
		Risk:          tools.ToolRiskWrite,
		RequiredPerms: []string{"evidence.write"},
		Timeout:       spec.Timeout,
		Enabled:       true,
	}
	return desc, &writeToolHandler{spec: spec}
}

type writeToolHandler struct{ spec WriteSpec }

func (h *writeToolHandler) Execute(ctx context.Context, args tools.Arguments) (tools.ToolResult, error) {
	if err := ctx.Err(); err != nil {
		return tools.ToolResult{}, err
	}
	if h.spec.Store == nil {
		return tools.ToolResult{}, fmt.Errorf("%s: write tool has no store", h.spec.ID)
	}
	runID := RunIDFromContext(ctx)
	if runID == "" {
		return tools.ToolResult{}, fmt.Errorf("%s: write tool requires a run", h.spec.ID)
	}
	if h.spec.Idempotent != nil {
		if res, done, err := h.spec.Idempotent(ctx, runID, args); err != nil {
			return tools.ToolResult{}, err
		} else if done {
			return res, nil
		}
	}
	var out tools.ToolResult
	err := h.spec.Store.InTx(ctx, func(ctx context.Context, tx store.Tx) error {
		res, herr := h.spec.Handler(ctx, tx, runID, args)
		if herr != nil {
			return herr
		}
		out = res
		return nil
	})
	if err != nil {
		return tools.ToolResult{}, err
	}
	return out, nil
}
