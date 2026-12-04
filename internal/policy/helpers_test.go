package policy_test

import (
	"context"
	"sync/atomic"

	"github.com/Yvf3s/agentx/internal/tools"
)

// countingHandler counts executions so security tests can assert zero side
// effects on refusal paths.
type countingHandler struct {
	runs atomic.Int64
}

func (h *countingHandler) Execute(context.Context, tools.Arguments) (tools.ToolResult, error) {
	h.runs.Add(1)
	return tools.ToolResult{Content: "ok"}, nil
}
