package domain

// Interactive shell tools (T7-01-F): shell_open and shell_send.
//
// These drive a long-lived shell session (see internal/tools/shell). They are
// DISTINCT from Bash: Bash runs one command to completion; these start a session
// and interact with it. They are write-risk (they start processes) and are only
// injected when an agent's binding enables interactive_shell.

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/Yvf3s/agentx/internal/tools"
	"github.com/Yvf3s/agentx/internal/tools/shell"
)

// Shell tool ids.
const (
	ShellOpenToolID = "shell_open"
	ShellSendToolID = "shell_send"
)

// NewShellOpen returns shell_open: start an interactive session.
func NewShellOpen(mgr *shell.Manager) (tools.ToolDescriptor, tools.ToolHandler) {
	desc := tools.ToolDescriptor{
		ID:          ShellOpenToolID,
		Version:     "1.0.0",
		Description: "Start an interactive shell session running a command in the workspace. Returns a session_id used by shell_send. Sessions are run-scoped and expire. Use Bash for one-shot commands; use this only for interactive programs.",
		InputSchema: json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{
				"session_id":{"type":"string","minLength":1,"maxLength":64},
				"command":{"type":"string","minLength":1,"maxLength":2048}
			},
			"required":["session_id","command"]
		}`),
		Risk:    tools.ToolRiskWrite,
		Timeout: 10 * time.Second,
		Enabled: true,
	}
	return desc, &shellOpenHandler{mgr: mgr}
}

type shellOpenHandler struct{ mgr *shell.Manager }

func (h *shellOpenHandler) Execute(ctx context.Context, args tools.Arguments) (tools.ToolResult, error) {
	var in struct {
		SessionID string `json:"session_id"`
		Command   string `json:"command"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return tools.ToolResult{}, fmt.Errorf("shell_open: %w", err)
	}
	runID := RunIDFromContext(ctx)
	if runID == "" {
		return tools.ToolResult{}, fmt.Errorf("shell_open: no run in context")
	}
	if h.mgr == nil {
		return tools.ToolResult{}, fmt.Errorf("shell_open: no shell manager configured")
	}
	if _, err := h.mgr.Open(ctx, runID, in.SessionID, in.Command); err != nil {
		return tools.ToolResult{}, fmt.Errorf("shell_open: %w", err)
	}
	return jsonResult(map[string]any{"session_id": in.SessionID, "opened": true})
}

// NewShellSend returns shell_send: write input and read output.
func NewShellSend(mgr *shell.Manager) (tools.ToolDescriptor, tools.ToolHandler) {
	desc := tools.ToolDescriptor{
		ID:          ShellSendToolID,
		Version:     "1.0.0",
		Description: "Send input to an interactive shell session and return the output observed so far. Use the session_id from shell_open.",
		InputSchema: json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{
				"session_id":{"type":"string","minLength":1,"maxLength":64},
				"input":{"type":"string","maxLength":4096}
			},
			"required":["session_id"]
		}`),
		Risk:    tools.ToolRiskWrite,
		Timeout: 10 * time.Second,
		Enabled: true,
	}
	return desc, &shellSendHandler{mgr: mgr}
}

type shellSendHandler struct{ mgr *shell.Manager }

func (h *shellSendHandler) Execute(ctx context.Context, args tools.Arguments) (tools.ToolResult, error) {
	var in struct {
		SessionID string `json:"session_id"`
		Input     string `json:"input"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return tools.ToolResult{}, fmt.Errorf("shell_send: %w", err)
	}
	runID := RunIDFromContext(ctx)
	if runID == "" {
		return tools.ToolResult{}, fmt.Errorf("shell_send: no run in context")
	}
	if h.mgr == nil {
		return tools.ToolResult{}, fmt.Errorf("shell_send: no shell manager configured")
	}
	out, err := h.mgr.Send(ctx, runID, in.SessionID, in.Input)
	if err != nil {
		return tools.ToolResult{}, fmt.Errorf("shell_send: %w", err)
	}
	return tools.ToolResult{Content: out}, nil
}
