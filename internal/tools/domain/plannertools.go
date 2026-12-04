package domain

// Planner run-control tools (T7-01-E): kill_work and steer_work.
//
// These act on RUNNING workers, not on platform state, so they are not writeTool
// (no transaction) and not readTool (they have side effects). They are built
// directly with a write-risk descriptor and delegate the actual control action to
// injected callbacks, so this package does not depend on the process-level worker
// registry (which lives in cmd/agent).
//
//   kill_work  — cancel ONE worker by its task key; the run and other workers are
//                unaffected. The cancel propagates through the worker's context.
//   steer_work — queue a steering message for ONE running worker; the agent loop
//                drains it before its next model turn (no kill, no restart).

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/Yvf3s/agentx/internal/tools"
)

// Planner control tool ids.
const (
	KillWorkToolID  = "kill_work"
	SteerWorkToolID = "steer_work"
)

// KillFunc cancels one worker. Returns true if a live worker was found.
type KillFunc func(runID, taskKey string) bool

// SteerFunc queues a steering message for one worker. Returns true if found.
type SteerFunc func(runID, taskKey, text string) bool

// NewKillWork returns kill_work.
func NewKillWork(kill KillFunc) (tools.ToolDescriptor, tools.ToolHandler) {
	desc := tools.ToolDescriptor{
		ID:          KillWorkToolID,
		Version:     "1.0.0",
		Description: "Terminate ONE running worker by its task key (intent/task id). Cancels that worker's context; the run and other workers continue. Use when a worker is going the wrong way and must stop.",
		InputSchema: json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{
				"task_key":{"type":"string","minLength":1,"maxLength":128},
				"reason":{"type":"string","maxLength":500}
			},
			"required":["task_key"]
		}`),
		Risk:    tools.ToolRiskWrite,
		Timeout: 5 * time.Second,
		Enabled: true,
	}
	return desc, &killWorkHandler{kill: kill}
}

type killWorkHandler struct{ kill KillFunc }

func (h *killWorkHandler) Execute(ctx context.Context, args tools.Arguments) (tools.ToolResult, error) {
	var in struct {
		TaskKey string `json:"task_key"`
		Reason  string `json:"reason"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return tools.ToolResult{}, fmt.Errorf("kill_work: %w", err)
	}
	runID := RunIDFromContext(ctx)
	if runID == "" {
		return tools.ToolResult{}, fmt.Errorf("kill_work: no run in context")
	}
	if h.kill == nil {
		return tools.ToolResult{}, fmt.Errorf("kill_work: not configured")
	}
	found := h.kill(runID, in.TaskKey)
	return jsonResult(map[string]any{"task_key": in.TaskKey, "killed": found})
}

// NewSteerWork returns steer_work.
func NewSteerWork(steer SteerFunc) (tools.ToolDescriptor, tools.ToolHandler) {
	desc := tools.ToolDescriptor{
		ID:          SteerWorkToolID,
		Version:     "1.0.0",
		Description: "Send a steering instruction to ONE running worker by its task key. The message is injected into the worker's conversation before its next model turn — no kill, no restart. Use to correct course in place.",
		InputSchema: json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{
				"task_key":{"type":"string","minLength":1,"maxLength":128},
				"instruction":{"type":"string","minLength":1,"maxLength":2000}
			},
			"required":["task_key","instruction"]
		}`),
		Risk:    tools.ToolRiskWrite,
		Timeout: 5 * time.Second,
		Enabled: true,
	}
	return desc, &steerWorkHandler{steer: steer}
}

type steerWorkHandler struct{ steer SteerFunc }

func (h *steerWorkHandler) Execute(ctx context.Context, args tools.Arguments) (tools.ToolResult, error) {
	var in struct {
		TaskKey     string `json:"task_key"`
		Instruction string `json:"instruction"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return tools.ToolResult{}, fmt.Errorf("steer_work: %w", err)
	}
	runID := RunIDFromContext(ctx)
	if runID == "" {
		return tools.ToolResult{}, fmt.Errorf("steer_work: no run in context")
	}
	if h.steer == nil {
		return tools.ToolResult{}, fmt.Errorf("steer_work: not configured")
	}
	found := h.steer(runID, in.TaskKey, in.Instruction)
	return jsonResult(map[string]any{"task_key": in.TaskKey, "delivered": found})
}
