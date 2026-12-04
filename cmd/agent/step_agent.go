package main

// step.agent: one agent step as a timeline item.
//
// The cockpit's execution trace needs to answer, per agent, "what was it trying to do, what
// did it decide, what is it doing next". model.turn answers a different question ("a model
// was called": role + round, no text), so the trace had no work-intent to show and could
// only have invented one.
//
// ## What these fields are, and are not
//
// Every field is platform data or the agent's own BOUNDED final message:
//
//	objective    the task the planner assigned, or the goal the agent was given
//	decision     a short factual summary derived from counts and outcomes
//	hypothesis   the candidate the worker was sent to test, taken from its task goal
//	next_action  the tools the loop actually requested this step
//	summary      the agent's closing message, bounded
//
// None of it is chain-of-thought. The model's private reasoning is not journalled, is not
// recoverable from these events, and must never be reconstructed in the UI: a plausible
// "here is what the model was thinking" would be a fabrication about the most sensitive
// part of the system. Decision summaries are what the agent said in the open, not what it
// thought in private.

import (
	"context"
	"fmt"
	"strings"

	"github.com/Yvf3s/agentx/internal/engine"
)

// stepAgent is the payload of one step.agent event.
type stepAgent struct {
	// Agent is the party whose step this is: main | planner | worker.
	Agent string `json:"agent"`
	// TaskKey is the plan-local task this step belongs to (workers only). It is the
	// identity the cockpit groups by, so a step can never be attributed to the wrong lane.
	TaskKey string `json:"task_key,omitempty"`
	// Phase says where in the agent's life the step is: start | turn | end.
	Phase string `json:"phase"`
	// Objective is what the agent was asked to achieve at this step.
	Objective string `json:"objective,omitempty"`
	// Decision summarises what it concluded, derived from records rather than prose.
	Decision string `json:"decision,omitempty"`
	// Hypothesis is the candidate the step is testing (workers: from its assigned goal).
	Hypothesis string `json:"hypothesis,omitempty"`
	// NextAction names the tools the loop requested for this step, in order.
	NextAction []string `json:"next_action,omitempty"`
	// Summary is the agent's own bounded closing text, when it has one.
	Summary string `json:"summary,omitempty"`
	// Round is the step's ordinal within its agent, so the trace can order a lane even if
	// two steps share a timestamp.
	Round int `json:"round,omitempty"`
}

// appendStep journals one agent step. Every caller passes facts it already holds.
func (l *lifecycle) appendStep(ctx context.Context, runID string, step stepAgent) {
	payload := map[string]any{
		"agent": step.Agent, "task_key": step.TaskKey, "phase": step.Phase,
		"objective": bound(step.Objective, 500), "decision": bound(step.Decision, 500),
		"hypothesis": bound(step.Hypothesis, 300), "summary": bound(step.Summary, 800),
		"next_action": step.NextAction, "round": step.Round,
	}
	// A recorded sink lets a test observe the step without a database. It is set only in
	// tests; production leaves it nil and the event goes to the journal.
	if l.onStep != nil {
		l.onStep(payload)
	}
	l.appendEvent(ctx, runID, engine.KindStepAgent, payload)
}

// stepBound trims a text to n runes on a word boundary where possible.
func stepBound(s string, n int) string { return bound(strings.TrimSpace(s), n) }

// countStr renders a count for a decision summary.
func countStr(n int) string { return fmt.Sprintf("%d", n) }

// firstOf returns the first non-empty element, or "".
func firstOf(items []string) string {
	for _, it := range items {
		if strings.TrimSpace(it) != "" {
			return it
		}
	}
	return ""
}

// rejectedNote explains dropped targets in a summary, or "" when none were dropped.
func rejectedNote(n int) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprintf("，另有 %d 个未授权目标被拒绝", n)
}

// unknownsSummary reports the questions the MainAgent had to stop and ask, or "" when the
// intent was complete. It is the agent's own list (intentSpec.questions), not a paraphrase.
func unknownsSummary(unknowns []string) string {
	if len(unknowns) == 0 {
		return ""
	}
	return "存在未知项，需先向用户澄清：" + strings.Join(unknowns, "; ")
}

// traceDecision renders a worker's outcome as a one-line factual summary for the trace.
//
// It is built from counts the platform recorded, never from prose: "完成" with 3 tool calls
// and 1 evidence row is checkable, whereas a sentence the model wrote about itself is not.
func (r workerReport) traceDecision() string {
	parts := []string{"状态 " + r.Status}
	parts = append(parts, "工具调用 "+countStr(r.Usage.ToolCalls))
	if n := len(r.EvidenceIDs); n > 0 {
		parts = append(parts, "证据 "+countStr(n))
	}
	if n := len(r.FindingIDs); n > 0 {
		parts = append(parts, "发现 "+countStr(n))
	}
	if r.StoppedBy != "" {
		parts = append(parts, "停止于 "+r.StoppedBy)
	}
	if n := len(r.Unfinished); n > 0 {
		parts = append(parts, "未完成 "+countStr(n)+" 项")
	}
	return strings.Join(parts, " · ")
}
