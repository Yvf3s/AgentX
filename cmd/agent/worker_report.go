package main

// Worker report: the structured result a worker hands back to the planner.
//
// Why a fixed shape: "the worker wrote it to the database" is not a handoff. The planner
// must be able to read WHAT happened, WHAT it cost, WHAT is unfinished and WHY it stopped,
// without parsing prose. This struct is that contract, and it is persisted on the task
// row (task.result) and journalled (worker.report) so the cockpit can show it and the
// planner can read it in the next round.

import (
	"encoding/json"
	"fmt"
	"strings"
)

// workerReport is the planner-facing result of one worker.
type workerReport struct {
	// TaskID identifies the task this report closes.
	TaskID string `json:"task_id"`
	// Key is the plan-local task key, which is what the planner reasons about.
	Key string `json:"key"`
	// Status is COMPLETED, FAILED or STOPPED.
	Status string `json:"status"`
	// Completed lists what the worker finished.
	Completed []string `json:"completed,omitempty"`
	// Observations are the facts the worker actually saw, in its own words, bounded.
	Observations []string `json:"observations,omitempty"`
	// EvidenceIDs are the evidence rows this task produced.
	EvidenceIDs []string `json:"evidence_ids,omitempty"`
	// FindingIDs are the findings this task recorded.
	FindingIDs []string `json:"finding_ids,omitempty"`
	// Unfinished lists what it did not get to.
	Unfinished []string `json:"unfinished,omitempty"`
	// StopReason explains a failure or an early stop.
	StopReason string `json:"stop_reason,omitempty"`
	// StoppedBy names the limit that ended it (worker_timeout, allowance, ...).
	StoppedBy string `json:"stopped_by,omitempty"`
	// Usage is the worker's actual consumption.
	Usage workerUsage `json:"usage"`
	// SuggestsFollowUp tells the planner whether a further task is warranted.
	SuggestsFollowUp bool `json:"suggests_follow_up"`
	// FollowUpHint is the worker's suggestion, if any.
	FollowUpHint string `json:"follow_up_hint,omitempty"`
}

// workerUsage is the budget the worker actually consumed.
type workerUsage struct {
	Requests   int     `json:"requests"`
	ToolCalls  int     `json:"tool_calls"`
	CostUSD    float64 `json:"cost_usd"`
	ElapsedSec float64 `json:"elapsed_seconds"`
}

// reportStatus values.
const (
	reportCompleted = "COMPLETED"
	reportFailed    = "FAILED"
	reportStopped   = "STOPPED"
)

// maxReportItems bounds each list so a worker cannot flood the journal.
const maxReportItems = 12

// buildWorkerReport assembles the report for one finished worker.
//
// It is built from what the platform knows (status, usage, evidence/finding ids the tool
// ledger recorded) plus the worker's own short summary, so a report cannot claim work the
// platform has no record of.
func buildWorkerReport(taskID, key string, out taskOutcome, suggested []string) workerReport {
	rep := workerReport{
		TaskID:    taskID,
		Key:       key,
		Status:    reportCompleted,
		StoppedBy: out.StoppedBy,
		Usage: workerUsage{
			ToolCalls: out.ToolCalls,
		},
	}
	switch {
	case out.Err != nil && out.StoppedBy != "":
		rep.Status = reportStopped
	case out.Err != nil:
		rep.Status = reportFailed
	case out.Status != "SUCCEEDED":
		rep.Status = reportStopped
	}
	if out.Err != nil {
		rep.StopReason = bound(out.Err.Error(), 500)
	}

	if out.Budget.Used.Requests > 0 {
		rep.Usage.Requests = out.Budget.Used.Requests
	}
	if out.Budget.Used.CostUSD > 0 {
		rep.Usage.CostUSD = out.Budget.Used.CostUSD
	}
	if out.Budget.Used.Elapsed > 0 {
		rep.Usage.ElapsedSec = out.Budget.Used.Elapsed.Seconds()
	}

	// The platform-recorded observations are the authority; the worker's text is a
	// summary and is kept in Observations, never in EvidenceIDs.
	rep.EvidenceIDs = append(rep.EvidenceIDs, out.EvidenceIDs...)
	rep.FindingIDs = append(rep.FindingIDs, out.FindingIDs...)

	// What the plan asked for but the worker never got to do. This is derived, not
	// claimed: a worker that stopped early has no way to tell the planner what was left,
	// and "stopped" without "what is missing" is not a handoff the planner can act on.
	if left := untouchedTools(suggested, out.ToolCalls); len(left) > 0 && rep.Status != reportCompleted {
		rep.Unfinished = left
		rep.SuggestsFollowUp = true
	}

	if text := strings.TrimSpace(out.FinalText); text != "" {
		rep.Completed = append(rep.Completed, bound(firstLines(text, 3), 600))
		rep.Observations = append(rep.Observations, bound(text, 2000))
	}
	rep.Completed = boundStrings(rep.Completed, maxReportItems)
	rep.Observations = boundStrings(rep.Observations, maxReportItems)

	// A stop with a reason implies outstanding work; a clean completion does not, unless
	// the worker recorded unfinished items explicitly.
	rep.SuggestsFollowUp = rep.Status != reportCompleted
	return rep
}

// untouchedTools names SUGGESTED tools a stopped worker never used.
//
// T6-03 Phase 3 replaced the ordered plan with suggestions, so this is no longer "which
// planned call index did we reach": a suggestion is optional and the Worker may use tools
// that were never suggested. What remains useful is the honest statement "these suggestions
// were never touched" — reported ONLY for a worker that did not complete, so a successful
// Worker is never second-guessed for declining an optional hint.
//
// The count is a lower bound on work left undone, and it is labelled as suggestions rather
// than commitments.
func untouchedTools(suggested []string, executed int) []string {
	if len(suggested) == 0 {
		return nil
	}
	if executed >= len(suggested) {
		return nil
	}
	if executed < 0 {
		executed = 0
	}
	out := make([]string, 0, len(suggested)-executed)
	for _, id := range suggested[executed:] {
		out = append(out, id)
	}
	return boundStrings(out, maxReportItems)
}

// firstLines returns at most n non-empty lines joined by "; ".
func firstLines(s string, n int) string {
	var picked []string
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		picked = append(picked, line)
		if len(picked) >= n {
			break
		}
	}
	return strings.Join(picked, " ")
}

// boundStrings trims and caps a list.
func boundStrings(in []string, limit int) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		out = append(out, s)
		if len(out) >= limit {
			break
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// marshal renders the report for persistence.
func (r workerReport) marshal() json.RawMessage {
	b, err := json.Marshal(r)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return b
}

// envelope is the journal form of the report: the SAME document marshal() produces,
// decoded into a map so the event payload carries every field the struct declares.
//
// Why derive it instead of hand-writing a map: the hand-written map in journalReports
// dropped completed, observations, stop_reason and follow_up_hint, so the cockpit rendered
// those four as empty while the API "decoded" them and no test failed. Deriving the map
// from the struct makes that drift impossible: a field added to workerReport appears in
// the journal automatically.
func (r workerReport) envelope() map[string]any {
	out := map[string]any{}
	if err := json.Unmarshal(r.marshal(), &out); err != nil {
		return map[string]any{"task_id": r.TaskID, "key": r.Key, "status": r.Status}
	}
	return out
}

// summary is the one-line form the planner reads in its status digest.
func (r workerReport) summary() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s [%s]", r.Key, r.Status)
	if len(r.EvidenceIDs) > 0 {
		fmt.Fprintf(&sb, " evidence=%s", strings.Join(r.EvidenceIDs, ","))
	}
	if len(r.FindingIDs) > 0 {
		fmt.Fprintf(&sb, " findings=%s", strings.Join(r.FindingIDs, ","))
	}
	fmt.Fprintf(&sb, " tools=%d", r.Usage.ToolCalls)
	if r.StoppedBy != "" {
		fmt.Fprintf(&sb, " stopped_by=%s", r.StoppedBy)
	}
	// The concrete failure reason (e.g. "required tool failed: http_probe=out_of_scope")
	// is part of the handoff: "it failed" without WHY is not actionable for the planner
	// or the operator. Bounded so a long provider error cannot flood the row.
	if r.StopReason != "" {
		fmt.Fprintf(&sb, " reason=%s", bound(r.StopReason, 300))
	}
	return sb.String()
}
