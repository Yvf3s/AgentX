package acceptance

// Task completion judgement (T6-03 Phase 3, §3.6).
//
// # Why the model no longer decides
//
// The old rule was: if the Worker's closing text ended with the "completed" reason, and
// every tool the PLANNER had written into the task had at least one successful attempt,
// the task was SUCCEEDED. Both halves were model-controlled: the Planner (a model) chose
// which tools counted, and a `"required": false` on any of them removed it from the check
// entirely. A task could therefore succeed while doing nothing, and — the failure the
// review found — could also succeed when the SECOND call of a repeated tool failed,
// because the first success masked it.
//
// # What replaces it
//
// A task is SUCCEEDED only when the PLATFORM can observe each of these from real records:
//
//	execution        the worker ran and did not end in a limit/timeout/cancel
//	tool_success     no required tool call failed (paired by call id, not by tool name)
//	candidates       no candidate is left unhandled (probed, or skipped with a reason)
//	evidence         when the task produced findings, each cites at least one real evidence row
//
// Anything the platform cannot observe is reported as UNVERIFIED, never assumed. This is
// the difference between "the model says it is done" and "the platform can show it is done".

import (
	"fmt"
	"sort"
	"strings"
)

// Verdict is the platform's own judgement of one task.
type Verdict string

const (
	// Passed means every criterion the platform could check was satisfied.
	Passed Verdict = "PASSED"
	// Failed means a criterion was violated and the task did not do its job.
	Failed Verdict = "FAILED"
	// Unverified means the platform cannot decide from the records it has. It is NOT a
	// pass: a task that cannot be shown to be complete must not be reported as complete.
	Unverified Verdict = "UNVERIFIED"
)

// Criteria names the observations the platform makes. They are stable identifiers so a
// report can say WHICH criterion failed.
type Criteria struct {
	// ExecutionStopped is the worker's termination reason, "" when it completed normally.
	ExecutionStopped string
	// RequiredToolFailures are the tool ids whose REQUIRED call failed, paired per call.
	RequiredToolFailures []string
	// UnresolvedCandidates is how many candidate targets were neither probed nor skipped.
	UnresolvedCandidates int
	// FindingsWithoutEvidence is how many findings this task recorded that cite no evidence.
	FindingsWithoutEvidence int
	// EvidenceRecordAttemptFailed is true when an evidence_record call itself failed; the
	// evidence pipeline is then broken, which is a system fault rather than model slack.
	EvidenceRecordAttemptFailed bool
	// ToolCalls is how many tool calls the task made. Zero calls with a claim of completion
	// is not proof of anything; it is reported as UNVERIFIED.
	ToolCalls int
	// ConclusionOnly marks a task whose objective is to CONCLUDE, not to execute: a
	// reporting or analysis step that works from what earlier tasks recorded. Such a task
	// legitimately makes no tool call, so its product is the produced text, and the platform
	// checks that the text exists instead of demanding activity.
	//
	// The distinction matters because "a task that did nothing" and "a task whose job is to
	// write a conclusion" look identical in the tool ledger, and only the task's stated
	// purpose separates them. This flag is set by the platform from the task contract, never
	// by the model's own claim.
	ConclusionOnly bool
	// ProducedText is the worker's final text, used only for ConclusionOnly tasks.
	ProducedText string
	// Probes is how many tool calls actually reached the target (probes and shell calls).
	// FactsRecorded is how many successful record_fact calls the task made.
	//
	// These two together answer the question that cost a real run: did the worker LOOK and
	// then write down what it saw? Measured on run-0a92eb9da4032782 the worker made 26
	// probing calls and recorded zero facts, so the planner never learned "length 15-17
	// returns an empty body" and could not refine the payload. The run timed out with the
	// answer one character away.
	Probes        int
	FactsRecorded int
	// AcceptanceCriteria are the planner's stated conditions. They are DESCRIPTIVE only:
	// the platform cannot evaluate free text, so they are carried into the report for the
	// operator and never silently treated as met.
	AcceptanceCriteria []string
}

// Result is the platform's verdict plus the reason a human can act on.
type Result struct {
	Verdict Verdict
	// Reason names the failing criterion in Simplified Chinese, with raw identifiers kept.
	Reason string
	// Checked lists the criteria that produced this verdict, so a report can show that a
	// PASS is a positive observation rather than an absence of failures.
	Checked []string
	// UnmetCriteria echoes the planner's stated criteria that the platform could not
	// evaluate. They are reported, never assumed satisfied.
	UnmetCriteria []string
}

// Judge decides the task outcome from observed facts.
func Judge(c Criteria) Result {
	var checked []string

	// 1. Execution: a worker stopped by a limit did not finish, whatever it wrote.
	checked = append(checked, "execution")
	if c.ExecutionStopped != "" {
		return Result{
			Verdict:       Failed,
			Reason:        "worker 未正常结束（" + c.ExecutionStopped + "），不以收尾文字判定完成",
			Checked:       checked,
			UnmetCriteria: c.AcceptanceCriteria,
		}
	}

	// 2. Required tool failures, paired by call id upstream so a later failure cannot be
	// masked by an earlier success.
	checked = append(checked, "tool_success")
	if len(c.RequiredToolFailures) > 0 {
		sort.Strings(c.RequiredToolFailures)
		return Result{
			Verdict: Failed,
			Reason: "必需工具调用失败：" + strings.Join(c.RequiredToolFailures, ", ") +
				"（按 call_id 逐次判定，前一次成功不掩盖后一次失败）",
			Checked:       checked,
			UnmetCriteria: c.AcceptanceCriteria,
		}
	}

	// 3. Evidence pipeline: a failed evidence_record is a system fault; the task cannot be
	// called complete when its observation could not be persisted.
	checked = append(checked, "evidence_pipeline")
	if c.EvidenceRecordAttemptFailed {
		return Result{
			Verdict:       Failed,
			Reason:        "evidence_record 调用失败：观测无法入库，任务不能判定完成",
			Checked:       checked,
			UnmetCriteria: c.AcceptanceCriteria,
		}
	}

	// 4. Candidates: an unhandled candidate is exactly the gap the old judgement ignored.
	checked = append(checked, "candidates")
	if c.UnresolvedCandidates > 0 {
		return Result{
			Verdict: Failed,
			Reason: fmt.Sprintf(
				"仍有 %d 个候选目标既未探测也未记录跳过原因（可用 candidate_disposition 声明跳过）",
				c.UnresolvedCandidates),
			Checked:       checked,
			UnmetCriteria: c.AcceptanceCriteria,
		}
	}

	// 5. Findings must cite evidence. A finding without evidence is an assertion.
	checked = append(checked, "evidence_support")
	if c.FindingsWithoutEvidence > 0 {
		return Result{
			Verdict:       Failed,
			Reason:        fmt.Sprintf("%d 个 finding 没有引用任何证据", c.FindingsWithoutEvidence),
			Checked:       checked,
			UnmetCriteria: c.AcceptanceCriteria,
		}
	}

	// 6. Activity: a task that made no tool call cannot be shown to have done anything,
	// UNLESS its job is to conclude. That exception is narrow and explicit rather than an
	// absence of evidence: a conclusion task's product is its text, so the platform requires
	// the text to exist.
	checked = append(checked, "activity")
	if c.ToolCalls == 0 {
		if !c.ConclusionOnly {
			return Result{
				Verdict: Unverified,
				Reason: "任务未执行任何工具调用：平台无法证明验收条件已满足" +
					"（未失败，但也不判定为完成）",
				Checked:       checked,
				UnmetCriteria: c.AcceptanceCriteria,
			}
		}
		if strings.TrimSpace(c.ProducedText) == "" {
			return Result{
				Verdict:       Failed,
				Reason:        "结论类任务没有产出任何结论文本",
				Checked:       checked,
				UnmetCriteria: c.AcceptanceCriteria,
			}
		}
	}

	// 7. Recording: a worker that probed but recorded nothing has thrown away the only thing
	// the next round can build on.
	//
	// This is deliberately about RECORDING, not about how many attempts were made. A worker
	// is free to change direction after one probe — that is correct in an open environment
	// where the planner's hypothesis is often wrong and hammering it wastes budget and
	// creates noise. What it may not do is leave the result unrecorded, because then the
	// planner re-plans blind and the same ground is covered twice.
	//
	// The threshold is intentionally low: ONE fact covers a whole task's worth of probing
	// when the worker summarises what it established. This is a floor, not a quota.
	checked = append(checked, "recording")
	if c.Probes > 0 && c.FactsRecorded == 0 {
		return Result{
			Verdict: Unverified,
			Reason: "任务做了 " + fmt.Sprint(c.Probes) + " 次探测但没有记录任何 fact：" +
				"平台无法把这次探索的结论交给下一轮，等于白跑" +
				"（用 record_fact 记录你确认了什么、排除了什么）",
			Checked:       checked,
			UnmetCriteria: c.AcceptanceCriteria,
		}
	}

	return Result{
		Verdict: Passed,
		Reason: "平台观测到的验收条件均已满足" +
			"（执行正常、必需工具无失败、候选已处置、finding 均有证据支撑、探索结论已记录）",
		Checked:       checked,
		UnmetCriteria: c.AcceptanceCriteria,
	}
}
