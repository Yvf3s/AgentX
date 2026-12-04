package agent

// Context compaction (T6-04 P0-4).
//
// # Why compaction, not refusal
//
// The input ceiling (8192 tokens) exists to stop a runaway prompt from being paid for. But a
// run that is making real progress can legitimately accumulate a large history: every tool
// result is appended, and a long assessment produces many. Refusing the request at that point
// would end a task that was going to finish — the budget would be deciding completion, which
// is exactly what T6-04 forbids.
//
// So when the prompt is over the ceiling, the loop COMPACTS it first: keep what the task
// needs to continue, drop what it does not, and re-measure. Only if compaction cannot get
// under the ceiling does the run pause (PAUSED_CONTEXT_LIMIT), which is a recoverable state,
// not a failure.
//
// # What is kept, and why
//
// The compaction is a pure function of the message list — it does not know about the domain,
// so it cannot preserve "the CandidateLedger" by name. What it preserves is the STRUCTURE that
// carries those facts:
//
//   - the system prompt (role, language policy) — always;
//   - the first user message (the goal / objective) — always;
//   - the most recent turns, verbatim — the live working set;
//   - for older turns, the ASSISTANT's text (its decisions and reasoning) but a TRUNCATED
//     tool result, because a stale 16 KiB probe body is the bulk of the waste and its
//     conclusion has usually already been recorded as evidence.
//
// The CandidateLedger, Evidence and budget state live in the PLATFORM, not in the transcript:
// they are re-injected into the goal by the lifecycle on every worker turn, so dropping old
// tool bodies does not lose them. This is why compaction can be aggressive about tool output
// without losing task state.

import (
	"fmt"
	"strings"

	"github.com/Yvf3s/agentx/internal/llm"
)

// compactKeepRecentTurns is how many trailing assistant/tool exchanges are kept verbatim.
//
// Two is enough for the model to see "what I just did and what came back" and decide the next
// step; older turns contribute their assistant text (kept) and a truncated tool body.
const compactKeepRecentTurns = 2

// compactToolBodyBytes bounds a retained tool result after compaction.
//
// A tool result is the single largest thing in a transcript (up to 16 KiB). After compaction a
// stale one keeps its head and tail — enough to recognise what it was — and loses the middle.
const compactToolBodyBytes = 400

// compactRecentToolBodyBytes bounds a tool body in the RECENT turns. It is larger than the old
// limit (the model needs more of what it just got) but still bounded, because one 16 KiB result
// can exceed the entire ceiling by itself.
const compactRecentToolBodyBytes = 2000

// CompactResult reports what compaction did, so the caller can log and decide.
type CompactResult struct {
	Messages []llm.Message
	// Tools is the tool descriptor set the caller must send. It equals the input set
	// unless tool descriptors had to be dropped (see DroppedTools).
	Tools []llm.ToolSpec
	// Before / After are the estimated prompt tokens.
	Before int
	After  int
	// Floor is the irreducible cost of this request: the system prompt, the goal, the
	// last exchange and the tool descriptors. Compaction cannot go below it. When Floor
	// alone exceeds the ceiling, no transcript reduction can ever help, and the caller
	// must treat the ceiling as misconfigured rather than retry.
	Floor int
	// FloorToolsTokens is the tool-descriptor share of Floor. It is reported separately
	// because it is the only part an operator can reduce without touching the ceiling.
	FloorToolsTokens int
	// DroppedToolBodies counts tool results that were truncated.
	DroppedToolBodies int
	// DroppedMessages counts messages removed entirely.
	DroppedMessages int
	// DroppedTools counts tool descriptors removed as a last resort.
	DroppedTools int
	// Changed is true when the message list or the tool set differs from the input.
	Changed bool
}

// Compact reduces a message list so its estimated prompt fits under ceiling tokens.
//
// It returns the compacted list and a report. If even the minimal form (system + goal + the
// last exchange, tool bodies truncated) is still over the ceiling, it returns ok=false and the
// caller must PAUSE rather than send or fail.
//
// The function never removes the system prompt or the first user message: those are the role
// and the objective, and a model without them cannot continue the task.
func Compact(messages []llm.Message, tools []llm.ToolSpec, ceiling int) (CompactResult, bool) {
	before := EstimatePromptTokens(llm.Request{Messages: messages, Tools: tools})
	res := CompactResult{Before: before, After: before}

	if ceiling <= 0 || before <= ceiling {
		res.Messages = messages
		res.Tools = tools
		res.Floor, res.FloorToolsTokens = floorCost(messages, tools)
		return res, true
	}

	// Split into: leading (system + first user) which is always kept, and the rest.
	lead := 0
	for lead < len(messages) && (messages[lead].Role == llm.RoleSystem || lead == 0) {
		lead++
	}
	// Ensure the first user message (the goal) is in the lead even if a system prompt precedes
	// it: the goal is the first non-system message.
	if lead < len(messages) && messages[lead].Role == llm.RoleUser {
		lead++
	}
	if lead > len(messages) {
		lead = len(messages)
	}
	head := append([]llm.Message(nil), messages[:lead]...)
	rest := messages[lead:]

	// Keep the trailing turns verbatim; truncate tool bodies in everything older.
	keepFrom := len(rest) - compactKeepRecentTurns*2
	if keepFrom < 0 {
		keepFrom = 0
	}

	out := append([]llm.Message(nil), head...)
	for i, m := range rest {
		recent := i >= keepFrom
		if m.Role == llm.RoleTool {
			// EVERY tool body is bounded, recent ones more generously. A single 16 KiB result
			// can exceed the whole ceiling on its own, so "keep the last exchange verbatim"
			// cannot be unconditional: the last exchange is kept in SHAPE (head+tail) but not
			// in full. Its conclusion is what matters, and that is in the head/tail.
			limit := compactToolBodyBytes
			if recent {
				limit = compactRecentToolBodyBytes
			}
			truncated := truncateMiddle(m.Content, limit)
			if truncated != m.Content {
				res.DroppedToolBodies++
			}
			m.Content = truncated
		}
		out = append(out, m)
	}

	after := EstimatePromptTokens(llm.Request{Messages: out, Tools: tools})
	res.Messages = out
	res.After = after
	res.Changed = true

	if after <= ceiling {
		return res, true
	}

	// Still too big: progressively drop the OLDEST body messages, keeping the last exchange.
	// This is the hard floor of compaction — a stale exchange contributes nothing the model
	// needs to decide the next step, and the facts it produced live in the platform (evidence,
	// candidate ledger), not in the transcript.
	body := out[len(head):]
	keepTail := 2 // the most recent exchange
	for keepTail < len(body) {
		trimmed := append([]llm.Message(nil), head...)
		trimmed = append(trimmed, body[len(body)-keepTail:]...)
		final := EstimatePromptTokens(llm.Request{Messages: trimmed, Tools: tools})
		if final <= ceiling {
			res.Messages = trimmed
			res.After = final
			res.DroppedMessages += len(body) - keepTail
			return res, true
		}
		keepTail += 2 // drop one more old exchange and re-measure
	}
	// Even the last exchange does not fit.
	trimmed := append([]llm.Message(nil), head...)
	if len(body) > 0 {
		trimmed = append(trimmed, body[len(body)-1])
	}
	final := EstimatePromptTokens(llm.Request{Messages: trimmed, Tools: tools})
	res.Messages = trimmed
	res.After = final
	res.DroppedMessages += len(body) - 1
	if final <= ceiling {
		return res, true
	}

	// HISTORY IS NOW AT ITS FLOOR. What is left is fixed overhead: the system prompt, the
	// goal, the last exchange, and the TOOL DESCRIPTORS.
	//
	// The T8 pilot hit exactly this: ceiling=8192, prompt=8234, after compaction 8198, with
	// 36 tool descriptors charged to every request. Compaction had already removed
	// everything it is allowed to remove and was still over, so "pause and let the operator
	// shrink the context" was advice nobody could act on — the transcript was not the
	// problem. Dropping descriptors is the only remaining lever, and it is a real cost (a
	// dropped tool cannot be called), so it is the LAST resort and it is always reported.
	res.Floor, res.FloorToolsTokens = floorCost(trimmed, tools)

	// Floor > ceiling here by construction: `trimmed` is the last-exchange form and it was
	// just measured above the ceiling. The only remaining lever is the descriptor set.
	kept, dropped := dropToolsToFit(trimmed, tools, ceiling)
	if dropped > 0 {
		res.Tools = kept
		res.DroppedTools = dropped
		res.Changed = true
		res.After = EstimatePromptTokens(llm.Request{Messages: trimmed, Tools: kept})
		res.Floor, res.FloorToolsTokens = floorCost(trimmed, kept)
		if res.After <= ceiling {
			return res, true
		}
	}
	// Even with every droppable descriptor gone the request cannot fit: the ceiling is below
	// the irreducible cost of one system prompt + goal. Report the floor so the caller can say
	// WHY instead of retrying a condition that cannot change.
	return res, false
}

// floorCost measures the irreducible part of a request: the given messages plus the tool
// descriptors. Compaction cannot reduce it (it never removes the system prompt or the goal),
// so a ceiling below Floor is unsatisfiable no matter how the transcript is trimmed.
func floorCost(messages []llm.Message, tools []llm.ToolSpec) (floor, toolTokens int) {
	withTools := EstimatePromptTokens(llm.Request{Messages: messages, Tools: tools})
	withoutTools := EstimatePromptTokens(llm.Request{Messages: messages})
	return withTools, withTools - withoutTools
}

// dropToolsToFit removes tool descriptors until the request fits, cheapest-to-lose first.
//
// Order: descriptors are dropped from the END of the slice, because the registry order puts
// the platform's core tools first and the optional/verbose ones later. At least one tool is
// always kept: a model with zero tools cannot act, and a run that cannot act is worse than a
// run that pauses with an honest reason.
func dropToolsToFit(messages []llm.Message, tools []llm.ToolSpec, ceiling int) (kept []llm.ToolSpec, dropped int) {
	if len(tools) == 0 {
		return tools, 0
	}
	for n := len(tools) - 1; n >= 1; n-- {
		candidate := tools[:n]
		if EstimatePromptTokens(llm.Request{Messages: messages, Tools: candidate}) <= ceiling {
			return candidate, len(tools) - n
		}
	}
	return tools[:1], len(tools) - 1
}

// truncateMiddle keeps the head and tail of s, replacing the middle with a marker.
//
// Head and tail are what let a reader (or the model) recognise the result; the middle of a
// 16 KiB HTML page is the part that costs tokens and carries the least decision value.
func truncateMiddle(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	if limit < 32 {
		limit = 32
	}
	half := (limit - 20) / 2
	if half < 8 {
		half = 8
	}
	return s[:half] + fmt.Sprintf("…[%d bytes elided]…", len(s)-2*half) + s[len(s)-half:]
}

// summarizeCompaction renders a one-line report for a log or event.
func summarizeCompaction(r CompactResult) string {
	return fmt.Sprintf("context compacted: %d -> %d tokens (tool bodies truncated=%d, messages dropped=%d)",
		r.Before, r.After, r.DroppedToolBodies, r.DroppedMessages)
}

// ensure strings is used even if future edits drop the only reference.
var _ = strings.TrimSpace
