// Event classification and correlation for the execution timeline.
//
// ## Rules this file enforces
//
//  1. UI categories are a VIEW over real backend kinds. Nothing here creates an event the
//     producer did not write, and each category lists exactly which kinds it accepts.
//  2. A tool call is joined to its result by `call_id` — the identifier the gateway
//     assigned — never by proximity in time. The journal is ordered, but two workers
//     running concurrently interleave their calls, so "the next result row" is not a safe
//     assumption.
//  3. ALLOW, DENIED, EXECUTED, SUCCEEDED and FAILED are five different facts and are
//     tracked separately. `decision=ALLOW` means the guard permitted the call; it does NOT
//     mean the handler ran, and neither means the call produced a usable observation.

import type { Event } from "./api";

/** A UI grouping of real event kinds. */
export type TraceCategory =
  | "intent"
  | "plan"
  | "task"
  | "tool"
  | "policy"
  | "artifact"
  | "report"
  | "status";

export const CATEGORY_OF: Record<TraceCategory, { label: string; kinds: string[] }> = {
  intent: { label: "意图", kinds: ["intent.confirmed"] },
  plan: { label: "计划", kinds: ["planner.decision"] },
  task: { label: "任务", kinds: ["task.claimed", "task.pending", "task.running", "task.succeeded", "task.failed", "task.cancelled", "task.unverified", "task.blocked"] },
  tool: { label: "工具", kinds: ["tool.call", "tool.result"] },
  policy: { label: "Policy", kinds: ["tool.call"] },
  // The journal carries NO evidence or finding event: they are rows in their own tables,
  // referenced by the ids a worker report lists. This category therefore shows the reports
  // that name those artifacts, and the Run Context panel reads the tables directly. Inventing
  // an `evidence.write` event would be exactly the fabrication this project forbids.
  artifact: { label: "证据/发现", kinds: ["worker.report"] },
  report: { label: "汇报", kinds: ["worker.report"] },
  status: { label: "生命周期", kinds: ["run.created", "run.started", "run.finished", "step.agent", "worker.budget", "budget.spend", "model.turn", "operator.message"] },
};

/**
 * categoryOf returns the PRIMARY category for a kind, else "status".
 *
 * A tool.call row is both the tool-outcome record and the Guard's decision record; its
 * primary category is "tool", and `matchesCategory(ev, "policy")` still selects it for the
 * policy filter. Returning the first match keeps this function single-valued.
 */
export function categoryOf(kind: string): TraceCategory {
  for (const [cat, def] of Object.entries(CATEGORY_OF) as Array<[TraceCategory, { label: string; kinds: string[] }]>) {
    if (def.kinds.includes(kind)) return cat;
  }
  return "status";
}

export function str(p: Record<string, unknown>, k: string): string {
  const v = p[k];
  return typeof v === "string" ? v : "";
}
export function num(p: Record<string, unknown>, k: string): number | undefined {
  const v = p[k];
  return typeof v === "number" ? v : undefined;
}
export function asPayload(ev: Event): Record<string, unknown> {
  const p = ev.payload;
  return p && typeof p === "object" && !Array.isArray(p) ? (p as Record<string, unknown>) : {};
}

/**
 * ToolOutcome is the five-fact view of one tool call.
 *
 * Each field is independent because they answer different questions:
 *   allowed    the Guard permitted this call
 *   executed   the Gateway actually invoked the handler
 *   succeeded  a tool.result row exists for this call_id (an observation was produced)
 *   failed     execution was attempted and the gateway recorded a handler error
 *   decision   the raw guard verdict, for display
 */
export type ToolOutcome = {
  callID: string;
  tool: string;
  version: string;
  agent: string;
  taskKey: string;
  decision: string;
  allowed: boolean;
  executed: boolean;
  succeeded: boolean;
  failed: boolean;
  durationMs?: number;
  errorCategory: string;
  reason: string;
  argsRedacted: string;
  observation?: string;
  observationTruncated: boolean;
};

/** toolOutcomes joins tool.call rows to their tool.result rows by call_id. */
export function toolOutcomes(events: Event[]): ToolOutcome[] {
  const results = new Map<string, { content: string; truncated: boolean }>();
  for (const ev of events) {
    if (ev.kind !== "tool.result") continue;
    const p = asPayload(ev);
    const id = str(p, "call_id");
    if (id) results.set(id, { content: str(p, "content"), truncated: p["truncated"] === true });
  }

  const out: ToolOutcome[] = [];
  for (const ev of events) {
    if (ev.kind !== "tool.call") continue;
    const p = asPayload(ev);
    const callID = str(p, "call_id");
    const decision = str(p, "decision");
    const executed = p["executed"] === true;
    const res = callID ? results.get(callID) : undefined;

    // A call is FAILED only when execution was attempted and produced no observation but
    // the gateway recorded an error category. A DENIED call is not a failure — it never ran.
    const failed = executed && !res && str(p, "error_category") !== "";

    out.push({
      callID,
      tool: str(p, "tool"),
      version: str(p, "version"),
      agent: str(p, "agent"),
      taskKey: str(p, "task_key"),
      decision,
      allowed: decision === "ALLOW",
      executed,
      // "succeeded" is proven by the RESULT row, not by the decision or the executed flag.
      succeeded: res !== undefined,
      failed,
      durationMs: num(p, "duration_ms"),
      errorCategory: str(p, "error_category"),
      reason: str(p, "reason"),
      argsRedacted: str(p, "args_redacted"),
      observation: res?.content,
      observationTruncated: res?.truncated ?? false,
    });
  }
  return out;
}

/**
 * laneOfEvent returns the agent lane key an event belongs to, from the producer's label.
 *
 * step.agent and tool.call carry `agent`/`task_key` stamped at dispatch. Other kinds
 * (run.*, task.*, planner.decision, worker.report, worker.budget) belong to the run or to a
 * named subsystem, and are attributed to "run" / "planner" / their own key rather than
 * guessed into a worker's lane.
 */
export function laneOfEvent(ev: Event): string {
  const p = asPayload(ev);
  // Producers disagree on the field name: tool.call rows carry `agent`, model.reasoning and
  // model.turn rows carry `role`. Reading only `agent` put every reasoning row in the "run"
  // lane, so selecting Planner filtered its own chain of thought out of the stream — the
  // reasoning existed in the journal and the API returned it, but the lane filter dropped it.
  const agent = str(p, "agent") || str(p, "role");
  const taskKey = str(p, "task_key") || str(p, "key");
  if (agent === "worker" && taskKey) return `worker:${taskKey}`;
  if (agent === "worker") return "worker:unassigned";
  if (agent === "planner") return "planner";
  if (agent === "main") return "main";

  switch (ev.kind) {
    case "planner.decision":
      return "planner";
    case "worker.report":
    case "worker.budget":
      // These are keyed by the plan-local task; a report without a key cannot be placed in
      // a worker lane, so it goes to "run" rather than being guessed.
      return taskKey ? `worker:${taskKey}` : "run";
    case "intent.confirmed":
      return "main";
    default:
      return "run";
  }
}

/**
 * matchesCategory reports whether an event belongs to a UI category.
 *
 * `policy` is a view of tool.call: those rows ARE the policy decision record, so filtering
 * by "policy" selects them without inventing a separate event kind.
 */
export function matchesCategory(ev: Event, cat: TraceCategory | "all"): boolean {
  if (cat === "all") return true;
  if (cat === "policy") return ev.kind === "tool.call";
  if (cat === "artifact") {
    // Only worker.report names evidence/finding ids in the journal.
    return ev.kind === "worker.report";
  }
  return CATEGORY_OF[cat]?.kinds.includes(ev.kind) ?? false;
}
/** ToolCounts is the journal-provable outcome tally for a run. */
export type ToolCounts = {
  toolTotal: number;
  toolAllowed: number;
  toolDenied: number;
  toolExecuted: number;
  toolSucceeded: number;
  toolFailed: number;
  costUSD: number;
};

/**
 * countToolOutcomes tallies the five outcome facts over a run's journal.
 *
 * Each number is a count of rows, not an inference: "succeeded" counts calls with a
 * tool.result, "failed" counts executed calls the gateway marked with an error category.
 * Spend is summed from the budget.spend rows the runtime writes per charged call.
 */
export function countToolOutcomes(events: Event[]): ToolCounts {
  const calls = toolOutcomes(events);
  let costUSD = 0;
  for (const ev of events) {
    if (ev.kind !== "budget.spend") continue;
    costUSD += num(asPayload(ev), "cost_usd") ?? 0;
  }
  return {
    toolTotal: calls.length,
    toolAllowed: calls.filter((c) => c.allowed).length,
    toolDenied: calls.filter((c) => !c.allowed).length,
    toolExecuted: calls.filter((c) => c.executed).length,
    toolSucceeded: calls.filter((c) => c.succeeded).length,
    toolFailed: calls.filter((c) => c.failed).length,
    costUSD,
  };
}

/**
 * traceEventsFromTrace converts the trace DTO's rows back into the Event shape the tally
 * helpers take, so statistics and the timeline share ONE outcome model.
 *
 * The trace endpoint reads a larger window than /events and reports whether it truncated,
 * which is why statistics are computed from it: a tally over a truncated window that is not
 * labelled would disagree with the run's authoritative counters.
 */
export function traceEventsFromTrace(trace: { events: Array<{ seq: number; kind: string; payload: unknown; at: string }> }): Event[] {
  return trace.events.map((e, i) => ({
    id: i,
    run_id: "",
    seq: e.seq,
    kind: e.kind,
    payload: e.payload,
    created_at: e.at,
  }));
}

// --- reasoning ---------------------------------------------------------------

/** ReasoningRow is one round's chain of thought, as the model produced it. */
export type ReasoningRow = {
  seq: number;
  round: number;
  agent: string;
  text: string;
  /** tool_ids names the calls this round dispatched, in order. */
  toolIDs: string[];
};

/** reasoningRows extracts every model.reasoning row from a run's events. */
export function reasoningRows(events: Event[]): ReasoningRow[] {
  const out: ReasoningRow[] = [];
  for (const e of events) {
    if (e.kind !== "model.reasoning") continue;
    const p = e.payload as Record<string, unknown> | undefined;
    const ids = Array.isArray(p?.tool_ids) ? (p!.tool_ids as unknown[]) : [];
    out.push({
      seq: e.seq,
      round: typeof p?.round === "number" ? (p.round as number) : 0,
      agent: typeof p?.role === "string" ? (p.role as string) : "",
      text: typeof p?.reasoning === "string" ? (p.reasoning as string) : "",
      toolIDs: ids.filter((x): x is string => typeof x === "string"),
    });
  }
  return out;
}

/**
 * reasoningForCall finds the reasoning row a tool call belongs to.
 *
 * A row describes a ROUND, and a round can dispatch several calls, so the row is matched to
 * the call that follows it: the last model.reasoning row before the call's seq, from the same
 * agent. Matching on the round number alone would attach a planner's reasoning to a worker's
 * call, because both count rounds from 1.
 */
export function reasoningForCall(
  rows: ReasoningRow[],
  callSeq: number,
  agent: string,
): ReasoningRow | undefined {
  let best: ReasoningRow | undefined;
  for (const r of rows) {
    if (r.seq >= callSeq) break;
    if (agent && r.agent && r.agent !== agent) continue;
    if (!best || r.seq > best.seq) best = r;
  }
  return best;
}

/**
 * reasoningGroups collects the reasoning rows that no tool call follows.
 *
 * A round that ends the turn (a final answer, or an empty reply) produces reasoning with no
 * call to attach it to. Dropping those would hide the last thing the agent thought before it
 * stopped, which is usually the most informative paragraph in the run.
 */
export function reasoningWithoutCall(rows: ReasoningRow[], events: Event[]): ReasoningRow[] {
  const callSeqs = events.filter((e) => e.kind === "tool.call").map((e) => e.seq);
  const used = new Set<number>();
  for (const seq of callSeqs) {
    const r = reasoningForCall(rows, seq, "");
    if (r) used.add(r.seq);
  }
  return rows.filter((r) => !used.has(r.seq));
}
