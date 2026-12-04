// Status semantics for the workspace header.
//
// ## The problem this file exists to solve
//
// The old header rendered TWO badges side by side: the run status (COMPLETED) and the
// control state (ACTIVE). Both are real columns, but they are different KINDS of fact, and
// showing them as peers made every finished run read "COMPLETED · ACTIVE" — a contradiction
// an operator cannot resolve. Measured from real data: all 8 completed runs in the sample
// database are `status=COMPLETED, control_state=ACTIVE`.
//
// ## The rule
//
// A run has exactly ONE primary lifecycle state, derived from both columns:
//
//   RUNNING      status RUNNING/ CREATED and control ACTIVE   — work may be dispatched
//   PAUSED       control PAUSED                              — no new dispatch, step finishes
//   CANCELLED    control CANCELLED                           — final
//   COMPLETED    status COMPLETED                            — finished cleanly
//   PARTIAL      status PARTIAL                              — finished, some tasks failed
//   FAILED       status FAILED                               — finished with an error
//
// Control state is NOT hidden: it is a separate FACT about the operator's request, and it
// is shown as a modifier ("operator requested cancel") only when it disagrees with the
// lifecycle, never as a competing primary badge.
//
// Everything here maps existing backend enums. No new state is invented.

import type { Run } from "./api";

/** Primary lifecycle state: exactly one per run. */
export type RunLifecycle =
  | "PENDING"
  | "RUNNING"
  | "PAUSED"
  | "COMPLETED"
  | "PARTIAL"
  | "FAILED"
  | "CANCELLED";

export type LifecycleInfo = {
  lifecycle: RunLifecycle;
  /** Label for the single primary badge. */
  label: string;
  tone: "neutral" | "ok" | "warn" | "err" | "accent" | "info";
  /** One sentence explaining the state, for the tooltip. */
  description: string;
  /**
   * A modifier that qualifies the lifecycle without being a second primary state.
   * Empty when the two columns agree.
   */
  modifier?: { text: string; tone: "warn" | "err" | "neutral"; description: string };
  /** Which control actions the backend actually supports in this state. */
  actions: { pause: boolean; resume: boolean; cancel: boolean };
};

/**
 * isTerminalStatus mirrors the backend's own terminal set
 * (internal/api handlers.isTerminalStatus and internal/engine transitions).
 */
export function isTerminalStatus(status: string): boolean {
  return status === "COMPLETED" || status === "PARTIAL" || status === "FAILED" || status === "CANCELLED";
}

/**
 * lifecycleOf derives the ONE primary state from the two real columns.
 *
 * Precedence, and why:
 *   1. control CANCELLED wins: the operator asked to stop and the request is final. The
 *      persisted status may still read RUNNING for a moment while the loop unwinds.
 *   2. control PAUSED: no new work is dispatched, so the run is not "running" in the sense
 *      an operator cares about, even though a step may be finishing.
 *   3. otherwise the persisted status speaks: CREATED/RUNNING are live, the rest are final.
 */
export function lifecycleOf(run: Pick<Run, "status" | "control_state">): LifecycleInfo {
  const { status, control_state } = run;

  if (control_state === "CANCELLED") {
    return {
      lifecycle: "CANCELLED",
      label: "CANCELLED",
      tone: "err",
      description: "已取消：控制状态为最终态，不可恢复。",
      // Cancel is final; nothing else can be asked of it.
      actions: { pause: false, resume: false, cancel: false },
    };
  }

  if (control_state === "PAUSED") {
    // A paused run whose status is already terminal has actually finished; the pause is
    // just the last thing the operator did. Reporting "PAUSED" there would hide the end.
    if (isTerminalStatus(status)) {
      const ended = lifecycleFromStatus(status);
      return {
        ...ended,
        modifier: {
          text: "运行期间曾被暂停",
          tone: "neutral",
          description: "控制状态仍为 PAUSED，但 Run 已结束；状态以执行结果为准。",
        },
        actions: { pause: false, resume: false, cancel: false },
      };
    }
    return {
      lifecycle: "PAUSED",
      label: "PAUSED",
      tone: "warn",
      description: "已暂停：不再派发新任务；正在执行的一步会完成。",
      actions: { pause: false, resume: true, cancel: true },
    };
  }

  // control_state is ACTIVE (or unknown): the execution status decides.
  const base = lifecycleFromStatus(status);

  // A finished run keeps control_state ACTIVE — that is not a contradiction, but showing
  // it as a peer badge was. When the lifecycle is final, say nothing about control.
  if (isTerminalStatus(status)) {
    return { ...base, actions: { pause: false, resume: false, cancel: false } };
  }

  return {
    ...base,
    actions: { pause: true, resume: false, cancel: true },
  };
}

/** lifecycleFromStatus maps a persisted run status to the primary lifecycle. */
function lifecycleFromStatus(status: string): Omit<LifecycleInfo, "actions"> {
  switch (status) {
    case "CREATED":
      return {
        lifecycle: "PENDING",
        label: "PENDING",
        tone: "neutral",
        description: "已创建，尚未开始执行。",
      };
    case "RUNNING":
      return {
        lifecycle: "RUNNING",
        label: "RUNNING",
        tone: "accent",
        description: "正在执行：MainAgent、规划器与 Worker 正在工作。",
      };
    case "COMPLETED":
      return {
        lifecycle: "COMPLETED",
        label: "COMPLETED",
        tone: "ok",
        description: "执行完成。这不等于目标达成——漏洞发现的进度单独评估。",
      };
    case "PARTIAL":
      return {
        lifecycle: "PARTIAL",
        label: "PARTIAL",
        tone: "warn",
        description: "部分完成：有任务失败，Run 仍正常结束。",
      };
    case "FAILED":
      return {
        lifecycle: "FAILED",
        label: "FAILED",
        tone: "err",
        description: "执行失败。失败原因见终止原因与 Worker 报告。",
      };
    case "CANCELLED":
      return {
        lifecycle: "CANCELLED",
        label: "CANCELLED",
        tone: "err",
        description: "已取消。",
      };
    default:
      // An unrecognised status is shown as itself, in neutral: never coerced to success.
      return {
        lifecycle: "PENDING",
        label: status || "UNKNOWN",
        tone: "neutral",
        description: "未知状态：后端返回了未登记的执行状态。",
      };
  }
}

/**
 * elapsedMs of a run, from its real timestamps.
 *
 * For a live run the wall clock is the honest measure; for a finished run the span between
 * created and updated is what the records support. Returns undefined when timestamps are
 * missing rather than inventing a duration.
 */
export function runElapsedMs(run: Pick<Run, "created_at" | "updated_at">, now: number, live: boolean): number | undefined {
  const start = new Date(run.created_at).getTime();
  if (Number.isNaN(start)) return undefined;
  if (live) return Math.max(0, now - start);
  const end = new Date(run.updated_at).getTime();
  if (Number.isNaN(end) || end < start) return undefined;
  return end - start;
}