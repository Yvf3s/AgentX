"use client";
// Execution Timeline: the centre panel and the default view.
//
// ## What it renders
//
// Real journal rows, in the order the producer wrote them (seq). Nothing is re-sorted for
// display: two concurrent workers interleave, and re-ordering to "look tidy" would misstate
// what happened.
//
// ## Plan vs. executed
//
// The trace records intent (`next_action`, a worker's assigned tools) and outcome (a
// tool.call row with a guard decision and an executed flag). They are shown as SEPARATE
// lines and a planned tool is never rendered as a call that happened. The distinction is
// enforced in the data layer: `toolOutcomes` only produces a call from a `tool.call` row.
//
// ## Outcome vocabulary
//
// Five facts, five badges: ALLOW (guard permitted), DENIED (guard refused), EXECUTED
// (handler ran), SUCCEEDED (a result row exists), FAILED (handler errored). A green
// "success" badge only appears for a proven result.

import { useMemo, useState, type RefObject } from "react";
import type { Event, Trace, TraceLane } from "@/lib/api";
import { Badge, cx } from "./ui";
import { Empty, InlineNote } from "./states";
import { Icon } from "./Icon";
import { fmtMs, fmtUSD, truncate } from "@/lib/format";
import {
  asPayload,
  categoryOf,
  CATEGORY_OF,
  laneOfEvent,
  matchesCategory,
  num,
  str,
  toolOutcomes,
  reasoningRows,
  reasoningForCall,
  type ToolOutcome,
  type TraceCategory,
} from "@/lib/trace";
import type { Selection } from "./AgentNavigator";

type Mode = "unified" | "swimlane";

const AGENT_TONE: Record<string, "accent" | "info" | "ok" | "neutral"> = {
  main: "accent",
  planner: "info",
  worker: "ok",
  run: "neutral",
};

function agentOfLane(laneKey: string): string {
  if (laneKey === "main") return "main";
  if (laneKey === "planner") return "planner";
  if (laneKey.startsWith("worker:")) return "worker";
  return "run";
}

function agentLabel(laneKey: string): string {
  const a = agentOfLane(laneKey);
  if (a === "main") return "MainAgent";
  if (a === "planner") return "Planner";
  if (a === "worker") return laneKey.slice("worker:".length) || "Worker";
  return "Run";
}

export function ExecutionTimeline({
  events,
  trace,
  selection,
  mode,
  onModeChange,
  categoryFilter,
  onCategoryChange,
  laneFilter,
  onLaneChange,
  indicator,
  autoFollow,
  onAutoFollowChange,
  scrollRef,
}: {
  events: Event[];
  trace: Trace | null;
  selection: Selection;
  mode: Mode;
  onModeChange: (m: Mode) => void;
  categoryFilter: TraceCategory | "all";
  onCategoryChange: (c: TraceCategory | "all") => void;
  laneFilter: string;
  onLaneChange: (l: string) => void;
  indicator: React.ReactNode;
  autoFollow: boolean;
  onAutoFollowChange: (v: boolean) => void;
  scrollRef: RefObject<HTMLDivElement | null>;
}) {
  const calls = useMemo(() => {
    const m = new Map<string, ToolOutcome>();
    for (const c of toolOutcomes(events)) if (c.callID) m.set(c.callID, c);
    return m;
  }, [events]);

  // The selection drives an implicit lane filter: picking a worker narrows to it unless the
  // operator has chosen a lane explicitly.
  // An explicit lane choice always wins. Otherwise the navigator's selection narrows the
  // UNIFIED timeline to that agent — but NOT the swimlane view, whose whole purpose is to
  // show several lanes side by side.
  const effectiveLane = useMemo(() => {
    if (laneFilter !== "all") return laneFilter;
    if (mode === "swimlane") return "all";
    if (selection.kind === "trace") return "all";
    if (selection.kind === "worker") return `worker:${selection.taskKey}`;
    if (selection.kind === "main") return "main";
    if (selection.kind === "planner") return "planner";
    return "all";
  }, [laneFilter, selection, mode]);

  const visible = useMemo(
    () =>
      events.filter((ev) => {
        if (!matchesCategory(ev, categoryFilter)) return false;
        if (effectiveLane !== "all" && laneOfEvent(ev) !== effectiveLane) return false;
        return true;
      }),
    [events, categoryFilter, effectiveLane],
  );

  const lanes = useMemo(() => buildLanes(events, trace), [events, trace]);

  // reasoningByCall maps a tool.call seq to the round's reasoning text, for the FIRST call of
  // that round only. A round can dispatch several tools; the paragraph explains the round, so
  // it is attached once rather than repeated on every card.
  const reasoningByCall = useMemo(() => {
    const rows = reasoningRows(events);
    const m = new Map<number, string>();
    const consumed = new Set<number>();
    for (const ev of events) {
      if (ev.kind !== "tool.call") continue;
      const r = reasoningForCall(rows, ev.seq, laneOfEvent(ev));
      if (!r || consumed.has(r.seq) || !r.text.trim()) continue;
      consumed.add(r.seq);
      m.set(ev.seq, r.text);
    }
    return m;
  }, [events]);

  return (
    <div className="flex h-full min-h-0 flex-col" data-testid="exec-timeline">
      {/* Controls */}
      <div className="flex flex-wrap items-center gap-1.5 border-b px-2 py-1.5" style={{ borderColor: "var(--border)" }}>
        <select
          className="select"
          style={{ height: 26, width: 118, fontSize: 11 }}
          value={mode}
          onChange={(e) => onModeChange(e.target.value as Mode)}
          data-testid="timeline-mode"
          aria-label="时间线模式"
        >
          <option value="unified">统一时间线</option>
          <option value="swimlane">泳道视图</option>
        </select>

        <select
          className="select"
          style={{ height: 26, width: 108, fontSize: 11 }}
          value={effectiveLane}
          onChange={(e) => onLaneChange(e.target.value)}
          data-testid="timeline-lane"
          aria-label="按 Agent 筛选"
        >
          <option value="all">全部 Agent</option>
          <option value="main">MainAgent</option>
          <option value="planner">Planner</option>
          {lanes
            .filter((l) => l.key.startsWith("worker:"))
            .map((l) => (
              <option key={l.key} value={l.key}>
                {agentLabel(l.key)}
              </option>
            ))}
        </select>

        <select
          className="select"
          style={{ height: 26, width: 104, fontSize: 11 }}
          value={categoryFilter}
          onChange={(e) => onCategoryChange(e.target.value as TraceCategory | "all")}
          data-testid="timeline-category"
          aria-label="按事件类型筛选"
        >
          <option value="all">全部事件</option>
          {(Object.keys(CATEGORY_OF) as TraceCategory[]).map((c) => (
            <option key={c} value={c}>
              {CATEGORY_OF[c].label}
            </option>
          ))}
        </select>

        <span className="muted mono ml-auto text-[10.5px]">
          {visible.length}/{events.length}
        </span>

        <button
          className={cx("btn btn-sm", autoFollow && "btn-primary")}
          onClick={() => onAutoFollowChange(!autoFollow)}
          title={autoFollow ? "新事件会自动跟随到底部" : "已暂停跟随：新事件不会打断阅读"}
          data-testid="auto-follow"
        >
          {autoFollow ? "跟随最新" : "已暂停跟随"}
        </button>
      </div>

      {indicator}

      {/* The round's reasoning is shown ONCE, on the first call that followed it. Repeating
          the same paragraph on every card of the round would read as per-call commentary,
          which it is not. */}
      {/* Timeline body */}
      <div ref={scrollRef} className="min-h-0 flex-1 overflow-y-auto" data-testid="timeline-scroll">
        {visible.length === 0 ? (
          <Empty
            label={events.length === 0 ? "还没有执行事件。" : "当前筛选下没有事件。"}
            hint={
              events.length === 0
                ? "事件由运行时在每一步写入；较早的 run（持续调度合并之前）没有 step.agent 事件。"
                : "清除筛选条件试试。"
            }
          />
        ) : mode === "unified" ? (
          <ol className="py-1">
            {visible.map((ev) => (
              <UnifiedRow
                key={ev.seq}
                ev={ev}
                call={calls.get(str(asPayload(ev), "call_id"))}
                reasoning={reasoningByCall.get(ev.seq)}
              />
            ))}
          </ol>
        ) : (
          <div className="space-y-1 p-1.5">
            {lanes.map((lane) => {
              const evs = lane.events.filter((ev) => {
                if (!matchesCategory(ev, categoryFilter)) return false;
                if (effectiveLane !== "all" && lane.key !== effectiveLane) return false;
                return true;
              });
              if (evs.length === 0) return null;
              return (
                <div key={lane.key} className="panel-flat" data-testid="swimlane" data-lane={lane.key}>
                  <div
                    className="flex items-center gap-1.5 px-2 py-1"
                    style={{ borderBottom: "1px solid var(--border)" }}
                  >
                    <Badge tone={AGENT_TONE[agentOfLane(lane.key)] ?? "neutral"}>{agentLabel(lane.key)}</Badge>
                    <span className="muted text-[10.5px]">{evs.length} 条</span>
                  </div>
                  <ol>
                    {evs.map((ev) => (
                      <UnifiedRow
                        key={ev.seq}
                        ev={ev}
                        call={calls.get(str(asPayload(ev), "call_id"))}
                        compact
                        reasoning={reasoningByCall.get(ev.seq)}
                      />
                    ))}
                  </ol>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}

type Lane = { key: string; events: Event[]; firstSeq: number };

/** buildLanes groups visible events by the agent label the producer stamped. */
function buildLanes(events: Event[], trace: Trace | null): Lane[] {
  const byKey = new Map<string, Lane>();
  for (const ev of events) {
    const key = laneOfEvent(ev);
    let lane = byKey.get(key);
    if (!lane) {
      lane = { key, events: [], firstSeq: ev.seq };
      byKey.set(key, lane);
    }
    lane.events.push(ev);
  }
  const out = [...byKey.values()].sort((a, b) => a.firstSeq - b.firstSeq);
  // Order lanes the way the server's trace does, so the two views agree.
  if (trace) {
    const order = new Map(trace.lanes.map((l, i) => [l.key, i]));
    out.sort((a, b) => (order.get(a.key) ?? 99) - (order.get(b.key) ?? 99));
  }
  return out;
}

function UnifiedRow({
  ev,
  call,
  compact,
  reasoning,
}: {
  ev: Event;
  call?: ToolOutcome;
  compact?: boolean;
  reasoning?: string;
}) {
  const laneKey = laneOfEvent(ev);
  const p = asPayload(ev);
  const cat = categoryOf(ev.kind);

  if (ev.kind === "tool.call" && call)
    return <ToolCallCard ev={ev} call={call} laneKey={laneKey} compact={compact} reasoning={reasoning} />;

  const decision = str(p, "decision");
  const phase = str(p, "phase");
  const objective = str(p, "objective");
  const hypothesis = str(p, "hypothesis");
  const summary = str(p, "summary");
  const next = Array.isArray(p["next_action"]) ? (p["next_action"] as string[]) : [];
  const action = str(p, "action");

  const tone: "ok" | "err" | "warn" | "accent" | "info" | "neutral" =
    ev.kind === "run.finished"
      ? str(p, "cancelled") === "true" || p["cancelled"] === true
        ? "warn"
        : "ok"
      : cat === "plan"
        ? "info"
        : cat === "intent"
          ? "accent"
          : "neutral";

  return (
    <li className="px-2.5 py-1" data-testid="timeline-row" data-kind={ev.kind} data-lane={laneKey}>
      <div className="flex flex-wrap items-center gap-1.5">
        <span className="mono muted text-[10]" style={{ width: 34 }}>
          #{ev.seq}
        </span>
        <Badge tone={tone}>{kindLabel(ev.kind)}</Badge>
        <span className="muted text-[10.5px]">{agentLabel(laneKey)}</span>
        {phase && <span className="badge">{phase}</span>}
        {ev.kind === "planner.decision" && action && <span className="mono muted text-[10px]">{action}</span>}
        <span className="muted mono ml-auto text-[10]">{new Date(ev.created_at).toLocaleTimeString("zh-CN")}</span>
      </div>

      {objective && (
        <div className="mt-0.5 pl-9 text-[11.5px]" style={{ color: "var(--text-secondary)" }}>
          <span className="muted">目标：</span>
          {objective}
        </div>
      )}
      {hypothesis && hypothesis !== objective && (
        <div className="pl-9 text-[11.5px]" style={{ color: "var(--text-secondary)" }}>
          <span className="muted">假设：</span>
          {hypothesis}
        </div>
      )}
      {decision && (
        <div className="pl-9 text-[11px]">
          <span className="muted">决策：</span>
          {decision}
        </div>
      )}
      {summary && (
        <div className="pl-9 text-[11px]" style={{ color: "var(--text-secondary)" }}>
          <span className="muted">收尾：</span>
          {truncate(summary, 220)}
        </div>
      )}
      {next.length > 0 && (
        <div className="muted pl-9 text-[10.5px]">
          {/* Labelled as PLANNED so a planned tool is never read as an executed one. */}
          <span style={{ color: "var(--accent-text)" }}>计划（未执行）</span>：{next.join("、")}
        </div>
      )}
      {ev.kind === "run.finished" && (
        <div className="pl-9 text-[10.5px]">
          <span className="muted">执行结果：</span>
          {str(p, "execution_status") || "—"}
          {p["cancelled"] === true && <span style={{ color: "var(--warn)" }}> · 操作员请求取消</span>}
        </div>
      )}
    </li>
  );
}

function kindLabel(kind: string): string {
  switch (kind) {
    case "step.agent":
      return "DECISION";
    case "intent.confirmed":
      return "INTENT";
    case "planner.decision":
      return "PLAN";
    case "worker.report":
      return "WORKER_REPORT";
    case "worker.budget":
      return "BUDGET";
    case "tool.call":
      return "TOOL_CALL";
    case "tool.result":
      return "TOOL_RESULT";
    case "run.created":
    case "run.started":
    case "run.finished":
      return "RUN_STATUS";
    case "model.turn":
      return "MODEL_TURN";
    default:
      return kind.startsWith("task.") ? "TASK" : kind.toUpperCase();
  }
}

/**
 * commandOf returns the text an operator wants to read as "the command".
 *
 * A Bash call carries its command inside a JSON envelope, so showing the raw argument would
 * make every line start with {"command":"…"}. The envelope is unwrapped for the tools whose
 * single meaningful field is known; anything else is shown verbatim, because guessing at an
 * unknown shape is worse than showing it raw.
 */
function commandOf(call: ToolOutcome): string {
  const raw = call.argsRedacted || "";
  if (!raw) return "";
  try {
    const v = JSON.parse(raw) as Record<string, unknown>;
    for (const key of ["command", "cmd", "script"]) {
      if (typeof v[key] === "string") return v[key] as string;
    }
    if (typeof v.url === "string") {
      const method = typeof v.method === "string" ? `${v.method} ` : "";
      return `${method}${v.url}`;
    }
  } catch {
    // Not JSON: show it as it came.
  }
  return raw;
}

/** ToolCallCard renders one real tool call, expandable, with five separate outcome facts. */
function ToolCallCard({
  ev,
  call,
  laneKey,
  compact,
  reasoning,
}: {
  ev: Event;
  call: ToolOutcome;
  laneKey: string;
  compact?: boolean;
  /** reasoning is the round's chain of thought, shown once on the FIRST call of that round. */
  reasoning?: string;
}) {
  const [open, setOpen] = useState(false);
  const verdictTone = !call.allowed ? "err" : call.failed ? "err" : call.succeeded ? "ok" : "warn";

  return (
    <li className="px-2.5 py-1" data-testid="tool-call-card" data-tool={call.tool} data-lane={laneKey} data-result={call.succeeded ? "yes" : "no"}>
      <div
        className="flex cursor-pointer flex-wrap items-center gap-1.5"
        onClick={() => setOpen((v) => !v)}
        role="button"
        aria-expanded={open}
        tabIndex={0}
        onKeyDown={(e) => {
          if (e.key === "Enter" || e.key === " ") setOpen((v) => !v);
        }}
      >
        <span className="mono muted text-[10]" style={{ width: 34 }}>
          #{ev.seq}
        </span>
        <span className="muted text-[10]">{open ? "▾" : "▸"}</span>
        <span className="mono text-[11.5px]">{call.tool}</span>
        <span className="muted text-[10.5px]">{agentLabel(laneKey)}</span>

        {/* The guard verdict and the execution outcome are separate badges on purpose. */}
        <Badge tone={call.allowed ? "info" : "err"}>{call.decision || "DENY"}</Badge>
        {call.executed ? <Badge tone="accent">已执行</Badge> : <Badge tone="neutral">未执行</Badge>}
        {call.succeeded && <Badge tone="ok">有结果</Badge>}
        {call.failed && <Badge tone="err">{call.errorCategory || "失败"}</Badge>}
        {call.durationMs !== undefined && <span className="mono muted text-[10.5px]">{fmtMs(call.durationMs)}</span>}
      </div>

      {open && (
        <div className="mt-1 space-y-2 pl-9" data-testid="tool-call-detail">
          {/* 【命令】 — the arguments as the model sent them, not a paraphrase. */}
          <div>
            <div className="t-label mb-0.5">【命令】</div>
            <pre className="pre m-0" style={{ maxHeight: 260, whiteSpace: "pre-wrap" }}>
              {commandOf(call) || "（未记录参数）"}
            </pre>
          </div>

          {/* 【输出】 — what the tool actually returned, verbatim. */}
          {call.observation !== undefined && (
            <div>
              <div className="t-label mb-0.5">
                【输出{call.succeeded ? " ✓" : call.failed ? " ✗" : ""}】
                {call.observationTruncated && <span className="muted">（已截断）</span>}
              </div>
              <pre className="pre m-0" style={{ maxHeight: 320, whiteSpace: "pre-wrap" }}>
                {call.observation || "（空）"}
              </pre>
            </div>
          )}

          {/* 【推理】 — the round's chain of thought, shown ONCE per round. */}
          {reasoning && (
            <div>
              <div className="t-label mb-0.5">
                【推理】<span className="muted">· 含推理</span>
              </div>
              <pre
                className="pre m-0"
                style={{ maxHeight: 320, whiteSpace: "pre-wrap", color: "var(--text-secondary)" }}
                data-testid="tool-reasoning"
              >
                {reasoning}
              </pre>
            </div>
          )}

          {/* Audit detail stays available, but below the three things an operator reads. */}
          <details>
            <summary className="t-label cursor-pointer">审计详情</summary>
            <dl className="kv mt-1" style={{ fontSize: 11 }}>
              <dt>工具</dt>
              <dd className="mono">
                {call.tool}
                {call.version && <span className="muted">@{call.version}</span>}
              </dd>
              <dt>发起 Agent</dt>
              <dd>{agentLabel(laneKey)}</dd>
              <dt>call_id</dt>
              <dd className="mono break-all">{call.callID || "—"}</dd>
              <dt>Guard</dt>
              <dd>
                {call.decision || "—"}
                {call.reason && <span className="muted">（{call.reason}）</span>}
              </dd>
              <dt>执行</dt>
              <dd>{call.executed ? "handler 已调用" : "未进入 handler"}</dd>
              <dt>结果</dt>
              <dd>
                {call.succeeded
                  ? "已记录观测（存在 tool.result）"
                  : call.failed
                    ? "执行失败（网关记录了错误类别）"
                    : call.executed
                      ? "已执行但未产生观测"
                      : "未执行，无结果"}
              </dd>
              <dt>耗时</dt>
              <dd className="mono">{fmtMs(call.durationMs)}</dd>
            </dl>
          </details>
        </div>
      )}
    </li>
  );
}
