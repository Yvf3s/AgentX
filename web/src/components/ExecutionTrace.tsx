"use client";
// Execution Trace: what each agent actually did, as separate lanes.
//
// ## The rule this component follows
//
// It renders payload fields and nothing else. Every value shown here was written by a
// producer into run_events: the objective the planner assigned, the tools the loop
// requested, the policy decision the guard made, the duration the gateway measured, the
// worker's own closing text. The UI never synthesises a step, never infers an outcome, and
// never reconstructs reasoning.
//
// ## What is deliberately absent
//
// There is no "thinking" pane. The model's private reasoning is not journalled and is not
// recoverable from this data, so a UI that displayed it would be inventing the most
// sensitive content in the system. What IS shown is the decision SUMMARY an agent recorded
// in the open, labelled as such.
//
// ## Lanes
//
// Lanes come from the server (GET /runs/{id}/trace), which groups by the agent/task_key the
// producer stamped. A client-side regroup by timestamp would put a concurrent worker's
// steps in the wrong lane; that is why the grouping is not done here.

import Link from "next/link";
import { useMemo, useState } from "react";
import type { Trace, TraceEvent, TraceLane } from "@/lib/api";
import { Badge, cx } from "./ui";
import { Empty, InlineNote } from "./states";

// trace-consumes: step.agent, tool.call
//
// Machine-checked by TestTimelineReadsOnlyProducedKeys: the fields read below must exist in
// the payload of one of these kinds. Adding a field that no producer writes fails that test.
type Payload = Record<string, unknown>;

function asPayload(ev: TraceEvent): Payload {
  const p = ev.payload;
  return p && typeof p === "object" && !Array.isArray(p) ? (p as Payload) : {};
}

function str(p: Payload, k: string): string {
  const v = p[k];
  return typeof v === "string" ? v : "";
}
function num(p: Payload, k: string): number | undefined {
  const v = p[k];
  return typeof v === "number" ? v : undefined;
}
function list(p: Payload, k: string): string[] {
  const v = p[k];
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
}

const AGENT_TONE: Record<string, "accent" | "info" | "ok"> = {
  main: "accent",
  planner: "info",
  worker: "ok",
};

const AGENT_LABEL: Record<string, string> = {
  main: "MainAgent",
  planner: "Planner",
  worker: "Worker",
};

/** fmtMs renders a measured duration; 0 is a real measurement, not "unknown". */
function fmtMs(ms?: number): string {
  if (ms === undefined) return "—";
  if (ms < 1000) return `${ms} ms`;
  return `${(ms / 1000).toFixed(2)} s`;
}

export function ExecutionTrace({ trace, live }: { trace: Trace; live: boolean }) {
  const lanes = trace.lanes ?? [];

  if (lanes.length === 0) {
    return (
      <Empty
        label="暂无执行步骤。"
        icon="◷"
        hint="step.agent 事件由运行时在每个 Agent 步骤写入。较早的 run（持续调度合并之前）不会有这类事件。"
      />
    );
  }

  return (
    <div className="space-y-2" data-testid="exec-trace">
      <div className="flex items-center gap-2">
        <span className="t-label">执行轨迹</span>
        <Badge tone={live ? "ok" : "neutral"} dot live={live}>
          {live ? "实时" : "历史"}
        </Badge>
        <span className="muted text-[11px]">
          {lanes.length} 条泳道 · {trace.events.length} 条事件
        </span>
        {trace.truncated && <Badge tone="warn">已截断（仅显示最近事件）</Badge>}
      </div>

      {lanes.map((lane) => (
        <Lane key={lane.key} lane={lane} />
      ))}

      <InlineNote>
        每条数据都来自 run_events：目标、工具名与参数（凭据已脱敏）、Guard 决策、实测耗时、
        Worker 自己的收尾文本。不展示模型的隐藏思维过程——它未被记录，任何「推理」视图都会是编造。
      </InlineNote>
    </div>
  );
}

function Lane({ lane }: { lane: TraceLane }) {
  // Every lane starts OPEN: a collapsed-by-default trace shows headers and hides the
  // very thing it exists for.
  const [open, setOpen] = useState(0);
  const tone = AGENT_TONE[lane.agent] ?? "neutral";
  const total = lane.steps.length + lane.tool_calls.length;

  return (
    <div className="panel-flat" data-testid="trace-lane" data-lane={lane.key}>
      <div
        className="flex cursor-pointer items-center gap-2 px-3 py-2"
        style={{ borderBottom: "1px solid var(--border)" }}
        onClick={() => setOpen(open === -1 ? 0 : -1)}
      >
        <Badge tone={tone as "accent"}>{AGENT_LABEL[lane.agent] ?? lane.agent}</Badge>
        {lane.task_key && <span className="mono text-[11px]">{lane.task_key}</span>}
        <span className="muted text-[11px]">
          {lane.steps.length} 步 · {lane.tool_calls.length} 次工具调用
        </span>
        <span className="muted ml-auto text-[11px]">{open === -1 ? "展开" : "收起"}</span>
      </div>

      {open !== -1 && (
        <div className="px-2 py-2">
          {total === 0 ? (
            <div className="muted px-2 text-[11px]">该泳道没有步骤。</div>
          ) : (
            <ol className="space-y-1">
              {lane.steps.map((ev, i) => (
                <StepRow key={`s-${ev.seq}`} ev={ev} lane={lane} index={i} />
              ))}
            </ol>
          )}
          {lane.tool_calls.length > 0 && (
            <div className="mt-2">
              <div className="t-label mb-1 px-2">工具调用</div>
              <ol className="space-y-1">
                {lane.tool_calls.map((ev) => (
                  <ToolRow key={`t-${ev.seq}`} ev={ev} laneKey={lane.key} />
                ))}
              </ol>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function StepRow({ ev, lane, index }: { ev: TraceEvent; lane: TraceLane; index: number }) {
  const p = asPayload(ev);
  const phase = str(p, "phase");
  const decision = str(p, "decision");
  const objective = str(p, "objective");
  const hypothesis = str(p, "hypothesis");
  const summary = str(p, "summary");
  const next = list(p, "next_action");
  const round = num(p, "round");

  const phaseTone = phase === "end" ? "ok" : phase === "start" ? "accent" : "info";

  return (
    <li className="divide-row px-2 py-1.5" data-testid="trace-step">
      <div className="flex flex-wrap items-center gap-1.5">
        <span className="mono muted text-[10px]" style={{ width: 34 }}>
          {round !== undefined && round > 0 ? `r${round}` : `#${index + 1}`}
        </span>
        <Badge tone={phaseTone as "ok"}>{phase || "turn"}</Badge>
        <span className="muted text-[10px]">{lane.title}</span>
        <span className="mono muted ml-auto text-[10px]">{ev.seq}</span>
      </div>

      {objective && (
        <div className="mt-1 text-[11.5px]" style={{ color: "var(--text-secondary)" }}>
          <span className="muted">目标：</span>
          {objective}
        </div>
      )}
      {hypothesis && hypothesis !== objective && (
        <div className="text-[11.5px]" style={{ color: "var(--text-secondary)" }}>
          <span className="muted">假设：</span>
          {hypothesis}
        </div>
      )}
      {decision && (
        <div className="text-[11.5px]">
          <span className="muted">决策摘要：</span>
          {decision}
        </div>
      )}
      {next.length > 0 && (
        <div className="muted text-[11px]">
          下一步：{next.join("、")}
        </div>
      )}
      {summary && (
        <div className="mt-0.5 text-[11px]" style={{ color: "var(--text-secondary)" }}>
          <span className="muted">收尾：</span>
          {summary}
        </div>
      )}
    </li>
  );
}

/** ToolRow renders one tool.call: the real name, arguments, decision and measured time. */
function ToolRow({ ev, laneKey }: { ev: TraceEvent; laneKey: string }) {
  const [open, setOpen] = useState(false);
  const p = asPayload(ev);
  const tool = str(p, "tool");
  const version = str(p, "version");
  const decision = str(p, "decision");
  const executed = p["executed"] === true;
  const duration = num(p, "duration_ms");
  const callID = str(p, "call_id");
  const args = str(p, "args_redacted");
  const errCat = str(p, "error_category");
  const reason = str(p, "reason");

  // A denied call is the interesting one and must never look like a success.
  const tone = executed ? (decision === "ALLOW" ? "ok" : "warn") : "err";

  return (
    <li className="px-2 py-1" data-testid="trace-tool" data-tool={tool} data-lane={laneKey}>
      <div
        className="flex cursor-pointer flex-wrap items-center gap-1.5 text-[11.5px]"
        onClick={() => setOpen((v) => !v)}
      >
        <span className="muted text-[10px]">{open ? "▾" : "▸"}</span>
        <span className="mono">{tool}</span>
        {version && <span className="mono muted text-[10px]">@{version}</span>}
        <Badge tone={tone as "ok"}>{decision || (executed ? "EXECUTED" : "DENIED")}</Badge>
        <span className="mono muted text-[10.5px]">{fmtMs(duration)}</span>
        {!executed && errCat && <Badge tone="err">{errCat}</Badge>}
      </div>

      {open && (
        <div className="mt-1 space-y-1 pl-4">
          <dl className="kv" style={{ fontSize: 11 }}>
            <dt>调用 ID</dt>
            <dd className="mono break-all">{callID || "—"}</dd>
            <dt>Guard 决策</dt>
            <dd>
              {decision || "—"}
              {reason ? <span className="muted">（{reason}）</span> : null}
            </dd>
            <dt>执行状态</dt>
            <dd>{executed ? "已执行" : "未执行"}</dd>
            <dt>耗时</dt>
            <dd className="mono">{fmtMs(duration)}</dd>
          </dl>
          <div>
            <div className="t-label mb-0.5">参数（已脱敏）</div>
            <pre className="pre m-0" style={{ maxHeight: 180 }}>
              {args || "（该调用没有记录参数）"}
            </pre>
          </div>
          <InlineNote>
            参数中的凭据（Authorization／Cookie／token／password 等）在生产端已替换为 [REDACTED]，
            索引不到原始值。
          </InlineNote>
        </div>
      )}
    </li>
  );
}

/**
 * TraceLinks renders the worker lanes that produced a set of artifacts.
 *
 * The association is not guessed: a worker report records the evidence_ids and finding_ids
 * its task produced, and the report is keyed by the same task_key the trace uses as a lane
 * identity. So this joins two producer records that share an identifier.
 *
 * Attribution is strictly by that key. An earlier version fell back to "the first worker
 * lane" when nothing matched, which would have labelled a finding with another worker's
 * name — worse than showing nothing. When the key does not resolve, this renders nothing.
 */
export function TraceLinks({
  trace,
  taskKey,
  label = "追溯到执行记录",
}: {
  trace: Trace | null;
  taskKey: string;
  label?: string;
}) {
  const lane = useMemo(() => {
    if (!trace || !taskKey) return null;
    return trace.lanes.find((l) => l.agent === "worker" && l.task_key === taskKey) ?? null;
  }, [trace, taskKey]);

  if (!lane) return null;

  return (
    <span className="badge" data-testid="trace-link" title={`来自 ${lane.title} 的执行记录`}>
      {label}：{lane.title}（{lane.tool_calls.length} 次工具调用 · {lane.steps.length} 步）
    </span>
  );
}

/** traceToolCalls flattens every tool call in the trace, for evidence/finding lookups. */
export function traceToolCalls(trace: Trace | null): Array<{ lane: TraceLane; ev: TraceEvent }> {
  if (!trace) return [];
  const out: Array<{ lane: TraceLane; ev: TraceEvent }> = [];
  for (const lane of trace.lanes) {
    for (const ev of lane.tool_calls) out.push({ lane, ev });
  }
  return out;
}
