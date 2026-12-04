"use client";
// Workspace building blocks. The workspace is the product's centre of gravity, so
// its pieces live together here rather than in the page file: each block renders one
// real data source and never fills a gap with prose.

import Link from "next/link";
import { useEffect, useRef } from "react";
import type { Event, PlannerReview, Task, WorkerReport, ConfirmedIntent, PlanProgress, Run } from "@/lib/api";
import { fmtDuration, fmtUSD, fmtWhen, percentOf, present, truncate } from "@/lib/format";
import { Badge, KV, Panel, ProgressBar, cx } from "@/components/ui";
import { Empty, InlineNote, StatusBadge } from "@/components/states";
import { Icon } from "@/components/Icon";
import { TASK_STATUS } from "@/lib/vocab";

// --- 5.1 Task overview ------------------------------------------------------

export function TaskOverview({
  run,
  intent,
  progress,
  tasks,
}: {
  run: Run;
  intent?: ConfirmedIntent;
  progress: PlanProgress;
  tasks: Task[];
}) {
  const rejected = intent?.rejected_targets ?? [];
  const unknowns = intent?.unknowns ?? [];

  return (
    <div className="space-y-3" data-testid="ws-overview">
      <Panel flush title="任务目标" testid="ws-goal">
        <div className="panel-body space-y-3">
          <div>
            <div className="t-label mb-1">原始任务文本</div>
            <pre className="pre" style={{ maxHeight: 180 }}>{run.goal}</pre>
          </div>
          <KV
            items={[
              { k: "Run ID", v: <span className="mono select-all">{run.id}</span> },
              { k: "项目", v: present(run.project_id) },
              { k: "创建时间", v: fmtWhen(run.created_at) },
              { k: "最后更新", v: fmtWhen(run.updated_at) },
              { k: "终止原因", v: present(run.terminal_reason) },
            ]}
          />
        </div>
      </Panel>

      <Panel flush title="Agent 的结构化理解" testid="ws-intent">
        {!intent ? (
          <Empty
            label="尚未形成结构化意图。"
            hint="MainAgent 在运行开始时解析目标；若存在未知项，它会先停下来向用户提问，而不是凭空规划。"
          />
        ) : (
          <div className="panel-body space-y-3">
            <IntentList label="目标 (Goals)" items={intent.goals} />
            <IntentList label="约束 (Constraints)" items={intent.constraints} />
            <IntentList label="验收标准 (Success Criteria)" items={intent.success_criteria} />
            <IntentList label="命名目标 (Targets)" items={intent.targets} mono />
            {rejected.length > 0 && (
              <IntentList
                label="被拒绝的目标 (Rejected)"
                items={rejected}
                mono
                tone="err"
                note="不在服务端授权范围内，平台不会对其发起任何请求。"
              />
            )}
            {unknowns.length > 0 && (
              <IntentList
                label="未知项 (Unknowns)"
                items={unknowns}
                tone="warn"
                note="存在未知项时，Agent 应停下等待澄清而不是继续规划。"
              />
            )}
            <InlineNote>
              意图来自 run_events 中的 intent.confirmed 记录；目标授权由服务端 TrustedScope 判定，
              模型无法通过文本扩大权限。
            </InlineNote>
          </div>
        )}
      </Panel>

      <Panel flush title="目标完成情况" testid="ws-progress">
        <div className="panel-body">
          {progress.total === 0 ? (
            <Empty label="还没有任务被规划。" hint="规划器尚未产生计划。" />
          ) : (
            <>
              <div className="mb-1.5 flex items-baseline justify-between">
                <span className="t-small">
                  已完成 <span className="mono" style={{ color: "var(--text)" }}>{progress.succeeded}</span>
                  {" / "}
                  <span className="mono" style={{ color: "var(--text)" }}>{progress.total}</span> 个任务
                </span>
                <span className="mono t-small">{progress.percent}%</span>
              </div>
              <ProgressBar
                percent={progress.percent}
                tone={progress.failed > 0 ? "warn" : progress.percent === 100 ? "ok" : "accent"}
                height={6}
                testid="ws-progress-bar"
              />
              <div className="muted mt-2 flex gap-3 text-xs">
                <span>成功 {progress.succeeded}</span>
                <span>失败 {progress.failed}</span>
                <span>待执行 {progress.pending}</span>
              </div>
              <InlineNote>
                完成度按任务真实状态计算（SUCCEEDED+FAILED / 总数），不是模型自报的百分比。
                FAILED、UNVERIFIED、BLOCKED 都计入已完成。
              </InlineNote>
            </>
          )}
        </div>
      </Panel>
    </div>
  );
}

function IntentList({
  label,
  items,
  mono,
  tone,
  note,
}: {
  label: string;
  items?: string[];
  mono?: boolean;
  tone?: "warn" | "err";
  note?: string;
}) {
  if (!items || items.length === 0) return null;
  const color = tone === "err" ? "badge-err" : tone === "warn" ? "badge-warn" : "badge-muted";
  return (
    <div>
      <div className="t-label mb-1">{label}</div>
      <ul className="space-y-0.5">
        {items.map((it, i) => (
          <li key={i} className={cx("flex items-start gap-1.5 text-xs", mono && "mono")}>
            <span className={cx("badge mt-0.5", color)} style={{ height: 3, width: 3, padding: 0, borderRadius: 99 }} />
            <span>{it}</span>
          </li>
        ))}
      </ul>
      {note && <InlineNote tone={tone === "warn" ? "warn" : "neutral"}>{note}</InlineNote>}
    </div>
  );
}

// --- 5.3 Planner panel ------------------------------------------------------

export function PlannerPanel({ reviews, plans }: { reviews: PlannerReview[]; plans: Task[] }) {
  return (
    <div className="space-y-3" data-testid="ws-planner">
      <Panel flush title="当前计划" testid="ws-plan">
        {plans.length === 0 ? (
          <Empty label="规划器尚未产出任务。" hint="计划在 MainAgent 确认意图之后生成。" />
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>任务</th>
                <th style={{ width: 72 }}>状态</th>
                <th style={{ width: 64 }}>尝试</th>
                <th style={{ width: 120 }}>额度</th>
              </tr>
            </thead>
            <tbody>
              {plans.map((t) => (
                <tr key={t.id}>
                  <td>
                    <div className="mono">{t.key}</div>
                    {t.last_error && (
                      <div className="text-[11px]" style={{ color: "var(--err)" }}>{truncate(t.last_error, 90)}</div>
                    )}
                  </td>
                  <td><StatusBadge status={t.status} kind="task" /></td>
                  <td className="mono muted">{t.attempts}/{t.max_attempts}</td>
                  <td className="muted text-xs">
                    {t.budget
                      ? `${t.budget.allocated_requests || "∞"} 请求 · ${fmtUSD(t.budget.allocated_cost_usd)}`
                      : "未分配"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>

      <Panel flush title="规划器调度记录" testid="ws-planner-reviews">
        {reviews.length === 0 ? (
          <Empty
            label="暂无规划器决策记录。"
            hint="规划器在每轮 Worker 结束后读取真实状态再做判断；记录来自 planner.decision 事件。"
          />
        ) : (
          <ul>
            {reviews.map((r, i) => (
              <li key={i} className="divide-row px-3 py-2.5">
                <div className="flex items-center gap-2">
                  <span className="mono muted text-[10.5px]">#{r.round}</span>
                  <Badge tone={r.action === "done" ? "ok" : r.action === "add" ? "accent" : "neutral"}>
                    {r.action}
                  </Badge>
                </div>
                {r.assessment && <div className="mt-1 text-xs">{r.assessment}</div>}
                {r.reason && <div className="muted mt-0.5 text-[11px]">结束原因：{r.reason}</div>}
              </li>
            ))}
          </ul>
        )}
        <InlineNote>
          规划器动作只有 add / done。退役的 continue 会被软停止而不是报解析错误。
        </InlineNote>
      </Panel>
    </div>
  );
}

// --- 5.4 / 5.5 Worker panel and reports -------------------------------------

const STOP_LABELS: Record<string, string> = {
  worker_timeout: "Worker 超时",
  allowance: "额度耗尽",
  run_budget: "Run 预算耗尽",
  max_rounds: "达到最大轮数",
  max_tool_calls: "达到最大工具调用数",
  cancelled: "被取消",
};

function stopLabel(s?: string): string {
  if (!s) return "";
  return STOP_LABELS[s] ?? s;
}

export function WorkerPanel({
  tasks,
  reports,
  now,
  onOpenTrace,
}: {
  tasks: Task[];
  reports: WorkerReport[];
  now: number;
  /** Jumps to the workspace trace tab focused on this worker's lane. */
  onOpenTrace?: (taskKey: string) => void;
}) {
  const byKey = new Map(reports.map((r) => [r.key, r]));

  return (
    <div className="space-y-2" data-testid="ws-workers">
      {tasks.length === 0 ? (
        <Panel flush>
          <Empty
            label="还没有 Worker。"
            hint="Worker 由规划器按任务创建；每个 Worker 有独立的模型请求、工具调用、费用与时长上限。"
          />
        </Panel>
      ) : (
        tasks.map((t) => (
          <WorkerCard key={t.id} task={t} report={byKey.get(t.key)} now={now} onOpenTrace={onOpenTrace} />
        ))
      )}
    </div>
  );
}

export function WorkerCard({
  task,
  report,
  now,
  onOpenTrace,
}: {
  task: Task;
  report?: WorkerReport;
  now: number;
  onOpenTrace?: (taskKey: string) => void;
}) {
  const b = task.budget;
  const running = task.status === "RUNNING";

  // Elapsed: the persisted budget figure, or the wall clock since the task's last
  // update while it is still running. Never a countdown invented from allocation.
  const elapsedSeconds = running
    ? Math.max(0, Math.round((now - new Date(task.updated_at).getTime()) / 1000))
    : b?.elapsed_seconds;

  const reqPct = b ? percentOf(b.used_requests, b.allocated_requests) : 0;
  const toolPct = b ? percentOf(b.used_tool_calls, b.allocated_tool_calls) : 0;
  const costPct = b ? percentOf(b.used_cost_usd, b.allocated_cost_usd) : 0;

  return (
    <div className="panel-flat" data-testid="worker-card">
      <div className="flex items-center gap-2 px-3 py-2" style={{ borderBottom: "1px solid var(--border)" }}>
        <Icon name="cpu" size={13} className="text-[var(--muted)]" />
        <span className="mono text-xs">{task.key}</span>
        <StatusBadge status={task.status} kind="task" />
        {b?.stopped_by && <Badge tone="warn">{stopLabel(b.stopped_by)}</Badge>}
        {report?.suggests_follow_up && <Badge tone="info">建议后续</Badge>}
        <span className="ml-auto muted text-[11px]">
          {running ? "运行中" : "已结束"} · {fmtDuration(elapsedSeconds)}
        </span>
      </div>

      <div className="grid gap-3 px-3 py-2.5 md:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
        {/* Budget */}
        <div className="space-y-2">
          {!b ? (
            <InlineNote>该任务还没有 Worker 额度记录（任务未开始，或运行早于预算事件）。</InlineNote>
          ) : (
            <>
              <BudgetRow
                label="模型请求"
                used={b.used_requests}
                allocated={b.allocated_requests}
                pct={reqPct}
                unlimited={!b.allocated_requests}
              />
              <BudgetRow
                label="工具调用"
                used={b.used_tool_calls}
                allocated={b.allocated_tool_calls}
                pct={toolPct}
                unlimited={!b.allocated_tool_calls}
              />
              <BudgetRow
                label="费用"
                used={b.used_cost_usd}
                allocated={b.allocated_cost_usd}
                pct={costPct}
                unlimited={!b.allocated_cost_usd}
                money
              />
              <div className="flex items-center gap-2 text-[11px]">
                <span className="muted" style={{ width: 64 }}>时长</span>
                <span className="mono">
                  {fmtDuration(elapsedSeconds)}
                  {b.allocated_seconds > 0 && ` / ${fmtDuration(b.allocated_seconds)}`}
                </span>
                {b.allocated_seconds > 0 && (
                  <>
                    <div className="progress-track flex-1">
                      <div
                        className={cx(
                          "progress-fill",
                          (elapsedSeconds ?? 0) / b.allocated_seconds > 0.85 ? "progress-fill-err" : "progress-fill-warn",
                        )}
                        style={{ width: `${percentOf(elapsedSeconds ?? 0, b.allocated_seconds)}%` }}
                      />
                    </div>
                    <span className="muted mono">剩 {fmtDuration(Math.max(0, b.remaining_seconds))}</span>
                  </>
                )}
              </div>
            </>
          )}
        </div>

        {/* Report digest */}
        <div className="space-y-1.5">
          {!report ? (
            <InlineNote>暂无结构化汇报。Worker 结束（成功、失败或阻塞）时会向规划器提交一份。</InlineNote>
          ) : (
            <>
              <div className="t-label">Worker 汇报</div>
              <ReportLine label="已完成" items={report.completed} />
              <ReportLine label="观测" items={report.observations} />
              <ReportLine label="未完成" items={report.unfinished} />
              {report.stop_reason && (
                <div className="text-[11px]" style={{ color: "var(--err)" }}>
                  停止原因：{report.stop_reason}
                </div>
              )}
              <div className="muted flex flex-wrap gap-2 text-[11px]">
                <span>工具 {report.tool_calls}</span>
                <span>请求 {report.requests}</span>
                <span>{fmtUSD(report.cost_usd)}</span>
                {report.evidence_ids && report.evidence_ids.length > 0 && (
                  <span>
                    证据{" "}
                    {report.evidence_ids.map((id) => (
                      <Link key={id} href={`/evidence/detail/?id=${encodeURIComponent(id)}`} className="link mono">
                        {id}
                      </Link>
                    ))}
                  </span>
                )}
                {report.finding_ids && report.finding_ids.length > 0 && (
                  <span>发现 {report.finding_ids.join(", ")}</span>
                )}
                {/*
                  Jump to this worker's OWN lane. The key is the report's task key, the same
                  identifier the trace uses, so the link cannot land on another worker.
                */}
                <button
                  className="link"
                  data-testid="worker-trace-link"
                  onClick={() => onOpenTrace?.(report.key)}
                >
                  查看执行轨迹
                </button>
              </div>
              {report.follow_up_hint && (
                <div className="muted text-[11px]">后续建议：{report.follow_up_hint}</div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}

function BudgetRow({
  label,
  used,
  allocated,
  pct,
  unlimited,
  money,
}: {
  label: string;
  used: number;
  allocated: number;
  pct: number;
  unlimited: boolean;
  money?: boolean;
}) {
  const fmt = (v: number) => (money ? fmtUSD(v) : String(v));
  const tone = pct > 90 ? "progress-fill-err" : pct > 70 ? "progress-fill-warn" : "progress-fill";
  return (
    <div className="flex items-center gap-2 text-[11px]">
      <span className="muted" style={{ width: 64 }}>{label}</span>
      <div className="progress-track flex-1">
        <div className={cx("progress-fill", tone)} style={{ width: `${pct}%` }} />
      </div>
      <span className="mono" style={{ minWidth: 88, textAlign: "right" }}>
        {fmt(used)} / {unlimited ? "不限" : fmt(allocated)}
      </span>
    </div>
  );
}

function ReportLine({ label, items }: { label: string; items?: string[] }) {
  if (!items || items.length === 0) return null;
  return (
    <div className="text-[11px]">
      <span className="muted">{label}：</span>
      <ul style={{ paddingLeft: 12, listStyle: "disc" }}>
        {items.map((it, i) => (
          <li key={i} className="text-[11px]" style={{ color: "var(--text-secondary)" }}>{it}</li>
        ))}
      </ul>
    </div>
  );
}

// --- 5.6 Activity timeline --------------------------------------------------

/** eventLabel turns a backend event kind into a human line without hiding the kind. */
export function eventLabel(ev: Event): { title: string; detail?: string; tone: "ok" | "warn" | "err" | "accent" | "neutral" } {
  const p = (ev.payload ?? {}) as Record<string, unknown>;
  const str = (k: string) => (typeof p[k] === "string" ? (p[k] as string) : "");
  const num = (k: string) => (typeof p[k] === "number" ? (p[k] as number) : undefined);

  switch (ev.kind) {
    case "run.created":
      return { title: "运行创建", tone: "neutral" };
    case "run.started":
      return { title: "运行开始", tone: "accent" };
    case "run.finished": {
      // Payload keys are exactly those written by the producers:
      //   internal/engine Transition -> {reason?, status?, ...callers' payload}
      //   runtimeRunner / CLI run  -> {reason, rounds, tool_calls, …}
      // `execution_status` is the terminal status and `cancelled` distinguishes an
      // operator cancel from a clean finish. There is no `status` KEY in this payload —
      // the status is the event's own name plus this field — so it must not be read as
      // one. Reading a key the producer never writes is how an audit line goes blank.
      const cancelled = p["cancelled"] === true;
      const detail: string[] = [];
      if (num("tool_calls") !== undefined) detail.push(`${num("tool_calls")} 次工具调用`);
      if (num("rounds") !== undefined) detail.push(`${num("rounds")} 轮`);
      if (str("reason")) detail.push(str("reason"));
      return {
        title: cancelled ? "运行已取消" : `运行结束：${str("execution_status") || "—"}`,
        detail: detail.length ? detail.join(" · ") : undefined,
        tone: cancelled ? "warn" : "ok",
      };
    }
    case "model.turn": {
      // Producer: journalWriter.OnModelTurn -> {round, role}.
      const role = str("role");
      return { title: role ? `模型调用 · ${role}` : "模型调用", detail: num("round") !== undefined ? `第 ${num("round")} 轮` : undefined, tone: "neutral" };
    }
    case "tool.call": {
      // Producer: journalWriter.toolEvent -> {call_id, tool, version, decision, reason,
      // args_digest, duration_ms, error_category, executed}. There is NO `tool_id` and
      // no `target`: the tool is `tool`, authorisation is `decision`, and whether it ran
      // is `executed`. A denied call is the interesting one and used to render green.
      const decision = str("decision");
      const executed = p["executed"] === true;
      const detail: string[] = [];
      if (decision) detail.push(decision);
      if (!executed && str("error_category")) detail.push(str("error_category"));
      if (!executed && str("reason")) detail.push(truncate(str("reason"), 80));
      return {
        title: `工具调用：${str("tool")}${str("version") ? `@${str("version")}` : ""}`,
        detail: detail.length ? detail.join(" · ") : undefined,
        tone: executed ? "accent" : "err",
      };
    }
    case "tool.result": {
      // Producer: journalWriter.toolEvent, success path only -> {call_id, tool, version,
      // content, truncated}. It carries no `ok` and no `error`: a refusal produces NO
      // tool.result row at all (pinned by TestT601D3ObservationOnlyOnSuccess). Treating
      // the row's existence as success is therefore correct and needs no invented field.
      const trunc = p["truncated"] === true;
      return {
        title: `工具观测：${str("tool")}${str("version") ? `@${str("version")}` : ""}`,
        detail: trunc ? "内容已截断" : undefined,
        tone: "ok",
      };
    }
    case "task.claimed": {
      // Producer: work.Repository.Claim -> {task_id, intent_id, owner, attempt}.
      // There is no task_key here: the plan-local key lives on the worker.budget and
      // worker.report payloads, which are keyed by task_key/key respectively.
      const attempt = num("attempt");
      return {
        title: `Worker 领取任务${str("owner") ? ` · ${str("owner")}` : ""}`,
        detail: [str("task_id") && truncate(str("task_id"), 40), attempt !== undefined ? `第 ${attempt} 次` : ""]
          .filter(Boolean)
          .join(" · ") || undefined,
        tone: "accent",
      };
    }
    case "intent.confirmed":
      return { title: "意图已确认", detail: Array.isArray(p["goals"]) ? `${(p["goals"] as unknown[]).length} 条目标` : undefined, tone: "ok" };
    case "planner.decision": {
      // Producer (assess): {round, action, assessment, new_tasks, reason} on success,
      // and {round, error, raw} when the decision could not be parsed. The failure path
      // is a real outcome the operator must see, not a silent gap.
      if (str("error")) {
        return { title: "规划器决策解析失败", detail: truncate(str("error"), 120), tone: "err" };
      }
      // The runtime journals this action when an operator cancelled a run that had already
      // reached a terminal status, so the request is visible even though the (final) status
      // could not change. Without this row the cockpit would show COMPLETED with no trace
      // that anyone pressed Cancel.
      if (str("action") === "cancel_requested_after_completion") {
        return {
          title: "取消请求发生在运行结束之后",
          detail: str("reason") || undefined,
          tone: "warn",
        };
      }
      const detail: string[] = [];
      if (str("assessment")) detail.push(truncate(str("assessment"), 120));
      if (num("new_tasks") !== undefined) detail.push(`新增 ${num("new_tasks")} 个任务`);
      return {
        title: `规划器决策：${str("action")}`,
        detail: detail.length ? detail.join(" · ") : undefined,
        tone: "accent",
      };
    }
    case "worker.report": {
      // Producer: lifecycle.journalReports -> workerReport.envelope(), i.e. the full
      // struct: {task_id, key, status, completed, observations, evidence_ids,
      // finding_ids, unfinished, stop_reason, stopped_by, usage, suggests_follow_up}.
      const detail: string[] = [];
      if (str("status")) detail.push(str("status"));
      const ev = Array.isArray(p["evidence_ids"]) ? (p["evidence_ids"] as unknown[]).length : 0;
      const fd = Array.isArray(p["finding_ids"]) ? (p["finding_ids"] as unknown[]).length : 0;
      if (ev) detail.push(`证据 ${ev}`);
      if (fd) detail.push(`发现 ${fd}`);
      if (str("stopped_by")) detail.push(str("stopped_by"));
      return {
        title: `Worker 汇报：${str("key")}`,
        detail: detail.length ? detail.join(" · ") : undefined,
        tone: str("status") === "FAILED" ? "err" : "ok",
      };
    }
    case "worker.budget": {
      // Producer: lifecycle.runWorker -> {task_key, budget:{Allocated,Used,Remaining,
      // StoppedBy}, status}. The nested budget is the shape the API's workerBudget()
      // decodes, so the timeline reads the same fields rather than guessing.
      const b = (p["budget"] ?? {}) as Record<string, unknown>;
      const used = (b["Used"] ?? {}) as Record<string, unknown>;
      const alloc = (b["Allocated"] ?? {}) as Record<string, unknown>;
      const requests = typeof used["requests"] === "number" ? (used["requests"] as number) : undefined;
      const maxReq = typeof alloc["MaxRequests"] === "number" ? (alloc["MaxRequests"] as number) : undefined;
      const detail = requests !== undefined
        ? `请求 ${requests}/${maxReq || "不限"}${str("status") ? ` · ${str("status")}` : ""}`
        : undefined;
      return { title: `Worker 额度：${str("task_key")}`, detail, tone: "neutral" };
    }
    case "budget.spend": {
      // Producer: runtimeRunner onSpend -> {cost_usd, cumulative_usd}.
      const cost = num("cost_usd");
      const cum = num("cumulative_usd");
      const detail =
        cost !== undefined && cum !== undefined ? `${fmtUSD(cost)}（累计 ${fmtUSD(cum)}）`
        : cost !== undefined ? fmtUSD(cost)
        : undefined;
      return { title: "预算消耗", detail, tone: "neutral" };
    }
    case "operator.message":
      return { title: "操作员消息", tone: "warn" };
    default:
      return { title: ev.kind, tone: "neutral" };
  }
}

export function ActivityTimeline({ events }: { events: Event[] }) {
  const bottom = useRef<HTMLDivElement>(null);
  useEffect(() => {
    bottom.current?.scrollIntoView({ block: "end" });
  }, [events.length]);

  if (events.length === 0) {
    return <Empty label="暂无事件。" hint="运行开始后，事件会从 run_events 实时流入。" />;
  }

  return (
    <div className="relative pl-1" data-testid="ws-timeline">
      {events.map((ev) => {
        const { title, detail, tone } = eventLabel(ev);
        const color =
          tone === "ok" ? "var(--ok)"
          : tone === "err" ? "var(--err)"
          : tone === "warn" ? "var(--warn)"
          : tone === "accent" ? "var(--accent)"
          : "var(--muted)";
        return (
          <div key={ev.seq} className="relative flex gap-2 py-1 pl-4">
            <span
              className="absolute"
              style={{ left: 3, top: 13, width: 7, height: 7, borderRadius: 99, background: color, boxShadow: `0 0 0 2px var(--surface-1)` }}
            />
            <span className="mono muted text-[10px]" style={{ width: 30, textAlign: "right" }}>{ev.seq}</span>
            <div className="min-w-0 flex-1">
              <div className="flex items-center gap-1.5">
                <span className="text-xs">{title}</span>
                <span className="mono muted text-[10px]">{ev.kind}</span>
                <span className="muted ml-auto text-[10px]">{fmtWhen(ev.created_at)}</span>
              </div>
              {detail && <div className="muted truncate text-[11px]">{detail}</div>}
            </div>
          </div>
        );
      })}
      <div ref={bottom} />
    </div>
  );
}