"use client";
// Agent Navigator: the left panel.
//
// A tree of the three agents. Every node is derived from records the platform wrote:
//
//	MainAgent  the confirmed intent (intent.confirmed) and the conversation
//	Planner    the plan's intents/tasks and the planner's own decisions
//	Workers    one node per task row, keyed by the plan-local task key
//
// No worker exists here that the task board does not contain, and no status is displayed
// that the backend did not assign. A node with no data says so instead of showing zeros.

import { useMemo, useState } from "react";
import type { RunDetail, Task, WorkerReport } from "@/lib/api";
import type { Trace } from "@/lib/api";
import { Badge, cx } from "./ui";
import { Icon } from "./Icon";
import { TASK_STATUS } from "@/lib/vocab";
import { fmtDuration, fmtUSD, percentOf, truncate } from "@/lib/format";
import { traceToolCalls } from "./ExecutionTrace";

export type Selection =
  | { kind: "main" }
  | { kind: "planner" }
  | { kind: "worker"; taskKey: string }
  /** The whole run: every agent's events in one timeline. This is the default view. */
  | { kind: "trace" };

// Stable empty value: `?? []` re-created per render invalidates the memo below.
const EMPTY_REPORTS: NonNullable<RunDetail["worker_reports"]> = [];

export function AgentNavigator({
  detail,
  trace,
  selection,
  onSelect,
  now,
}: {
  detail: RunDetail;
  trace: Trace | null;
  selection: Selection;
  onSelect: (s: Selection) => void;
  now: number;
}) {
  const reports = useMemo(() => detail.worker_reports ?? EMPTY_REPORTS, [detail.worker_reports]);
  const reviews = detail.planner_reviews ?? [];
  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [workersOpen, setWorkersOpen] = useState(true);

  // Tool calls per worker, counted from the trace's own lanes (not estimated).
  const callsByWorker = useMemo(() => {
    const m = new Map<string, number>();
    for (const { lane } of traceToolCalls(trace)) {
      if (lane.task_key) m.set(lane.task_key, (m.get(lane.task_key) ?? 0) + 1);
    }
    return m;
  }, [trace]);

  const reportByKey = useMemo(() => {
    const m = new Map<string, WorkerReport>();
    for (const r of reports) m.set(r.key, r);
    return m;
  }, [reports]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return detail.tasks.filter((t) => {
      if (statusFilter && t.status !== statusFilter) return false;
      if (q && !`${t.key} ${t.kind}`.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [detail.tasks, query, statusFilter]);

  const statusesInUse = useMemo(
    () => [...new Set(detail.tasks.map((t) => t.status))].sort(),
    [detail.tasks],
  );

  return (
    <div className="flex h-full flex-col" data-testid="agent-nav">
      <div className="flex-1 overflow-y-auto p-1.5">
        {/* MainAgent */}
        <NavRow
          active={selection.kind === "main"}
          onClick={() => onSelect({ kind: "main" })}
          icon="tasks"
          label="MainAgent"
          sub={detail.intent ? "意图与交互" : "意图尚未确认"}
          badge={<Badge tone="accent">main</Badge>}
        />

        {/* Planner */}
        <NavRow
          active={selection.kind === "planner"}
          onClick={() => onSelect({ kind: "planner" })}
          icon="surface"
          label="Planner"
          sub={`计划与调度 · ${reviews.length} 次检查`}
          badge={<Badge tone="info">planner</Badge>}
        />

        {/* Workers */}
        <div className="mt-2 flex items-center gap-1.5 px-2 py-1">
          <button
            className="flex items-center gap-1 text-xs"
            onClick={() => setWorkersOpen((v) => !v)}
            aria-expanded={workersOpen}
          >
            <Icon name="chevron" size={11} className={cx("transition-transform", workersOpen && "rotate-90")} />
            <span className="t-label">Workers</span>
          </button>
          <span className="muted mono ml-auto text-[10.5px]">{detail.tasks.length}</span>
        </div>

        {workersOpen && (
          <>
            {detail.tasks.length > 3 && (
              <div className="mb-1.5 space-y-1 px-1.5">
                <input
                  className="input"
                  style={{ height: 26, fontSize: 11 }}
                  placeholder="搜索 Worker…"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  data-testid="worker-search"
                />
                <select
                  className="select"
                  style={{ height: 26, fontSize: 11 }}
                  value={statusFilter}
                  onChange={(e) => setStatusFilter(e.target.value)}
                  data-testid="worker-status-filter"
                >
                  <option value="">全部状态</option>
                  {statusesInUse.map((s) => (
                    <option key={s} value={s}>
                      {TASK_STATUS[s]?.label ?? s}
                    </option>
                  ))}
                </select>
              </div>
            )}

            {detail.tasks.length === 0 ? (
              <div className="muted px-2 py-2 text-[11px]">尚无 Worker：规划器还没有派发任务。</div>
            ) : filtered.length === 0 ? (
              <div className="muted px-2 py-2 text-[11px]">没有匹配的 Worker。</div>
            ) : (
              filtered.map((t) => (
                <WorkerNode
                  key={t.id}
                  task={t}
                  report={reportByKey.get(t.key)}
                  toolCalls={callsByWorker.get(t.key) ?? 0}
                  active={selection.kind === "worker" && selection.taskKey === t.key}
                  onClick={() => onSelect({ kind: "worker", taskKey: t.key })}
                  now={now}
                />
              ))
            )}
          </>
        )}
      </div>
    </div>
  );
}

function NavRow({
  active,
  onClick,
  icon,
  label,
  sub,
  badge,
}: {
  active: boolean;
  onClick: () => void;
  icon: "tasks" | "surface" | "brain";
  label: string;
  sub: string;
  badge: React.ReactNode;
}) {
  return (
    <button
      onClick={onClick}
      className={cx("nav-item w-full", active && "bg-[var(--surface-3)]")}
      aria-current={active ? "page" : undefined}
      data-testid={`nav-agent-${label}`}
      style={{ justifyContent: "flex-start", height: "auto", padding: "6px 8px" }}
    >
      <Icon name={icon} size={14} />
      <span className="min-w-0 flex-1 text-left">
        <span className="flex items-center gap-1.5">
          <span>{label}</span>
          {badge}
        </span>
        <span className="muted block text-[10.5px]">{sub}</span>
      </span>
    </button>
  );
}

function WorkerNode({
  task,
  report,
  toolCalls,
  active,
  onClick,
  now,
}: {
  task: Task;
  report?: WorkerReport;
  toolCalls: number;
  active: boolean;
  onClick: () => void;
  now: number;
}) {
  const b = task.budget;
  const running = task.status === "RUNNING";
  const elapsedSeconds = running
    ? Math.max(0, Math.round((now - new Date(task.updated_at).getTime()) / 1000))
    : b?.elapsed_seconds;
  const stopped = b?.stopped_by ?? report?.stopped_by ?? "";

  return (
    <button
      onClick={onClick}
      className={cx("nav-item w-full", active && "bg-[var(--surface-3)]")}
      aria-current={active ? "page" : undefined}
      data-testid="nav-worker"
      data-task-key={task.key}
      data-status={task.status}
      style={{ justifyContent: "flex-start", height: "auto", padding: "6px 8px", alignItems: "stretch" }}
    >
      <div className="min-w-0 flex-1 text-left">
        <div className="flex items-center gap-1.5">
          <span className="mono truncate text-[11.5px]">{task.key}</span>
          <span className="ml-auto">
            <Badge tone={TASK_STATUS[task.status]?.tone ?? "neutral"} dot>
              {TASK_STATUS[task.status]?.label ?? task.status}
            </Badge>
          </span>
        </div>
        <div className="muted mt-0.5 flex flex-wrap gap-x-2 text-[10px]">
          <span>{task.kind || "task"}</span>
          {b && (
            <>
              <span>请求 {b.used_requests}/{b.allocated_requests || "∞"}</span>
              <span>{fmtUSD(b.used_cost_usd)}</span>
            </>
          )}
          {!b && <span>未分配额度</span>}
          <span>工具 {b ? b.used_tool_calls : toolCalls}</span>
          {elapsedSeconds !== undefined && <span>{fmtDuration(elapsedSeconds)}</span>}
        </div>
        {b && b.allocated_requests > 0 && (
          <div className="progress-track mt-1" style={{ height: 2 }}>
            <div
              className="progress-fill"
              style={{ width: `${percentOf(b.used_requests, b.allocated_requests)}%` }}
            />
          </div>
        )}
        {stopped && (
          <div className="mt-0.5 text-[10px]" style={{ color: "var(--warn)" }}>
            停止于 {stopped}
          </div>
        )}
      </div>
    </button>
  );
}

/** workerLabel renders a short human label for a worker lane/task key. */
export function workerLabel(taskKey: string): string {
  return truncate(taskKey, 28);
}