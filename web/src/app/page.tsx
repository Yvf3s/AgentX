"use client";
// Overview: the operator's one screen for "what is the platform doing right now".
//
// Everything on this page is a count or a row from the API. Where the backend has
// no such count (findings by confidence, evidence total, live model spend), the
// page says so instead of inventing a number — see the footnote panel.

import Link from "next/link";
import { useCallback } from "react";
import { api, isTerminalRun } from "@/lib/api";
import { useResource, usePolling } from "@/lib/hooks";
import { relativeTime, truncate } from "@/lib/format";
import { Panel } from "@/components/ui";
import { Empty, ErrorBox, InlineNote, Loading, StatusBadge } from "@/components/states";
import { Icon } from "@/components/Icon";
import { TASK_STATUS } from "@/lib/vocab";
import { useTopbar } from "@/components/Topbar";

export default function OverviewPage() {
  const overview = useResource((signal) => api.overview({ signal }), []);
  const runs = useResource((signal) => api.listRuns({ limit: 12 }, { signal }), []);

  // The dashboard is a snapshot; refresh it while anything is live.
  const anyLive = (overview.data?.active_runs ?? 0) > 0;
  const tick = useCallback(() => {
    overview.reload();
    runs.reload();
  }, [overview, runs]);
  usePolling(tick, 5000, anyLive);
  useTopbar({ live: anyLive, onRefresh: tick, refreshing: overview.loading });

  if (overview.error) return <ErrorBox message={overview.error} onRetry={overview.reload} />;
  if (!overview.data) return <Loading rows={6} />;

  const o = overview.data;
  const allRuns = runs.data?.items ?? [];
  const liveRuns = allRuns.filter((r) => !isTerminalRun(r.status));

  const tasksByState = o.tasks_by_state;

  return (
    <div className="space-y-4" data-testid="overview">
      

      <div className="flex items-end justify-between gap-3">
        <div>
          <h1 className="t-page">总览</h1>
          <p className="t-small mt-0.5">平台当前状态。所有数字来自后端统计，不做推算。</p>
        </div>
        <Link href="/tasks/new/" className="btn btn-primary">
          <Icon name="play" size={13} /> 新建任务
        </Link>
      </div>

      {/* KPI strip: one panel, divided cells — not a grid of cards. */}
      <Panel flush testid="overview-kpis">
        <div className="grid grid-cols-2 divide-x md:grid-cols-4 xl:grid-cols-6" style={{ borderColor: "var(--border)" }}>
          <Kpi label="项目" value={o.projects} href="/projects/" />
          <Kpi label="运行总数" value={o.total_runs} href="/tasks/" />
          <Kpi label="进行中" value={o.active_runs} tone={o.active_runs > 0 ? "accent" : undefined} href="/tasks/" />
          <Kpi label="漏洞发现" value={o.findings} href="/findings/" />
          <Kpi
            label="执行中 Worker"
            value={tasksByState["RUNNING"] ?? 0}
            tone={(tasksByState["RUNNING"] ?? 0) > 0 ? "accent" : undefined}
          />
          {/*
            FAILED and BLOCKED are separate states in the task vocabulary (internal/work):
            a blocked task has not failed. They are shown as two cells so the numbers
            mean what they say.
          */}
          <Kpi
            label="失败任务"
            value={tasksByState["FAILED"] ?? 0}
            tone={(tasksByState["FAILED"] ?? 0) > 0 ? "err" : undefined}
          />
          <Kpi
            label="阻塞任务"
            value={tasksByState["BLOCKED"] ?? 0}
            tone={(tasksByState["BLOCKED"] ?? 0) > 0 ? "warn" : undefined}
          />
        </div>
      </Panel>

      <div className="grid gap-4 xl:grid-cols-3">
        {/* Recent runs */}
        <Panel
          className="xl:col-span-2"
          flush
          title="最近的运行"
          actions={<Link href="/tasks/" className="btn btn-sm">全部任务</Link>}
          testid="overview-recent"
        >
          {runs.loading && !runs.data ? (
            <div className="panel-body"><Loading rows={4} /></div>
          ) : allRuns.length === 0 ? (
            <Empty
              label="还没有任何运行。"
              hint="创建一个任务后，MainAgent 会理解你的意图、由规划器派发 Worker 执行。"
              action={<Link href="/tasks/new/" className="btn btn-sm btn-primary">新建任务</Link>}
            />
          ) : (
            <table className="table">
              <thead>
                <tr>
                  <th style={{ width: 96 }}>状态</th>
                  <th>目标</th>
                  <th style={{ width: 64 }}>轮数</th>
                  <th style={{ width: 72 }}>工具</th>
                  <th style={{ width: 96 }}>创建</th>
                </tr>
              </thead>
              <tbody>
                {allRuns.map((r) => (
                  <tr key={r.id} className="table-row-click">
                    <td><StatusBadge status={r.status} /></td>
                    <td>
                      <Link href={`/tasks/detail/?id=${r.id}`} className="link">
                        {truncate(r.goal, 110)}
                      </Link>
                    </td>
                    <td className="mono muted">{r.round_count}</td>
                    <td className="mono muted">{r.tool_call_count}</td>
                    <td className="muted text-xs">{relativeTime(r.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Panel>

        <div className="space-y-4">
          {/* Live runs */}
          <Panel flush title="活跃运行" testid="overview-live">
            {liveRuns.length === 0 ? (
              <Empty label="当前没有活跃运行。" hint="没有 Run 在消耗预算。" />
            ) : (
              <ul>
                {liveRuns.map((r) => (
                  <li key={r.id} className="divide-row px-3 py-2">
                    <div className="flex items-center gap-2">
                      <StatusBadge status={r.status} />
                      <span className="badge badge-muted">{r.control_state}</span>
                    </div>
                    <Link href={`/tasks/detail/?id=${r.id}`} className="link mt-1 block text-xs">
                      {truncate(r.goal, 80)}
                    </Link>
                  </li>
                ))}
              </ul>
            )}
          </Panel>

          {/* Task board summary */}
          <Panel flush title="任务板汇总" testid="overview-tasks">
            {Object.keys(tasksByState).length === 0 ? (
              <Empty label="任务板为空。" />
            ) : (
              <div className="space-y-1.5 p-3">
                {Object.entries(tasksByState)
                  .sort((a, b) => b[1] - a[1])
                  .map(([state, n]) => {
                    const t = TASK_STATUS[state];
                    const total = Object.values(tasksByState).reduce((s, x) => s + x, 0);
                    const pct = total ? Math.round((n / total) * 100) : 0;
                    return (
                      <div key={state} className="flex items-center gap-2 text-xs">
                        <span style={{ width: 88 }}>
                          <StatusBadge status={state} kind="task" />
                        </span>
                        <div className="progress-track flex-1">
                          <div
                            className="progress-fill"
                            style={{
                              width: `${pct}%`,
                              background:
                                t?.tone === "ok" ? "var(--ok)"
                                : t?.tone === "err" ? "var(--err)"
                                : t?.tone === "warn" ? "var(--warn)"
                                : "var(--accent)",
                            }}
                          />
                        </div>
                        <span className="mono muted" style={{ width: 28, textAlign: "right" }}>{n}</span>
                      </div>
                    );
                  })}
              </div>
            )}
          </Panel>

          {/* Honest note about what the overview cannot show */}
          <Panel title="关于这些数字" flush>
            <div className="panel-body">
              <InlineNote tone="info">
                总览只展示后端确有统计口径的指标。以下项目当前<strong>没有</strong>聚合接口，
                因此这里不显示（不会用估算值填充）：
              </InlineNote>
              <ul className="muted mt-2 space-y-1 text-xs" style={{ listStyle: "disc", paddingLeft: 16 }}>
                <li>按置信度拆分的发现数（需逐 Run 读取 findings）</li>
                <li>证据总数、待验证 Finding 数</li>
                <li>全平台累计 LLM 费用（费用按 Run 记账，见各运行详情）</li>
                <li>资产总数（需按项目读取资产图）</li>
              </ul>
            </div>
          </Panel>
        </div>
      </div>

      {/* Recent activity derived from run timestamps, not fabricated events */}
      <Panel flush title="最近活动" testid="overview-activity">
        {allRuns.length === 0 ? (
          <Empty label="暂无活动。" />
        ) : (
          <ul className="divide-y" style={{ borderColor: "var(--border)" }}>
            {allRuns.slice(0, 8).map((r) => (
              <li key={r.id} className="flex items-center gap-3 px-3 py-2 text-xs">
                <span className="muted mono" style={{ width: 92 }}>{relativeTime(r.updated_at)}</span>
                <StatusBadge status={r.status} />
                <Link href={`/tasks/detail/?id=${r.id}`} className="link flex-1">
                  {truncate(r.goal, 90)}
                </Link>
                <span className="muted">{r.round_count} 轮 · {r.tool_call_count} 工具</span>
              </li>
            ))}
          </ul>
        )}
        <InlineNote>
          时间线取自运行记录的时间戳。逐条事件时间线在运行工作区中，由真实 run_events 驱动。
        </InlineNote>
      </Panel>

      <div className="muted flex items-center gap-2 text-[11px]">
        <Icon name="cpu" size={12} />
        本地实例 · 所有权限判定在 Go 后端完成 · 前端不持有任何密钥
        {o.findings > 0 && <span className="ml-auto">发现总数 {o.findings} · 详情见发现中心</span>}
      </div>
    </div>
  );




}

function Kpi({
  label,
  value,
  href,
  tone,
}: {
  label: string;
  value: number;
  href?: string;
  tone?: "accent" | "err" | "warn";
}) {
  const color =
    tone === "accent" ? "var(--accent-text)"
    : tone === "err" ? "var(--err)"
    : tone === "warn" ? "var(--warn)"
    : "var(--text)";
  const body = (
    <div className="px-3.5 py-3">
      <div className="t-label">{label}</div>
      <div className="mono mt-1" style={{ fontSize: 22, fontWeight: 600, color, lineHeight: 1.1 }}>
        {value}
      </div>
    </div>
  );
  return href ? (
    <Link href={href} className="block transition-colors hover:bg-[var(--surface-hover)]">
      {body}
    </Link>
  ) : (
    body
  );


}
