"use client";
// Planner view: the plan, the budget assignment, the periodic checks, and the reports.
//
// Every number here is read from a record:
//   - the plan            intents + tasks (work repository)
//   - the allocation      each task's `budget` (journalled by the worker's reserve)
//   - the checks          planner.decision rows (round, action, assessment)
//   - the reports         worker.report rows (the handoff the planner actually read)
//
// The one thing deliberately NOT here is a completion percentage of the GOAL. The plan's
// task completion is computable and honest; "how much of the pentest objective is done" is
// not recorded anywhere, so it is shown as NOT ASSESSED rather than invented.

import Link from "next/link";
import { useMemo, useState } from "react";
import { api, type RunDetail } from "@/lib/api";
import { useResource } from "@/lib/hooks";
import { Badge, Panel, ProgressBar } from "./ui";
import { Empty, InlineNote } from "./states";
import { fmtDuration, fmtUSD, percentOf, truncate } from "@/lib/format";
import { TASK_STATUS } from "@/lib/vocab";

// A module-level constant for the empty case: `?? []` inside a memo creates a new array
// on every render, which invalidates the memo that depends on it.
const EMPTY_REPORTS: NonNullable<RunDetail["worker_reports"]> = [];

// SituationPanel is the planner's SITUATIONAL AWARENESS: what it has established, what is
// still open, and what it concluded last.
//
// It is the first thing in the middle column on purpose. Before this panel existed, the only
// way to see what the planner understood was to filter the raw execution trace for
// planner.decision events — which is reading the journal, not reading a situation report.
//
// Every number comes from a durable row (exploration_nodes, goals, run_events), never from a
// model's prose, so it cannot flatter the run.
function SituationPanel({ runID }: { runID: string }) {
  const sit = useResource((signal) => api.situation(runID, { signal }), [runID]);

  if (!sit.data) {
    return (
      <Panel title="态势感知" flush testid="planner-situation">
        <div className="panel-body">
          <Empty label="正在读取态势…" hint="数据来自探索图、目标行与规划器决策记录。" />
        </div>
      </Panel>
    );
  }

  const s = sit.data;
  const openGoals = s.goals.filter((g) => g.status !== "VERIFIED").length;

  return (
    <Panel title="态势感知" flush testid="planner-situation">
      <div className="panel-body space-y-2">
        <div className="grid grid-cols-2 gap-2 md:grid-cols-4">
          <Stat label="已确认事实" value={String(s.facts.length)} />
          <Stat label="已确认漏洞" value={String(s.findings.length)} />
          <Stat label="未验证目标" value={`${openGoals}/${s.goals.length}`} tone={openGoals > 0 ? "warn" : "ok"} />
          <Stat label="未测试资产" value={String(s.untested_assets)} tone={s.untested_assets > 0 ? "warn" : "ok"} />
        </div>

        {s.last_decision && (
          <div className="panel-flat px-2.5 py-2">
            <div className="t-label" style={{ fontSize: 10 }}>最近一次判断</div>
            <p className="mt-0.5 text-xs" style={{ color: "var(--text-secondary)" }}>
              {truncate(s.last_decision, 400)}
            </p>
          </div>
        )}

        {s.goals.length > 0 && (
          <div>
            <div className="t-label">目标</div>
            <div className="mt-1 space-y-1">
              {s.goals.map((g) => (
                <div key={g.seq} className="flex items-center gap-2 text-[11px]">
                  <Badge tone={g.status === "VERIFIED" ? "ok" : g.status === "FAILED" ? "err" : "warn"} dot>
                    {g.status}
                  </Badge>
                  <span className="mono muted">#{g.seq}</span>
                  <span style={{ color: "var(--text-secondary)" }}>{g.key}</span>
                  {g.required && <span className="muted">(必需)</span>}
                </div>
              ))}
            </div>
          </div>
        )}

        {s.facts.length > 0 && (
          <div>
            <div className="t-label">已确认事实（最新 {Math.min(s.facts.length, 5)} 条）</div>
            <ul className="mt-1 space-y-1 text-[11px]">
              {s.facts.slice(0, 5).map((f) => (
                <li key={f.seq} className="flex items-start gap-1.5">
                  <span className="mono muted shrink-0">#{f.seq}</span>
                  <span style={{ color: "var(--text-secondary)" }}>{truncate(f.label, 160)}</span>
                </li>
              ))}
            </ul>
          </div>
        )}

        {s.findings.length > 0 && (
          <div>
            <div className="t-label">已确认漏洞</div>
            <ul className="mt-1 space-y-1 text-[11px]">
              {s.findings.slice(0, 5).map((f) => (
                <li key={f.seq} className="flex items-start gap-1.5">
                  <span className="mono muted shrink-0">#{f.seq}</span>
                  <span style={{ color: "var(--text-secondary)" }}>{truncate(f.label, 160)}</span>
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>
    </Panel>
  );
}

function Stat({ label, value, tone }: { label: string; value: string; tone?: "ok" | "warn" }) {
  return (
    <div className="panel-flat px-2 py-1.5 text-center">
      <div
        className="mono"
        style={{
          fontSize: 15,
          fontWeight: 600,
          color: tone === "warn" ? "var(--warn)" : tone === "ok" ? "var(--ok)" : undefined,
        }}
      >
        {value}
      </div>
      <div className="t-label" style={{ fontSize: 10 }}>{label}</div>
    </div>
  );
}

export function PlannerView({ detail }: { detail: RunDetail }) {
  const tasks = detail.tasks;
  const reviews = detail.planner_reviews ?? [];
  const reports = useMemo(() => detail.worker_reports ?? EMPTY_REPORTS, [detail.worker_reports]);

  const finished = tasks.filter((t) => t.status === "SUCCEEDED" || t.status === "FAILED").length;

  return (
    <div className="space-y-2" data-testid="planner-view">
      {/* Situational awareness comes FIRST: it is what the planner currently understands. */}
      <SituationPanel runID={detail.run.id} />

      {/* Plan */}
      <Panel flush title="任务计划" testid="planner-plan">
        {tasks.length === 0 ? (
          <Empty label="规划器尚未产出任务。" hint="计划在 MainAgent 确认意图之后生成。" />
        ) : (
          <>
            <div className="px-3 py-2" style={{ borderBottom: "1px solid var(--border)" }}>
              <div className="flex items-center justify-between text-[11px]">
                <span className="muted">任务完成（按任务状态）</span>
                <span className="mono">
                  {finished}/{tasks.length}
                </span>
              </div>
              <ProgressBar percent={percentOf(finished, tasks.length)} height={4} />
              <InlineNote>
                这是**任务**完成度，不是**渗透目标**完成度。后者没有持久化数据，见右侧 Run Context（NOT ASSESSED）。
              </InlineNote>
            </div>
            <table className="table" data-testid="planner-tasks">
              <thead>
                <tr>
                  <th>子任务</th>
                  <th style={{ width: 84 }}>状态</th>
                  <th style={{ width: 56 }}>尝试</th>
                  <th style={{ width: 132 }}>分配额度</th>
                  <th style={{ width: 96 }}>依赖</th>
                </tr>
              </thead>
              <tbody>
                {tasks.map((t) => {
                  const intent = detail.intents.find((i) => i.id === t.intent_id);
                  return (
                    <tr key={t.id}>
                      <td>
                        <div className="mono text-[11.5px]">{t.key}</div>
                        {intent?.goal && <div className="muted text-[10.5px]">{truncate(intent.goal, 80)}</div>}
                      </td>
                      <td>
                        <Badge tone={TASK_STATUS[t.status]?.tone ?? "neutral"} dot>
                          {TASK_STATUS[t.status]?.label ?? t.status}
                        </Badge>
                      </td>
                      <td className="mono muted">
                        {t.attempts}/{t.max_attempts}
                      </td>
                      <td className="muted text-[10.5px]">
                        {t.budget
                          ? `${t.budget.allocated_requests || "∞"} 请求 · ${fmtUSD(t.budget.allocated_cost_usd)}`
                          : "未分配"}
                      </td>
                      <td className="muted text-[10.5px]">
                        {intent?.depends_on && intent.depends_on.length > 0 ? intent.depends_on.join(", ") : "—"}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </>
        )}
      </Panel>

      {/* Budget allocation */}
      <Panel flush title="预算分配（Planner → Worker）" testid="planner-budget">
        {tasks.filter((t) => t.budget).length === 0 ? (
          <Empty label="尚无 Worker 额度记录。" hint="额度在 Worker 启动时预留并写入 worker.budget 事件。" />
        ) : (
          <ul>
            {tasks
              .filter((t) => t.budget)
              .map((t) => {
                const b = t.budget!;
                return (
                  <li key={t.id} className="divide-row px-3 py-2">
                    <div className="flex items-center gap-1.5">
                      <span className="mono text-[11px]">{t.key}</span>
                      {b.stopped_by && <Badge tone="warn">停止于 {b.stopped_by}</Badge>}
                      <span className="muted ml-auto text-[10px]">{fmtDuration(b.elapsed_seconds)}</span>
                    </div>
                    <dl className="kv mt-1" style={{ fontSize: 11 }}>
                      <dt>请求</dt>
                      <dd className="mono">
                        {b.used_requests}/{b.allocated_requests || "不限"}
                      </dd>
                      <dt>LLM 费用</dt>
                      <dd className="mono">
                        {fmtUSD(b.used_cost_usd)}/{b.allocated_cost_usd > 0 ? fmtUSD(b.allocated_cost_usd) : "不限"}
                      </dd>
                      <dt>工具调用</dt>
                      <dd className="mono">
                        {b.used_tool_calls}/{b.allocated_tool_calls || "不限"}
                      </dd>
                      <dt>最大时长</dt>
                      <dd className="mono">
                        {b.allocated_seconds > 0 ? `${fmtDuration(b.allocated_seconds)}（剩 ${fmtDuration(Math.max(0, b.remaining_seconds))}）` : "不限"}
                      </dd>
                    </dl>
                  </li>
                );
              })}
          </ul>
        )}
        <InlineNote>
          Worker 额度互相独立：一个 Worker 的剩余额度**不会**变成另一个 Worker 的。Run 总预算见右侧 Run Context。
        </InlineNote>
      </Panel>

      {/* Periodic checks */}
      <Panel flush title={`进度检查（${reviews.length}）`} testid="planner-checks">
        {reviews.length === 0 ? (
          <Empty
            label="暂无规划器检查记录。"
            hint="每轮 Worker 结束后，规划器读取真实状态再决策；记录来自 planner.decision 事件。"
          />
        ) : (
          <ul>
            {reviews.map((r, i) => (
              <li key={i} className="divide-row px-3 py-2">
                <div className="flex items-center gap-1.5">
                  <span className="mono muted text-[10.5px]">第 {r.round} 轮</span>
                  <Badge tone={r.action === "done" ? "ok" : r.action === "add" ? "accent" : "neutral"}>
                    {r.action}
                  </Badge>
                </div>
                {r.assessment && <div className="mt-0.5 text-[11px]">{r.assessment}</div>}
                {r.reason && <div className="muted text-[10.5px]">机制原因：{r.reason}</div>}
              </li>
            ))}
          </ul>
        )}
      </Panel>

      {/* Worker reports */}
      <Panel flush title={`Worker 汇报（${reports.length}）`} testid="planner-reports">
        {reports.length === 0 ? (
          <Empty label="暂无 Worker 汇报。" hint="Worker 结束（成功、失败或阻塞）时向规划器提交结构化报告。" />
        ) : (
          <ul>
            {reports.map((r, i) => (
              <ReportItem key={`${r.task_id}-${i}`} report={r} />
            ))}
          </ul>
        )}
      </Panel>
    </div>
  );
}

function ReportItem({ report }: { report: RunDetail["worker_reports"] extends (infer T)[] | undefined ? T : never }) {
  const [open, setOpen] = useState(false);
  if (!report) return null;
  const items = report.completed?.length ?? 0;
  const obs = report.observations?.length ?? 0;
  return (
    <li className="divide-row px-3 py-2">
      <div
        className="flex cursor-pointer flex-wrap items-center gap-1.5 text-[11.5px]"
        onClick={() => setOpen((v) => !v)}
        role="button"
        aria-expanded={open}
        tabIndex={0}
        onKeyDown={(e) => {
          if (e.key === "Enter" || e.key === " ") setOpen((v) => !v);
        }}
      >
        <span className="muted text-[10]">{open ? "▾" : "▸"}</span>
        <span className="mono">{report.key}</span>
        <Badge tone={report.status === "FAILED" ? "err" : "ok"}>{report.status}</Badge>
        <span className="muted text-[10.5px]">
          {items} 项完成 · {obs} 条观测 · {report.tool_calls} 工具
        </span>
        {report.suggests_follow_up && <Badge tone="info">建议后续</Badge>}
      </div>

      {open && (
        <div className="mt-1 space-y-1 pl-4 text-[11px]">
          <ReportList label="已完成" items={report.completed} />
          <ReportList label="观测" items={report.observations} />
          <ReportList label="未完成" items={report.unfinished} tone="warn" />
          {report.stop_reason && <div style={{ color: "var(--err)" }}>停止原因：{report.stop_reason}</div>}
          {report.stopped_by && <div className="muted">停止于：{report.stopped_by}</div>}
          {report.follow_up_hint && <div className="muted">后续建议：{report.follow_up_hint}</div>}
          <div className="muted flex flex-wrap gap-2">
            <span>请求 {report.requests}</span>
            <span>{fmtUSD(report.cost_usd)}</span>
            <span>{fmtDuration(report.elapsed_seconds)}</span>
          </div>
          {report.evidence_ids && report.evidence_ids.length > 0 && (
            <div>
              证据：
              {report.evidence_ids.map((id) => (
                <Link key={id} href={`/evidence/detail/?id=${encodeURIComponent(id)}`} className="link mono mr-1">
                  {id}
                </Link>
              ))}
            </div>
          )}
          {report.finding_ids && report.finding_ids.length > 0 && <div>发现：{report.finding_ids.join(", ")}</div>}
        </div>
      )}
    </li>
  );
}

function ReportList({ label, items, tone }: { label: string; items?: string[]; tone?: "warn" }) {
  if (!items || items.length === 0) return null;
  return (
    <div>
      <span className="muted">{label}：</span>
      <ul style={{ listStyle: "disc", paddingLeft: 14 }}>
        {items.map((it, i) => (
          <li key={i} style={{ color: tone === "warn" ? "var(--warn)" : "var(--text-secondary)" }}>
            {it}
          </li>
        ))}
      </ul>
    </div>
  );
}