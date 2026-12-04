"use client";
// Run Context: the right panel.
//
// ## Four things this panel refuses to invent
//
//  1. SCOPE. The API exposes no scope endpoint and the project's own handoff states that the
//     authorised host list is deliberately NOT sent to the browser. The panel therefore
//     shows the project's `scope_note` (a text field the operator wrote) and says plainly
//     that the authoritative scope lives on the server.
//  2. TOKEN COUNTS. Input/output tokens exist only inside the runtime's in-memory
//     `llm.Usage`; no producer persists them per run. They are shown as NOT RECORDED rather
//     than estimated from text length.
//  3. OBJECTIVE COMPLETION. Nothing records "how much of the pentest objective is done".
//     Showing 100% because the run COMPLETED is the exact conflation the brief forbids.
//  4. VERIFICATION. A finding's confidence is stored; whether an objective was *met* is not.
//
// Every number that IS shown names the field it came from.

import Link from "next/link";
import { useState } from "react";
import type { Finding, RunDetail } from "@/lib/api";
import { Badge, Panel, ProgressBar } from "./ui";
import { InlineNote } from "./states";
import { fmtDuration, fmtUSD, budgetCeiling, present } from "@/lib/format";
import { SeverityBadge } from "./states";
import { TASK_STATUS } from "@/lib/vocab";

export type StatsWindow = "complete" | "truncated";

export type RunStats = {
  toolTotal: number;
  toolAllowed: number;
  toolDenied: number;
  toolExecuted: number;
  toolSucceeded: number;
  toolFailed: number;
  costUSD: number;
};

/**
 * RunContext renders the run's context blocks.
 *
 * It used to be the right-hand panel; it is now the body of the workspace's 总览 section. The
 * sections are unchanged — task, scope, budget, artifacts, stats — because each one answers a
 * question the operator asks while reading a run, and moving them out of a 300px column only
 * makes them wider, not different.
 */
export function RunContext({
  detail,
  stats,
  findings,
  evidenceCount,
  elapsedMs,
  statsWindow,
}: {
  detail: RunDetail;
  stats: RunStats;
  statsWindow: StatsWindow;
  findings: Finding[];
  evidenceCount: number;
  elapsedMs?: number;
}) {
  const [open, setOpen] = useState<Record<string, boolean>>({
    task: true,
    scope: true,
    budget: true,
    artifacts: true,
    stats: true,
  });

  const toggle = (k: string) => setOpen((s) => ({ ...s, [k]: !s[k] }));
  const run = detail.run;

  return (
    <div className="space-y-1.5" data-testid="run-context">
      <Section id="task" title="任务信息" open={open.task} onToggle={toggle}>
        <dl className="kv">
          <dt>任务</dt>
          <dd>{run.goal}</dd>
          <dt>阶段</dt>
          <dd>{TASK_STATUS[run.status]?.label ?? run.status}</dd>
          <dt>创建</dt>
          <dd className="mono">{new Date(run.created_at).toLocaleString("zh-CN")}</dd>
          <dt>执行时长</dt>
          <dd className="mono">{elapsedMs === undefined ? "未知" : fmtDuration(elapsedMs / 1000)}</dd>
        </dl>
      </Section>

      <Section id="scope" title="Scope（授权范围）" open={open.scope} onToggle={toggle}>
        <div className="space-y-1">
          {run.scope ? (
            <dl className="kv" data-testid="run-origin">
              <dt>授权目标</dt>
              <dd className="mono break-all">{run.target || "—"}</dd>
              <dt>授权 Origin</dt>
              <dd className="mono">
                {run.scope.scheme}://{run.scope.host}:{run.scope.port}
              </dd>
              <dt>匹配规则</dt>
              <dd>仅此 Origin（scheme + host + port 精确匹配）；不同端口、主机或协议一律拒绝</dd>
            </dl>
          ) : (
            <div
              className="rounded px-2 py-1.5 text-[10.5px]"
              style={{ background: "var(--warn-dim)", color: "var(--warn)" }}
              data-testid="scope-gap"
            >
              该 Run 未指定授权目标（旧版运行）。授权由服务端部署级 Scope 决定。
            </div>
          )}
          <dl className="kv">
            <dt>项目</dt>
            <dd>{present(run.project_id)}</dd>
          </dl>
        </div>
      </Section>

      <Section id="budget" title="Budget" open={open.budget} onToggle={toggle}>
        <div className="space-y-1.5">
          <div className="flex items-baseline justify-between text-[11px]">
            <span className="muted">Run 上限</span>
            <span className="mono">{budgetCeiling(detail.budget.ceiling_usd, detail.budget.unlimited)}</span>
          </div>
          <div className="flex items-baseline justify-between text-[11px]">
            <span className="muted">已用费用</span>
            <span className="mono" style={{ color: detail.budget.spent_usd > 0 ? "var(--warn)" : undefined }}>
              {fmtUSD(detail.budget.spent_usd)}
            </span>
          </div>
          <div className="flex items-baseline justify-between text-[11px]">
            <span className="muted">剩余</span>
            <span className="mono">{detail.budget.unlimited ? "—" : fmtUSD(detail.budget.remaining_usd)}</span>
          </div>
          {!detail.budget.unlimited && (
            <ProgressBar
              percent={Math.min(100, Math.round((detail.budget.spent_usd / Math.max(0.0001, detail.budget.ceiling_usd)) * 100))}
              tone={detail.budget.spent_usd > detail.budget.ceiling_usd * 0.9 ? "err" : "accent"}
            />
          )}
          <InlineNote>
            额度由规划器按任务分配，全部在 Go 中强制。Worker 明细见 Planner 视图。
          </InlineNote>
        </div>
      </Section>

      <Section id="artifacts" title="发现与证据" open={open.artifacts} onToggle={toggle}>
        <div className="space-y-1.5">
          <div className="flex items-center justify-between text-[11px]">
            <span className="muted">Evidence 数量</span>
            <span className="mono">{evidenceCount}</span>
          </div>
          <div className="flex items-center justify-between text-[11px]">
            <span className="muted">Finding 数量</span>
            <span className="mono">{findings.length}</span>
          </div>
          {findings.length > 0 && (
            <ul className="space-y-0.5">
              {findings.map((f) => (
                <li key={f.id} className="flex items-center gap-1.5">
                  <SeverityBadge severity={f.severity} />
                  <Link
                    href={`/findings/detail/?id=${encodeURIComponent(f.id)}&run=${encodeURIComponent(run.id)}`}
                    className="link min-w-0 flex-1 truncate text-[10.5px]"
                  >
                    {f.title}
                  </Link>
                </li>
              ))}
            </ul>
          )}
          <div className="mt-1 space-y-0.5 text-[10.5px]" style={{ color: "var(--muted)" }}>
            <div data-testid="objective-completion">
              <Badge tone="warn">NOT ASSESSED</Badge> 目标完成情况：后端没有记录该指标
            </div>
            <div>
              执行状态与目标完成度是两件事：Run COMPLETED **不代表**已发现漏洞或目标达成。
            </div>
          </div>
        </div>
      </Section>

      <Section id="stats" title="Run 统计" open={open.stats} onToggle={toggle}>
        <dl className="kv" data-testid="run-stats">
          <dt>模型轮次</dt>
          <dd className="mono">
            {run.round_count} <span className="muted text-[10px]">（round_count：每角色一轮计一次）</span>
          </dd>
          <dt>工具调用</dt>
          <dd className="mono">
            {run.tool_call_count} <span className="muted text-[10px]">（tool_call_count：含被拒绝的调用）</span>
          </dd>
          <dt>工具 ALLOW</dt>
          <dd className="mono">{stats.toolAllowed}</dd>
          <dt>工具 DENY</dt>
          <dd className="mono" style={{ color: stats.toolDenied > 0 ? "var(--err)" : undefined }}>
            {stats.toolDenied}
          </dd>
          <dt>已执行</dt>
          <dd className="mono">{stats.toolExecuted}</dd>
          <dt>有结果</dt>
          <dd className="mono">{stats.toolSucceeded}</dd>
          <dt>执行失败</dt>
          <dd className="mono" style={{ color: stats.toolFailed > 0 ? "var(--err)" : undefined }}>
            {stats.toolFailed}
          </dd>
          <dt>Worker</dt>
          <dd className="mono">{detail.tasks.length}</dd>
          <dt>输入 Tokens</dt>
          <dd>
            <Badge tone="neutral">未记录</Badge>
          </dd>
          <dt>输出 Tokens</dt>
          <dd>
            <Badge tone="neutral">未记录</Badge>
          </dd>
        </dl>

        {/* The window these counts cover. An unlabelled partial tally beside an
            authoritative counter is how a dashboard starts lying. */}
        <div className="mt-1" data-testid="stats-window">
          {statsWindow === "complete" ? (
            <Badge tone="ok">统计覆盖该 Run 的全部事件</Badge>
          ) : (
            <Badge tone="warn">统计已截断：仅覆盖最近的事件窗口</Badge>
          )}
        </div>
        <div className="mt-1.5 space-y-1 text-[10.5px]" style={{ color: "var(--muted)" }}>
          <div>
            <Badge tone="info">统计口径</Badge>
            <span className="ml-1">
              <span className="mono">round_count</span> 是**模型轮次**，不是 LLM 请求次数；
              <span className="mono">tool_call_count</span> 含未执行/被拒调用。
            </span>
          </div>
          <div>
            Token 计数只在运行时内存的 <span className="mono">llm.Usage</span> 中，没有逐 Run 持久化，
            所以这里显示「未记录」，不按文本长度估算。
          </div>
        </div>
      </Section>

      {/* Task board summary */}
      <Panel flush testid="run-taskboard">
        <div className="flex flex-wrap gap-1 p-2">
          {Object.entries(detail.task_stats).map(([k, v]) =>
            v > 0 ? (
              <span key={k} className="badge">
                {TASK_STATUS[k.toUpperCase()]?.label ?? k}: {v}
              </span>
            ) : null,
          )}
          {Object.values(detail.task_stats).every((v) => v === 0) && (
            <span className="muted text-[10.5px]">任务板为空</span>
          )}
        </div>
      </Panel>
    </div>
  );
}

function Section({
  title,
  open,
  onToggle,
  children,
}: {
  id: string;
  title: string;
  open: boolean;
  onToggle: (k: string) => void;
  children: React.ReactNode;
}) {
  const id = title;
  return (
    <div className="panel-flat">
      <button
        className="flex w-full items-center gap-1.5 px-2 py-1.5"
        onClick={() => onToggle(id)}
        aria-expanded={open}
      >
        <span className="muted text-[10px]">{open ? "▾" : "▸"}</span>
        <span className="t-label">{title}</span>
      </button>
      {open && <div className="px-2 pb-2 pt-0.5">{children}</div>}
    </div>
  );
}