"use client";
// WorkspaceSection renders the six non-agent panels of a session.
//
// Each one reads the SAME records the global pages read, scoped to this run. Nothing is
// computed that the journal does not support: 复测 shows no pass rate and 报告 has no
// executive summary, because the platform does not have either.

import Link from "next/link";
import type { Event, Evidence, Finding, RunDetail } from "@/lib/api";
import { fmtWhen, truncate, fmtUSD } from "@/lib/format";
import { Badge, Panel } from "@/components/ui";
import { ConfidenceBadge, Empty, InlineNote, SeverityBadge, StatusBadge } from "@/components/states";
import { Icon } from "@/components/Icon";
import { Proofs } from "./Proofs";
import type { WorkspaceView } from "./WorkspaceNav";

export function WorkspaceSection({
  view,
  detail,
  findings,
  evidence,
  events,
}: {
  view: Extract<WorkspaceView, { kind: "section" }>;
  detail: RunDetail;
  findings: Finding[];
  evidence: Evidence[];
  events: Event[];
}) {
  switch (view.section) {
    case "overview":
      return <Overview detail={detail} findings={findings} evidence={evidence} />;
    case "proofs":
      return <Proofs runID={detail.run.id} />;
    case "findings":
      return <Findings findings={findings} />;
    case "retest":
      return <Retest findings={findings} />;
    case "surface":
      return <Surface events={events} />;
    case "approvals":
      return <Approvals events={events} />;
    case "report":
      return <Report detail={detail} findings={findings} evidence={evidence} />;
    default:
      return null;
  }
}

function Overview({ detail, findings, evidence }: { detail: RunDetail; findings: Finding[]; evidence: Evidence[] }) {
  const r = detail.run;
  return (
    <div className="space-y-2">
      <Panel title="会话" flush>
        <div className="panel-body">
          <dl className="kv">
            <dt>目标</dt>
            <dd>{truncate(r.goal, 200)}</dd>
            <dt>状态</dt>
            <dd><StatusBadge status={r.status} /></dd>
            <dt>规模</dt>
            <dd className="mono">
              {r.round_count} 轮 · {r.tool_call_count} 工具
            </dd>
            <dt>产出</dt>
            <dd className="mono">{findings.length} 漏洞 · {evidence.length} 证据</dd>
            <dt>预算</dt>
            <dd className="mono">
              {detail.budget?.unlimited
                ? `不限 · 已用 $${(detail.budget?.spent_usd ?? 0).toFixed(4)}`
                : `$${(detail.budget?.spent_usd ?? 0).toFixed(4)} / $${(detail.budget?.ceiling_usd ?? 0).toFixed(2)}`}
            </dd>
          </dl>
        </div>
      </Panel>
      {detail.intent && (
        <Panel title="确认的意图" flush>
          <div className="panel-body space-y-1 text-[11px]">
            {detail.intent.goals?.length ? (
              <>
                <div className="t-label">目标</div>
                {detail.intent.goals.map((g, i) => (
                  <div key={i} style={{ color: "var(--text-secondary)" }}>· {g}</div>
                ))}
              </>
            ) : null}
            {detail.intent.targets?.length ? (
              <>
                <div className="t-label mt-1.5">目标资产</div>
                {detail.intent.targets.map((t, i) => (
                  <div key={i} className="mono" style={{ color: "var(--text-secondary)" }}>{t}</div>
                ))}
              </>
            ) : null}
          </div>
        </Panel>
      )}
    </div>
  );
}

function Findings({ findings }: { findings: Finding[] }) {
  if (findings.length === 0) {
    return <Empty label="本会话没有产出漏洞。" hint="漏洞在 Agent 的流里产生，并记录为 finding。" />;
  }
  return (
    <Panel flush title={`发现（${findings.length}）`}>
      <div className="divide-y" style={{ borderColor: "var(--border)" }}>
        {findings.map((f) => (
          <div key={f.id} className="panel-body space-y-1">
            <div className="flex items-start gap-2">
              <Icon name="report" size={12} className="mt-0.5 text-[var(--accent)]" />
              <Link href={`/findings/detail/?id=${encodeURIComponent(f.id)}`} className="link text-xs font-medium">
                {f.title}
              </Link>
              <SeverityBadge severity={f.severity} />
              <ConfidenceBadge confidence={f.confidence} />
            </div>
            {f.detail && (
              <p className="text-[11px]" style={{ color: "var(--text-secondary)" }}>{truncate(f.detail, 240)}</p>
            )}
            <div className="mono muted text-[10px]">{f.id} · {fmtWhen(f.created_at)}</div>
          </div>
        ))}
      </div>
    </Panel>
  );
}

function Retest({ findings }: { findings: Finding[] }) {
  const candidates = findings.filter((f) => f.confidence !== "hypothesis");
  return (
    <div className="space-y-2">
      <InlineNote tone="info">
        平台不计算「复测通过率」：那需要一个平台没有的判定规则。这里列出可复测的条目与它们的原始证据，
        复测结果记录在会话里。
      </InlineNote>
      {candidates.length === 0 ? (
        <Empty label="没有可复测的漏洞。" hint="带证据的漏洞才会出现在这里。" />
      ) : (
        <Panel flush title={`可复测（${candidates.length}）`}>
          <table className="table">
            <thead>
              <tr>
                <th>漏洞</th>
                <th style={{ width: 80 }}>级别</th>
                <th style={{ width: 80 }}>置信度</th>
                <th style={{ width: 130 }}>首次记录</th>
              </tr>
            </thead>
            <tbody>
              {candidates.map((f) => (
                <tr key={f.id}>
                  <td>
                    <Link href={`/findings/detail/?id=${encodeURIComponent(f.id)}`} className="link text-[11px]">
                      {truncate(f.title, 70)}
                    </Link>
                  </td>
                  <td><SeverityBadge severity={f.severity} /></td>
                  <td><ConfidenceBadge confidence={f.confidence} /></td>
                  <td className="muted text-[11px]">{fmtWhen(f.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Panel>
      )}
    </div>
  );
}

function Surface({ events }: { events: Event[] }) {
  // Assets are read from the run's own tool calls: a URL that was probed is an asset this
  // session touched. Nothing is inferred beyond what the journal recorded.
  const urls = new Map<string, number>();
  for (const e of events) {
    if (e.kind !== "tool.call") continue;
    const p = e.payload as Record<string, unknown> | undefined;
    const args = String(p?.args_redacted ?? "");
    for (const m of args.matchAll(/https?:\/\/[^\s"'\\]+/g)) {
      urls.set(m[0], (urls.get(m[0]) ?? 0) + 1);
    }
  }
  const rows = [...urls.entries()].sort((a, b) => b[1] - a[1]);
  if (rows.length === 0) {
    return <Empty label="还没有探测过的地址。" hint="Agent 每次发起请求，地址会出现在这里。" />;
  }
  return (
    <Panel flush title={`攻击面（${rows.length} 个地址）`}>
      <div className="divide-y" style={{ borderColor: "var(--border)" }}>
        {rows.slice(0, 100).map(([u, n]) => (
          <div key={u} className="flex items-center gap-2 px-3 py-1.5">
            <Icon name="surface" size={11} className="text-[var(--accent)]" />
            <span className="mono truncate text-[11px]" style={{ color: "var(--text-secondary)" }}>{u}</span>
            <Badge tone="neutral">{n} 次</Badge>
          </div>
        ))}
      </div>
    </Panel>
  );
}

function Approvals({ events }: { events: Event[] }) {
  const denied = events.filter((e) => {
    if (e.kind !== "tool.call") return false;
    const p = e.payload as Record<string, unknown> | undefined;
    const d = String(p?.decision ?? "");
    return d === "DENY" || d === "OUT_OF_SCOPE" || d === "REQUIRE_APPROVAL";
  });
  if (denied.length === 0) {
    return <Empty label="没有被拦截的调用。" hint="平台拒绝或要求审批的调用会出现在这里。" />;
  }
  return (
    <Panel flush title={`拦截与审批（${denied.length}）`}>
      <div className="divide-y" style={{ borderColor: "var(--border)" }}>
        {denied.slice(0, 100).map((e) => {
          const p = e.payload as Record<string, unknown> | undefined;
          return (
            <div key={e.seq} className="panel-body space-y-0.5">
              <div className="flex items-center gap-2 text-[11px]">
                <Badge tone="err">{String(p?.decision ?? "")}</Badge>
                <span className="mono">{String(p?.tool ?? "")}</span>
                <span className="muted ml-auto">{fmtWhen(e.created_at)}</span>
              </div>
              <div className="mono text-[10px]" style={{ color: "var(--text-tertiary)" }}>
                {truncate(String(p?.reason ?? ""), 160)}
              </div>
            </div>
          );
        })}
      </div>
    </Panel>
  );
}

function Report({ detail, findings, evidence }: { detail: RunDetail; findings: Finding[]; evidence: Evidence[] }) {
  const order = ["critical", "high", "medium", "low", "info"];
  const grouped = order
    .map((s) => ({ severity: s, items: findings.filter((f) => (f.severity || "info") === s) }))
    .filter((g) => g.items.length > 0);

  return (
    <div className="space-y-2">
      <Panel title="会话" flush>
        <div className="panel-body">
          <dl className="kv">
            <dt>目标</dt>
            <dd>{truncate(detail.run.goal, 160)}</dd>
            <dt>状态</dt>
            <dd><StatusBadge status={detail.run.status} /></dd>
            <dt>规模</dt>
            <dd className="mono">
              {detail.run.round_count} 轮 · {detail.run.tool_call_count} 工具 · {findings.length} 漏洞 · {evidence.length} 证据
            </dd>
          </dl>
        </div>
      </Panel>

      {grouped.length === 0 ? (
        <Empty
          label="该会话没有产出漏洞。"
          hint="没有漏洞记录时不生成报告正文——空的报告会被误读成「没有风险」。"
        />
      ) : (
        grouped.map((g) => (
          <Panel key={g.severity} title={`${g.severity.toUpperCase()}（${g.items.length}）`} flush>
            <div className="divide-y" style={{ borderColor: "var(--border)" }}>
              {g.items.map((f) => (
                <div key={f.id} className="panel-body space-y-1">
                  <div className="flex items-start gap-2">
                    <Icon name="report" size={12} className="mt-0.5 text-[var(--accent)]" />
                    <Link href={`/findings/detail/?id=${encodeURIComponent(f.id)}`} className="link text-xs font-medium">
                      {f.title}
                    </Link>
                    <ConfidenceBadge confidence={f.confidence} />
                  </div>
                  {f.detail && (
                    <p className="text-[11px]" style={{ color: "var(--text-secondary)" }}>{truncate(f.detail, 240)}</p>
                  )}
                  <div className="mono muted text-[10px]">{f.id} · {fmtWhen(f.created_at)}</div>
                </div>
              ))}
            </div>
          </Panel>
        ))
      )}
    </div>
  );
}
