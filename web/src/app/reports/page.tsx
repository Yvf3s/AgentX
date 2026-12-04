"use client";
// Reports: the deliverable, assembled from records.
//
// A report is not a narrative a model writes. It is the findings, their severity, the evidence
// that supports each one, and the run it came from — the same rows the rest of the cockpit
// reads, arranged for reading rather than for operating.
//
// What is NOT here: an executive summary. The platform does not have one, and generating prose
// would put a model's wording between the operator and the records.

import Link from "next/link";
import { useMemo, useState } from "react";
import { api, type Finding, type Run } from "@/lib/api";
import { useResource } from "@/lib/hooks";
import { fmtWhen, truncate } from "@/lib/format";
import { Badge, Panel } from "@/components/ui";
import { ConfidenceBadge, Empty, InlineNote, Loading, SeverityBadge } from "@/components/states";
import { Icon } from "@/components/Icon";
import { useTopbar } from "@/components/Topbar";

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];

export default function ReportsPage() {
  const runs = useResource((signal) => api.listRuns({ limit: 100 }, { signal }), []);
  const [selected, setSelected] = useState<string>("");

  const finished = useMemo(
    () => (runs.data?.items ?? []).filter((r) => r.status === "COMPLETED" || r.status === "PARTIAL"),
    [runs.data],
  );
  const active = selected || finished[0]?.id || "";

  const detail = useResource(async (signal) => {
    if (!active) return null;
    const [run, findings, evidence] = await Promise.all([
      api.getRun(active, { signal }),
      api.findings(active, { signal }),
      api.evidence(active, { signal }),
    ]);
    return { run: run.run, findings: findings.items, evidence: evidence.items };
  }, [active]);

  useTopbar({ onRefresh: () => { runs.reload(); detail.reload(); }, refreshing: detail.loading });

  const grouped = useMemo(() => {
    const items = detail.data?.findings ?? [];
    const m = new Map<string, Finding[]>();
    for (const f of items) {
      const k = f.severity || "info";
      if (!m.has(k)) m.set(k, []);
      m.get(k)!.push(f);
    }
    return SEVERITY_ORDER.filter((s) => m.has(s)).map((s) => ({ severity: s, items: m.get(s)! }));
  }, [detail.data]);

  return (
    <div className="space-y-4" data-testid="reports">
      <div className="flex items-end justify-between gap-3">
        <div>
          <h1 className="t-page">报告</h1>
          <p className="t-small mt-0.5">
            按会话汇总的交付物：漏洞、级别、证据。全部读自记录，没有模型撰写的摘要。
          </p>
        </div>
        <select
          className="select"
          value={active}
          onChange={(e) => setSelected(e.target.value)}
          data-testid="report-run-select"
        >
          {finished.length === 0 && <option value="">（没有已结束的会话）</option>}
          {finished.map((r) => (
            <option key={r.id} value={r.id}>
              {truncate(r.goal, 60)} · {r.status}
            </option>
          ))}
        </select>
      </div>

      {!active ? (
        <Empty label="还没有可出报告的会话。" hint="一次运行结束后，这里会显示它的产出。" />
      ) : detail.error ? (
        <InlineNote tone="warn">无法读取：{String(detail.error)}</InlineNote>
      ) : !detail.data ? (
        <Loading rows={5} />
      ) : (
        <>
          <Panel title="会话" flush testid="report-run">
            <div className="panel-body">
              <dl className="kv">
                <dt>目标</dt>
                <dd>{truncate(detail.data.run.goal, 160)}</dd>
                <dt>会话</dt>
                <dd>
                  <Link href={`/tasks/detail/?id=${encodeURIComponent(active)}`} className="link mono">
                    {active}
                  </Link>
                </dd>
                <dt>状态</dt>
                <dd><Badge tone={detail.data.run.status === "COMPLETED" ? "ok" : "warn"}>{detail.data.run.status}</Badge></dd>
                <dt>规模</dt>
                <dd className="mono">
                  {detail.data.run.round_count} 轮 · {detail.data.run.tool_call_count} 工具 ·{" "}
                  {detail.data.findings.length} 漏洞 · {detail.data.evidence.length} 证据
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
              <Panel key={g.severity} title={`${g.severity.toUpperCase()}（${g.items.length}）`} flush testid={`report-${g.severity}`}>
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
                        <p className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                          {truncate(f.detail, 240)}
                        </p>
                      )}
                      <div className="mono muted text-[10px]">{f.id} · {fmtWhen(f.created_at)}</div>
                    </div>
                  ))}
                </div>
              </Panel>
            ))
          )}
        </>
      )}
    </div>
  );
}
