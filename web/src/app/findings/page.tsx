"use client";
// Findings centre.
//
// ## The vocabulary is the backend's, not the brief's
//
// findings.confidence is a closed CHECK in migration 0004:
//     hypothesis | supported | confirmed
// and a trigger forces 'confirmed' to cite at least one evidence row from the same
// run. There is no VERIFIED / UNVERIFIED / FALSE_POSITIVE column in this schema.
//
// So this page labels the three real states (推测 / 有据 / 已确认) and never maps a
// different product's vocabulary onto them. Adding a VERIFIED badge would let the UI
// claim a verification level the database cannot represent — the exact failure the
// brief forbids.
//
// ## Where the data comes from
//
// GET /runs/{id}/findings is the only findings endpoint. The list is gathered by
// reading each run's findings, bounded to the most recent runs, and the page states
// that bound instead of implying completeness.

import Link from "next/link";
import { useMemo, useState } from "react";
import { api, type Finding } from "@/lib/api";
import { useResource } from "@/lib/hooks";
import { fmtWhen, truncate } from "@/lib/format";
import { Badge, Panel, Tabs } from "@/components/ui";
import { ConfidenceBadge, Empty, ErrorBox, InlineNote, Loading, SeverityBadge } from "@/components/states";
import { useTopbar } from "@/components/Topbar";
import { CONFIDENCE, CONFIDENCE_ORDER, SEVERITY, SEVERITY_ORDER } from "@/lib/vocab";
import type { FindingConfidence, Severity } from "@/lib/api";
import { Icon } from "@/components/Icon";

const RUN_SCAN_LIMIT = 40;

type Row = Finding & { run_goal?: string };

export default function FindingsPage() {
  const [severity, setSeverity] = useState<string>("");
  const [confidence, setConfidence] = useState<string>("");
  const [query, setQuery] = useState("");
  const [tab, setTab] = useState<"all" | "confirmed" | "supported" | "hypothesis">("all");

  const data = useResource(async (signal) => {
    const runs = await api.listRuns({ limit: RUN_SCAN_LIMIT }, { signal });
    const settled = await Promise.all(
      runs.items.map(async (r): Promise<{ items: Row[]; failed: boolean }> => {
        try {
          const list = await api.findings(r.id, { signal });
          return { items: list.items.map((f) => ({ ...f, run_goal: r.goal })), failed: false };
        } catch {
          // Never silent: a failed run fetch is counted and reported by the page.
          return { items: [], failed: true };
        }
      }),
    );
    // Distinct from "no data": a run whose fetch failed means the counts below are
    // incomplete, and the page must say so rather than presenting a partial total as
    // the whole picture.
    const failed = settled.filter((r) => r.failed).length;
    return { rows: settled.flatMap((r) => r.items), scanned: runs.items.length, total: runs.page.total, failed };
  }, []);

  const rows = useMemo(() => {
    const all = data.data?.rows ?? [];
    const q = query.trim().toLowerCase();
    return all
      .filter((f) => {
        if (severity && f.severity !== severity) return false;
        if (confidence && f.confidence !== confidence) return false;
        if (tab !== "all" && f.confidence !== tab) return false;
        if (q && !`${f.title} ${f.detail ?? ""} ${f.id}`.toLowerCase().includes(q)) return false;
        return true;
      })
      .sort((a, b) => {
        const s = SEVERITY_ORDER.indexOf(a.severity as Severity) - SEVERITY_ORDER.indexOf(b.severity as Severity);
        if (s !== 0) return s;
        return new Date(b.created_at).getTime() - new Date(a.created_at).getTime();
      });
  }, [data.data, severity, confidence, query, tab]);

  const counts = useMemo(() => {
    const all = data.data?.rows ?? [];
    return {
      all: all.length,
      confirmed: all.filter((f) => f.confidence === "confirmed").length,
      supported: all.filter((f) => f.confidence === "supported").length,
      hypothesis: all.filter((f) => f.confidence === "hypothesis").length,
    };
  }, [data.data]);

  useTopbar({ onRefresh: data.reload, refreshing: data.loading });
  return (
    <div className="space-y-4" data-testid="findings">
      

      <div>
        <h1 className="t-page">发现</h1>
        <p className="t-small mt-0.5">
          所有发现都归属于一次运行，并可通过证据链回溯。置信度使用后端的三档定义。
        </p>
      </div>

      <Panel flush>
        <div className="flex flex-wrap items-center gap-2 p-2.5">
          <div className="relative" style={{ flex: "1 1 240px" }}>
            <Icon name="search" size={13} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-[var(--muted)]" />
            <input
              className="input"
              style={{ paddingLeft: 26 }}
              placeholder="搜索标题、详情或 ID…"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              data-testid="finding-search"
            />
          </div>
          <select className="select" style={{ width: 130 }} value={severity} onChange={(e) => setSeverity(e.target.value)} data-testid="finding-severity">
            <option value="">全部等级</option>
            {SEVERITY_ORDER.map((s) => (
              <option key={s} value={s}>{SEVERITY[s].label}</option>
            ))}
          </select>
          <select className="select" style={{ width: 130 }} value={confidence} onChange={(e) => setConfidence(e.target.value)} data-testid="finding-confidence">
            <option value="">全部置信度</option>
            {CONFIDENCE_ORDER.map((c) => (
              <option key={c} value={c}>{CONFIDENCE[c as FindingConfidence].label}</option>
            ))}
          </select>
        </div>
      </Panel>

      <Tabs
        tabs={[
          { id: "all", label: "全部", count: counts.all },
          { id: "confirmed", label: CONFIDENCE.confirmed.label, count: counts.confirmed },
          { id: "supported", label: CONFIDENCE.supported.label, count: counts.supported },
          { id: "hypothesis", label: CONFIDENCE.hypothesis.label, count: counts.hypothesis },
        ]}
        value={tab}
        onChange={(v) => setTab(v)}
        testid="finding-tabs"
      />

      {data.error ? (
        <ErrorBox message={data.error} onRetry={data.reload} />
      ) : !data.data ? (
        <Loading rows={5} />
      ) : rows.length === 0 ? (
        <Empty
          label={counts.all === 0 ? "所选运行范围内没有任何发现。" : "没有匹配的发现。"}
          hint={
            counts.all === 0
              ? "Agent 自主产出发现仍受平台缺陷影响（预算分配与结论任务），缺口已在报告中记录。"
              : "试清除筛选条件。"
          }
        />
      ) : (
        <Panel flush>
          <table className="table" data-testid="findings-table">
            <thead>
              <tr>
                <th style={{ width: 68 }}>等级</th>
                <th style={{ width: 80 }}>置信度</th>
                <th>标题</th>
                <th style={{ width: 130 }}>来源运行</th>
                <th style={{ width: 110 }}>时间</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((f) => (
                <tr key={f.id}>
                  <td><SeverityBadge severity={f.severity} /></td>
                  <td><ConfidenceBadge confidence={f.confidence} /></td>
                  <td>
                    <Link
                      href={`/findings/detail/?id=${encodeURIComponent(f.id)}&run=${encodeURIComponent(f.run_id)}`}
                      className="link"
                    >
                      {f.title}
                    </Link>
                    {f.basis && <div className="muted text-[11px]">{truncate(f.basis, 110)}</div>}
                  </td>
                  <td>
                    <Link href={`/tasks/detail/?id=${encodeURIComponent(f.run_id)}`} className="link mono text-[10.5px]">
                      {truncate(f.run_id, 20)}
                    </Link>
                  </td>
                  <td className="muted text-xs">{fmtWhen(f.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Panel>
      )}

      <Panel title="置信度定义" flush>
        <div className="panel-body space-y-2">
          {CONFIDENCE_ORDER.map((c) => (
            <div key={c} className="flex items-start gap-2 text-xs">
              <ConfidenceBadge confidence={c} />
              <span className="muted" style={{ width: 44 }}>{c}</span>
              <span style={{ color: "var(--text-secondary)" }}>{CONFIDENCE[c as FindingConfidence].blurb}</span>
            </div>
          ))}
          <InlineNote tone="warn">
            本系统没有 VERIFIED / UNVERIFIED / FALSE_POSITIVE 状态。「已确认」由数据库触发器保证必须引用同一 Run
            内的证据行，这是唯一可验证的强度声明。
          </InlineNote>
        </div>
      </Panel>

      {data.data && data.data.failed > 0 && (


        <InlineNote tone="warn">


          <strong>{data.data.failed} 次运行的数据读取失败</strong>，因此下方/上方的发现计数不完整。


          这不是「没有发现」，而是「未能读到」——两者不能混为一谈。


        </InlineNote>


      )}


      {data.data && (
        <InlineNote>
          本次统计覆盖最近 <strong>{data.data.scanned}</strong> 次运行
          （共 {data.data.total} 次）。更早运行的发现不在此列，因为 API 只提供按运行查询的发现接口。
        </InlineNote>
      )}

      <div className="flex flex-wrap gap-2">
        {CONFIDENCE_ORDER.map((c) => (
          <Badge key={c} tone="neutral">{CONFIDENCE[c as FindingConfidence].label}</Badge>
        ))}
      </div>
    </div>
  );



}