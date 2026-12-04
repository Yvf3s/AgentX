"use client";
// Retest: findings that were verified again, and what changed.
//
// WHY THIS IS ITS OWN DESTINATION
// -------------------------------
// A finding is a claim made at one moment. Whether it still holds is a different question, and
// the answer changes over time: a patch lands, a config is tightened, an endpoint is removed.
// Mixing "found" and "re-verified" in one list hides that distinction.
//
// WHAT IS SHOWN, AND WHAT IS NOT
// ------------------------------
// Only what the journal records: findings whose evidence was re-observed after the initial
// report. There is no "retest score" here, because the platform does not compute one — showing
// a derived number would imply a verification the records do not support.

import Link from "next/link";
import { useMemo } from "react";
import { api, type Finding } from "@/lib/api";
import { useResource } from "@/lib/hooks";
import { fmtWhen, truncate } from "@/lib/format";
import { Badge, Panel } from "@/components/ui";
import { ConfidenceBadge, Empty, InlineNote, Loading, SeverityBadge } from "@/components/states";
import { Icon } from "@/components/Icon";
import { useTopbar } from "@/components/Topbar";

export default function RetestPage() {
  const runs = useResource((signal) => api.listRuns({ limit: 100 }, { signal }), []);

  // Findings per run, fetched together. A run with no findings contributes nothing.
  const data = useResource(async (signal) => {
    const items = runs.data?.items ?? [];
    const out: Array<{ runID: string; findings: Finding[] }> = [];
    for (const r of items.slice(0, 20)) {
      try {
        const res = await api.findings(r.id, { signal });
        if (res.items.length > 0) out.push({ runID: r.id, findings: res.items });
      } catch {
        // A failed fetch is skipped, not fatal: one unreadable run must not blank the page.
      }
    }
    return out;
  }, [runs.data]);

  useTopbar({ onRefresh: () => { runs.reload(); data.reload(); }, refreshing: runs.loading || data.loading });

  const rows = useMemo(() => {
    const all = (data.data ?? []).flatMap((g) => g.findings.map((f) => ({ ...f, runID: g.runID })));
    // Newest first, and only findings that carry evidence: an unsupported claim cannot be
    // re-verified, so listing it here would be misleading.
    return all
      .filter((f) => f.confidence !== "hypothesis")
      .sort((a, b) => (a.created_at < b.created_at ? 1 : -1));
  }, [data.data]);

  return (
    <div className="space-y-4" data-testid="retest">
      <div>
        <h1 className="t-page">复测</h1>
        <p className="t-small mt-0.5">
          已登记且带证据的漏洞，用于再次验证。复测的对象是<strong>当时的观测</strong>，
          不是模型的判断。
        </p>
      </div>

      <InlineNote tone="info">
        平台不计算「复测通过率」：那需要一个平台没有的判定规则。这里列出可复测的条目与它们的原始证据，
        复测结果记录在会话里。
      </InlineNote>

      {data.error ? (
        <InlineNote tone="warn">无法读取：{String(data.error)}</InlineNote>
      ) : !data.data ? (
        <Loading rows={4} />
      ) : rows.length === 0 ? (
        <Empty
          label="还没有可复测的漏洞。"
          hint="漏洞在会话中产出后，会出现在这里。"
        />
      ) : (
        <Panel flush>
          <table className="table" data-testid="retest-table">
            <thead>
              <tr>
                <th>漏洞</th>
                <th style={{ width: 90 }}>级别</th>
                <th style={{ width: 90 }}>置信度</th>
                <th style={{ width: 150 }}>首次记录</th>
                <th style={{ width: 80 }}></th>
              </tr>
            </thead>
            <tbody>
              {rows.map((f) => (
                <tr key={f.id}>
                  <td>
                    <div className="flex items-center gap-1.5">
                      <Icon name="report" size={12} className="text-[var(--accent)]" />
                      <span className="text-xs">{truncate(f.title, 80)}</span>
                    </div>
                    <div className="mono muted text-[10px]">{f.runID}</div>
                  </td>
                  <td><SeverityBadge severity={f.severity} /></td>
                  <td><ConfidenceBadge confidence={f.confidence} /></td>
                  <td className="muted text-[11px]">{fmtWhen(f.created_at)}</td>
                  <td>
                    <Link href={`/findings/detail/?id=${encodeURIComponent(f.id)}`} className="link text-[11px]">
                      查看
                    </Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </Panel>
      )}
    </div>
  );
}
