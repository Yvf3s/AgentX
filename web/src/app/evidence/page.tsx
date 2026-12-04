"use client";
// Evidence centre: the raw observations every conclusion must stand on.
//
// Evidence is metadata + excerpt from the API. The full blob is never shipped to
// the browser — EvidenceDTO says so in the backend ("never the raw blob") — so the
// "raw observation" view renders exactly the excerpt and metadata that exist and
// marks anything absent as absent.

import Link from "next/link";
import { useMemo, useState } from "react";
import { api, type Evidence } from "@/lib/api";
import { useResource } from "@/lib/hooks";
import { fmtBytes, fmtWhenFull, shortDigest, truncate } from "@/lib/format";
import { Badge, Panel } from "@/components/ui";
import { Empty, ErrorBox, InlineNote, Loading } from "@/components/states";
import { useTopbar } from "@/components/Topbar";
import { Icon } from "@/components/Icon";

const RUN_SCAN_LIMIT = 40;

export default function EvidencePage() {
  const [query, setQuery] = useState("");
  const [source, setSource] = useState("");

  const data = useResource(async (signal) => {
    const runs = await api.listRuns({ limit: RUN_SCAN_LIMIT }, { signal });
    const settled = await Promise.all(
      runs.items.map(async (r): Promise<{ items: Evidence[]; failed: boolean }> => {
        try {
          const list = await api.evidence(r.id, { signal });
          return { items: list.items, failed: false };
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

  const sources = useMemo(() => {
    const s = new Set<string>();
    for (const e of data.data?.rows ?? []) s.add(e.source);
    return [...s].sort();
  }, [data.data]);

  const rows = useMemo(() => {
    const all = data.data?.rows ?? [];
    const q = query.trim().toLowerCase();
    return all
      .filter((e) => {
        if (source && e.source !== source) return false;
        if (q && !`${e.id} ${e.excerpt} ${e.kind} ${e.digest}`.toLowerCase().includes(q)) return false;
        return true;
      })
      .sort((a, b) => new Date(b.collected_at).getTime() - new Date(a.collected_at).getTime());
  }, [data.data, query, source]);

  useTopbar({ onRefresh: data.reload, refreshing: data.loading });
  return (
    <div className="space-y-4" data-testid="evidence">
      

      <div>
        <h1 className="t-page">证据</h1>
        <p className="t-small mt-0.5">
          每条证据都有来源工具、所属运行与内容摘要；摘要是 SHA256，可用于比对是否被改动。
        </p>
      </div>

      <Panel flush>
        <div className="flex flex-wrap items-center gap-2 p-2.5">
          <div className="relative" style={{ flex: "1 1 240px" }}>
            <Icon name="search" size={13} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-[var(--muted)]" />
            <input
              className="input"
              style={{ paddingLeft: 26 }}
              placeholder="搜索证据 ID、摘要、内容…"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              data-testid="evidence-search"
            />
          </div>
          <select className="select" style={{ width: 200 }} value={source} onChange={(e) => setSource(e.target.value)} data-testid="evidence-source">
            <option value="">全部来源</option>
            {sources.map((s) => (
              <option key={s} value={s}>{s}</option>
            ))}
          </select>
          <span className="muted text-xs">{rows.length} 条</span>
        </div>
      </Panel>

      {data.error ? (
        <ErrorBox message={data.error} onRetry={data.reload} />
      ) : !data.data ? (
        <Loading rows={5} />
      ) : rows.length === 0 ? (
        <Empty
          label="所选运行范围内没有证据。"
          hint="证据由工具的观测写入（例如 http_probe 的响应）。没有观测就不会有证据。"
        />
      ) : (
        <Panel flush>
          <table className="table" data-testid="evidence-table">
            <thead>
              <tr>
                <th style={{ width: 170 }}>证据 ID</th>
                <th style={{ width: 110 }}>类型</th>
                <th style={{ width: 190 }}>来源工具</th>
                <th>内容摘要</th>
                <th style={{ width: 130 }}>SHA256</th>
                <th style={{ width: 120 }}>采集时间</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((e) => (
                <tr key={e.id}>
                  <td>
                    <Link href={`/evidence/detail/?id=${encodeURIComponent(e.id)}`} className="link mono text-[11px]">
                      {truncate(e.id, 26)}
                    </Link>
                  </td>
                  <td><Badge tone="neutral">{e.kind}</Badge></td>
                  <td className="mono text-[10.5px]">{e.source}</td>
                  <td>
                    <div className="mono text-[11px]" style={{ color: "var(--text-secondary)" }}>
                      {truncate(e.excerpt.replace(/\s+/g, " "), 120)}
                    </div>
                    <div className="muted text-[10px]">
                      {fmtBytes(e.size_bytes)} · Run{" "}
                      <Link href={`/tasks/detail/?id=${encodeURIComponent(e.run_id)}`} className="link mono">
                        {truncate(e.run_id, 18)}
                      </Link>
                    </div>
                  </td>
                  <td className="mono muted text-[10px]">{shortDigest(e.digest)}</td>
                  <td className="muted text-[10.5px]">{fmtWhenFull(e.collected_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Panel>
      )}

      <InlineNote tone="info">
        证据内容以摘要与结构化元数据形式提供；接口按设计不回传原始大对象（后端 EvidenceDTO 注释：
        never the raw blob）。完整 blob 的查看不在当前 API 能力范围内。
      </InlineNote>

      {data.data && data.data.failed > 0 && (


        <InlineNote tone="warn">


          <strong>{data.data.failed} 次运行的数据读取失败</strong>，因此下方/上方的证据计数不完整。


          这不是「没有证据」，而是「未能读到」——两者不能混为一谈。


        </InlineNote>


      )}


      {data.data && (
        <InlineNote>
          本次统计覆盖最近 <strong>{data.data.scanned}</strong> 次运行（共 {data.data.total} 次）。
        </InlineNote>
      )}
    </div>
  );



}