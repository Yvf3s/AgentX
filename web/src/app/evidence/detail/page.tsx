"use client";
// Evidence detail: provenance, integrity and the observation itself.
//
// Three things an operator needs from a piece of evidence, in order:
//   1. What was observed (excerpt + structured metadata, parsed when it is JSON).
//   2. Where it came from (tool, run, project, collection time).
//   3. Whether it can still be trusted (SHA256 digest, size, source run).

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import { api, type Evidence } from "@/lib/api";
import { useResource, useSearchParam } from "@/lib/hooks";
import { fmtBytes, fmtWhenFull, present } from "@/lib/format";
import { Badge, Panel } from "@/components/ui";
import { Empty, ErrorBox, InlineNote, Loading } from "@/components/states";
import { useTopbar } from "@/components/Topbar";
import { Icon } from "@/components/Icon";

export default function EvidenceDetailPage() {
  const evidenceID = useSearchParam("id");


  const data = useResource(
    (signal) => (evidenceID ? api.evidenceOne(evidenceID, { signal }) : Promise.resolve(null)),
    [evidenceID],
  );

  useTopbar({ onRefresh: data.reload, refreshing: data.loading });
  if (!evidenceID) return <ErrorBox message="缺少证据 ID。" />;
  if (data.error) return <ErrorBox message={data.error} onRetry={data.reload} />;
  if (!data.data) return <Loading rows={5} />;

  return <EvidenceView evidence={data.data} onRefresh={data.reload} />;
}

function EvidenceView({ evidence, onRefresh }: { evidence: Evidence; onRefresh: () => void }) {
  const meta = useMemo(() => parseMetadata(evidence.metadata), [evidence.metadata]);
  // A probe observation is worth rendering as HTTP parts when its shape says so.
  const http = useMemo(() => asHTTPObservation(meta), [meta]);

  return (
    <div className="space-y-4" data-testid="evidence-detail">
      

      <div className="flex items-center gap-1.5 text-xs">
        <Link href="/evidence/" className="muted hover:text-[var(--text)]">证据</Link>
        <Icon name="chevron" size={11} className="text-[var(--muted)]" />
        <span className="mono muted">{evidence.id}</span>
      </div>

      <Panel flush>
        <div className="panel-body">
          <div className="flex flex-wrap items-center gap-2">
            <Badge tone="neutral">{evidence.kind}</Badge>
            <span className="mono text-xs">{evidence.source}</span>
            <span className="muted text-[10.5px]">采集于 {fmtWhenFull(evidence.collected_at)}</span>
            <Link
              href={`/tasks/detail/?id=${encodeURIComponent(evidence.run_id)}`}
              className="link mono ml-auto text-[10.5px]"
            >
              Run {evidence.run_id}
            </Link>
          </div>
          <h1 className="mt-1.5 text-[15px] font-semibold">证据记录</h1>
        </div>
      </Panel>

      <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_320px]">
        <div className="space-y-4">
          {/* Structured HTTP view when the metadata is a probe result. */}
          {http && (
            <Panel flush title="HTTP 观测" testid="evidence-http">
              <div className="panel-body space-y-2">
                <div className="grid grid-cols-2 gap-2 text-xs md:grid-cols-4">
                  <Stat label="状态码" value={http.status || "—"} mono />
                  <Stat label="方法" value={http.method || "—"} mono />
                  <Stat label="响应长度" value={http.contentLength ? fmtBytes(http.contentLength) : "—"} mono />
                  <Stat label="服务器" value={http.server || "—"} />
                </div>
                {http.url && (
                  <div className="text-xs">
                    <span className="muted">URL：</span>
                    <span className="mono select-all">{http.url}</span>
                  </div>
                )}
                {http.poweredBy && (
                  <div className="text-xs">
                    <span className="muted">X-Powered-By：</span>
                    <span className="mono">{http.poweredBy}</span>
                  </div>
                )}
                {http.contentType && (
                  <div className="text-xs">
                    <span className="muted">Content-Type：</span>
                    <span className="mono">{http.contentType}</span>
                  </div>
                )}
              </div>
            </Panel>
          )}

          {/* The excerpt is the recorded observation text. */}
          <Panel flush title="观测量（摘要内容）" testid="evidence-excerpt">
            <pre className="pre m-0" style={{ border: 0, borderRadius: 0, maxHeight: 460 }}>
              {evidence.excerpt || "（空）"}
            </pre>
          </Panel>

          {/* Structured metadata, rendered as-is. */}
          <Panel flush title="结构化元数据" testid="evidence-metadata">
            {meta === undefined ? (
              <Empty
                label="没有结构化元数据。"
                hint="该证据只记录了摘录文本与摘要值。"
              />
            ) : (
              <div className="panel-body">
                <pre className="pre" style={{ maxHeight: 360 }}>{JSON.stringify(meta, null, 2)}</pre>
              </div>
            )}
          </Panel>
        </div>

        <div className="space-y-4">
          <Panel flush title="完整性">
            <div className="panel-body space-y-2">
              <div>
                <div className="t-label mb-0.5">SHA256 摘要</div>
                <div className="mono select-all break-all text-[11px]" style={{ color: "var(--text-secondary)" }}>
                  {present(evidence.digest)}
                </div>
              </div>
              <dl className="kv">
                <dt>大小</dt>
                <dd className="mono">{fmtBytes(evidence.size_bytes)}</dd>
                <dt>类型</dt>
                <dd>{evidence.kind}</dd>
                <dt>来源工具</dt>
                <dd className="mono">{evidence.source}</dd>
              </dl>
              <InlineNote tone="warn">
                摘要字段用于比对；当前系统没有对证据行做密码学签名（HMAC），
                具备数据库写权限者仍可伪造自洽的观测。这是已知的 P2 缺口。
              </InlineNote>
            </div>
          </Panel>

          <Panel flush title="归属">
            <div className="panel-body">
              <dl className="kv">
                <dt>证据 ID</dt>
                <dd className="mono break-all text-[11px]">{evidence.id}</dd>
                <dt>运行</dt>
                <dd>
                  <Link href={`/tasks/detail/?id=${encodeURIComponent(evidence.run_id)}`} className="link mono text-[11px]">
                    {evidence.run_id}
                  </Link>
                </dd>
                <dt>项目</dt>
                <dd>{present(evidence.project_id)}</dd>
                <dt>采集时间</dt>
                <dd>{fmtWhenFull(evidence.collected_at)}</dd>
              </dl>
            </div>
          </Panel>
        </div>
      </div>
    </div>
  );
}

function Stat({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="panel-flat px-2 py-1.5">
      <div className="t-label" style={{ fontSize: 10 }}>{label}</div>
      <div className={mono ? "mono text-xs" : "text-xs"}>{value}</div>
    </div>
  );
}

function parseMetadata(raw: unknown): unknown {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw === "string") {
    try {
      return JSON.parse(raw);
    } catch {
      return raw;
    }
  }
  return raw;
}

type HTTPView = {
  status?: string;
  method?: string;
  url?: string;
  server?: string;
  poweredBy?: string;
  contentType?: string;
  contentLength?: number;
};

/** asHTTPObservation recognises a probe-shaped metadata object and flattens it. */
function asHTTPObservation(meta: unknown): HTTPView | null {
  if (!meta || typeof meta !== "object") return null;
  const m = meta as Record<string, unknown>;
  const pick = (...keys: string[]): unknown => {
    for (const k of keys) if (m[k] !== undefined) return m[k];
    return undefined;
  };
  const status = pick("status", "status_code", "StatusCode");
  const url = pick("url", "URL");
  const server = pick("server", "Server");
  const contentType = pick("content_type", "ContentType", "content-type");
  const poweredBy = pick("powered_by", "XPoweredBy", "x_powered_by");
  const contentLength = pick("content_length", "ContentLength", "size", "length");
  const method = pick("method", "Method");

  const hasAny = [status, url, server, contentType, poweredBy, contentLength].some((v) => v !== undefined);
  if (!hasAny) return null;

  return {
    status: status !== undefined ? String(status) : undefined,
    method: method !== undefined ? String(method) : undefined,
    url: url !== undefined ? String(url) : undefined,
    server: server !== undefined ? String(server) : undefined,
    poweredBy: poweredBy !== undefined ? String(poweredBy) : undefined,
    contentType: contentType !== undefined ? String(contentType) : undefined,
    contentLength: typeof contentLength === "number" ? contentLength : undefined,
  };

}
