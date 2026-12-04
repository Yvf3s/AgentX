"use client";
// Attack Surface: assets and the relations between them, project by project.
//
// The only asset source the API exposes is the per-project graph, so this page
// requires choosing a project rather than pretending a global asset index exists.
// Kinds come from the closed vocabulary in migration 0007.

import Link from "next/link";
import { useMemo, useState } from "react";
import { api } from "@/lib/api";
import { useResource } from "@/lib/hooks";
import { fmtWhen, truncate } from "@/lib/format";
import { Badge, Panel, Tabs } from "@/components/ui";
import { Empty, ErrorBox, InlineNote, Loading } from "@/components/states";
import { useTopbar } from "@/components/Topbar";
import { GraphView } from "@/components/GraphView";
import { ASSET_KIND, EDGE_RELATION } from "@/lib/vocab";
import { Icon } from "@/components/Icon";

const KINDS = ["domain", "ip", "service", "application", "endpoint"] as const;

export default function SurfacePage() {
  const projects = useResource((signal) => api.listProjects(200, 0, { signal }), []);
  const [projectID, setProjectID] = useState("");
  const [kind, setKind] = useState<string>("");
  const [query, setQuery] = useState("");
  const [view, setView] = useState<"list" | "graph">("list");

  const graph = useResource(
    (signal) => (projectID ? api.assetGraph(projectID, { signal }) : Promise.resolve(null)),
    [projectID],
  );

  // Stable identities: the ?? [] fallback would otherwise be a new array each
  // render, invalidating every memo derived from it.
  const nodes = useMemo(() => graph.data?.nodes ?? [], [graph.data]);
  const edges = useMemo(() => graph.data?.edges ?? [], [graph.data]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return nodes.filter((n) => {
      if (kind && n.kind !== kind) return false;
      if (q && !`${n.label} ${n.id}`.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [nodes, kind, query]);

  const byKind = nodes.reduce<Record<string, number>>((acc, n) => {
    acc[n.kind] = (acc[n.kind] ?? 0) + 1;
    return acc;
  }, {});

  // Degree per node turns the relation table into something an operator can read:
  // which assets are actually connected to others.
  const degree = useMemo(() => {
    const d = new Map<string, number>();
    for (const e of edges) {
      d.set(e.src_id, (d.get(e.src_id) ?? 0) + 1);
      d.set(e.dst_id, (d.get(e.dst_id) ?? 0) + 1);
    }
    return d;
  }, [edges]);

  useTopbar({ onRefresh: graph.reload, refreshing: graph.loading });
  return (
    <div className="space-y-4" data-testid="surface">
      

      <div>
        <h1 className="t-page">攻击面</h1>
        <p className="t-small mt-0.5">资产与关系来自侦察工具的真实观测，按项目挂载。</p>
      </div>

      <Panel flush>
        <div className="flex flex-wrap items-center gap-2 p-2.5">
          <select
            className="select"
            style={{ width: 220 }}
            value={projectID}
            onChange={(e) => { setProjectID(e.target.value); setView("list"); }}
            data-testid="surface-project"
          >
            <option value="">选择项目…</option>
            {(projects.data?.items ?? []).map((p) => (
              <option key={p.id} value={p.id}>{p.name}</option>
            ))}
          </select>

          {projectID && (
            <>
              <div className="relative" style={{ flex: "1 1 220px" }}>
                <Icon name="search" size={13} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-[var(--muted)]" />
                <input
                  className="input"
                  style={{ paddingLeft: 26 }}
                  placeholder="搜索资产…"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  data-testid="surface-search"
                />
              </div>

              <select className="select" style={{ width: 140 }} value={kind} onChange={(e) => setKind(e.target.value)}>
                <option value="">全部类型</option>
                {KINDS.map((k) => (
                  <option key={k} value={k}>{ASSET_KIND[k]?.label ?? k}</option>
                ))}
              </select>

              <Tabs
                tabs={[
                  { id: "list", label: "清单", count: filtered.length },
                  { id: "graph", label: "关系图", count: edges.length },
                ]}
                value={view}
                onChange={(v) => setView(v)}
              />
            </>
          )}
        </div>
      </Panel>

      {!projectID ? (
        <Empty
          label="选择一个项目以查看其攻击面。"
          hint="资产按项目挂载：API 没有全平台资产索引，本页不虚构一个。"
          action={
            (projects.data?.items.length ?? 0) === 0 ? (
              <span className="muted text-xs">当前没有任何项目。</span>
            ) : undefined
          }
        />
      ) : graph.error ? (
        <ErrorBox message={graph.error} onRetry={graph.reload} />
      ) : !graph.data ? (
        <Loading rows={5} />
      ) : nodes.length === 0 ? (
        <Empty
          label="该项目还没有资产。"
          hint="资产节点由侦察观测写入；未执行过侦察的项目会是空的。"
          action={<Link href="/tasks/new/" className="btn btn-sm btn-primary">新建任务</Link>}
        />
      ) : (
        <>
          <div className="flex flex-wrap gap-1.5">
            <Badge tone="neutral">全部 {nodes.length}</Badge>
            {KINDS.filter((k) => byKind[k]).map((k) => (
              <Badge key={k} tone={ASSET_KIND[k]?.tone ?? "neutral"}>
                {ASSET_KIND[k]?.label ?? k} {byKind[k]}
              </Badge>
            ))}
            <Badge tone="neutral">关系 {edges.length}</Badge>
          </div>

          {view === "list" ? (
            <Panel flush>
              <table className="table" data-testid="surface-table">
                <thead>
                  <tr>
                    <th style={{ width: 96 }}>类型</th>
                    <th>资产</th>
                    <th style={{ width: 70 }}>关联</th>
                    <th style={{ width: 96 }}>观测时间</th>
                    <th style={{ width: 150 }}>来源 Run</th>
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((n) => (
                    <tr key={n.id}>
                      <td>
                        <Badge tone={ASSET_KIND[n.kind]?.tone ?? "neutral"}>
                          {ASSET_KIND[n.kind]?.label ?? n.kind}
                        </Badge>
                      </td>
                      <td>
                        <div className="mono text-xs">{n.label || n.id}</div>
                        <div className="muted mono text-[10px]">{truncate(n.id, 40)}</div>
                      </td>
                      <td className="mono muted">{degree.get(n.id) ?? 0}</td>
                      <td className="muted text-xs">{n.observed_at ? fmtWhen(n.observed_at) : "—"}</td>
                      <td>
                        {n.run_id ? (
                          <Link href={`/tasks/detail/?id=${encodeURIComponent(n.run_id)}`} className="link mono text-[10.5px]">
                            {truncate(n.run_id, 22)}
                          </Link>
                        ) : (
                          <span className="muted">—</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {filtered.length === 0 && <Empty label="没有匹配的资产。" />}
            </Panel>
          ) : (
            <Panel flush title="资产关系图" testid="surface-graph">
              <div className="panel-body">
                <GraphView graph={graph.data} anchors={[]} height={500} />
              </div>
            </Panel>
          )}
        </>
      )}

      <InlineNote tone="info">
        关系类型为闭集：{Object.entries(EDGE_RELATION).map(([k, v]) => `${k}（${v}）`).join("、")}。
        节点上的「来源 Run」是写入该观测的运行，可点击回溯。
      </InlineNote>
    </div>
  );



}