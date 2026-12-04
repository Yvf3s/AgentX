"use client";
// Project detail: one project's assets, findings, runs and graph.
//
// Blueprint (not a fabrication): a plan view of the project — its name, scope note,
// asset inventory by kind, and the relation edges that connect them. Every number
// and every node comes from /projects/{id}/asset-graph or /runs?project_id=.

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import { api, type Run } from "@/lib/api";
import { describeError, useResource, useSearchParam } from "@/lib/hooks";
import { fmtWhen, present } from "@/lib/format";
import { Badge, Panel, Tabs } from "@/components/ui";
import { Empty, ErrorBox, InlineNote, Loading, StatusBadge } from "@/components/states";
import { Icon } from "@/components/Icon";
import { useTopbar } from "@/components/Topbar";
import { GraphView } from "@/components/GraphView";
import { ASSET_KIND, EDGE_RELATION } from "@/lib/vocab";

type Tab = "runs" | "assets" | "graph";

export default function ProjectDetailPage() {
  const projectID = useSearchParam("id");
  const [tab, setTab] = useState<Tab>("runs");


  const projects = useResource((signal) => api.listProjects(200, 0, { signal }), []);
  const graph = useResource(
    (signal) => (projectID ? api.assetGraph(projectID, { signal }) : Promise.resolve(null)),
    [projectID],
  );
  const runs = useResource(
    (signal) => (projectID ? api.listRuns({ projectID, limit: 200 }, { signal }) : Promise.resolve(null)),
    [projectID],
  );

  const project = useMemo(
    () => projects.data?.items.find((p) => p.id === projectID),
    [projects.data, projectID],
  );

  useTopbar({ onRefresh: () => { graph.reload(); runs.reload(); }, refreshing: graph.loading || runs.loading });
  if (!projectID) return <ErrorBox message="缺少项目 ID。请从项目列表打开一个项目。" />;

  const nodes = graph.data?.nodes ?? [];
  const edges = graph.data?.edges ?? [];
  const runsList: Run[] = runs.data?.items ?? [];
  const byKind = nodes.reduce<Record<string, number>>((acc, n) => {
    acc[n.kind] = (acc[n.kind] ?? 0) + 1;
    return acc;
  }, {});

  return (
    <div className="space-y-4" data-testid="project-detail">
      

      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <Link href="/projects/" className="muted text-xs hover:text-[var(--text)]">项目</Link>
            <Icon name="chevron" size={11} className="text-[var(--muted)]" />
            <span className="mono muted text-xs">{projectID}</span>
          </div>
          <h1 className="t-page mt-1">{project?.name ?? "项目详情"}</h1>
          {project?.scope_note && (
            <p className="t-small mt-0.5">{project.scope_note}</p>
          )}
          {project && (
            <div className="muted mt-1 text-[11px]">创建于 {fmtWhen(project.created_at)}</div>
          )}
        </div>
        <Link href="/tasks/new/" className="btn btn-primary">
          <Icon name="play" size={13} /> 新建任务
        </Link>
      </div>

      {/* Inventory strip */}
      <Panel flush>
        <div className="grid grid-cols-2 divide-x md:grid-cols-5" style={{ borderColor: "var(--border)" }}>
          <Cell label="资产节点" value={nodes.length} />
          <Cell label="关系" value={edges.length} />
          <Cell label="运行" value={runsList.length} />
          {Object.entries(byKind)
            .sort((a, b) => b[1] - a[1])
            .slice(0, 2)
            .map(([k, n]) => (
              <Cell key={k} label={ASSET_KIND[k]?.label ?? k} value={n} />
            ))}
        </div>
      </Panel>

      <Tabs
        tabs={[
          { id: "runs", label: "历史运行", count: runsList.length },
          { id: "assets", label: "资产", count: nodes.length },
          { id: "graph", label: "资产图", count: edges.length },
        ]}
        value={tab}
        onChange={setTab}
        testid="project-tabs"
      />

      {tab === "runs" && (
        <Panel flush>
          {graph.error || runs.error ? (
            <div className="panel-body"><ErrorBox message={graph.error || runs.error} onRetry={runs.reload} /></div>
          ) : !runs.data ? (
            <div className="panel-body"><Loading rows={4} /></div>
          ) : runsList.length === 0 ? (
            <Empty
              label="该项目还没有运行。"
              hint="归属该项目的运行会出现在这里。"
              action={<Link href="/tasks/new/" className="btn btn-sm btn-primary">新建任务</Link>}
            />
          ) : (
            <table className="table">
              <thead>
                <tr>
                  <th style={{ width: 104 }}>状态</th>
                  <th>目标</th>
                  <th style={{ width: 64 }}>轮数</th>
                  <th style={{ width: 72 }}>工具</th>
                  <th style={{ width: 120 }}>创建</th>
                </tr>
              </thead>
              <tbody>
                {runsList.map((r) => (
                  <tr key={r.id}>
                    <td><StatusBadge status={r.status} /></td>
                    <td>
                      <Link href={`/tasks/detail/?id=${r.id}`} className="link">
                        {r.goal.length > 100 ? `${r.goal.slice(0, 99)}…` : r.goal}
                      </Link>
                    </td>
                    <td className="mono muted">{r.round_count}</td>
                    <td className="mono muted">{r.tool_call_count}</td>
                    <td className="muted text-xs">{fmtWhen(r.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Panel>
      )}

      {tab === "assets" && (
        <Panel flush>
          {!graph.data ? (
            <div className="panel-body"><Loading rows={4} /></div>
          ) : nodes.length === 0 ? (
            <Empty
              label="该项目还没有资产节点。"
              hint="资产由侦察工具的观测写入；没有观测就不会有节点。"
            />
          ) : (
            <table className="table" data-testid="assets-table">
              <thead>
                <tr>
                  <th style={{ width: 96 }}>类型</th>
                  <th>标识</th>
                  <th style={{ width: 90 }}>观测时间</th>
                  <th>Run</th>
                </tr>
              </thead>
              <tbody>
                {nodes.map((n) => (
                  <tr key={n.id}>
                    <td>
                      <Badge tone={ASSET_KIND[n.kind]?.tone ?? "neutral"}>
                        {ASSET_KIND[n.kind]?.label ?? n.kind}
                      </Badge>
                    </td>
                    <td className="mono text-xs">{n.label || n.id}</td>
                    <td className="muted text-xs">{n.observed_at ? fmtWhen(n.observed_at) : "—"}</td>
                    <td>
                      {n.run_id ? (
                        <Link href={`/tasks/detail/?id=${encodeURIComponent(n.run_id)}`} className="link mono text-[11px]">
                          {n.run_id}
                        </Link>
                      ) : (
                        <span className="muted">—</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Panel>
      )}

      {tab === "graph" && (
        <Panel flush title="资产关系图" testid="asset-graph">
          {!graph.data || nodes.length === 0 ? (
            <Empty label="暂无资产关系。" hint="资产图由观测写入的节点与关系生成。" />
          ) : (
            <div className="panel-body space-y-2">
              <GraphView graph={graph.data} anchors={[]} height={440} />
              <div>
                <div className="t-label mb-1">关系清单</div>
                <ul className="muted space-y-0.5 text-[11px]">
                  {edges.slice(0, 40).map((e) => {
                    const src = nodes.find((n) => n.id === e.src_id)?.label ?? e.src_id;
                    const dst = nodes.find((n) => n.id === e.dst_id)?.label ?? e.dst_id;
                    return (
                      <li key={e.id} className="mono">
                        {src} <span style={{ color: "var(--accent-text)" }}>{EDGE_RELATION[e.relation] ?? e.relation}</span> {dst}
                      </li>
                    );
                  })}
                  {edges.length > 40 && <li className="muted">… 另有 {edges.length - 40} 条</li>}
                </ul>
              </div>
            </div>
          )}
        </Panel>
      )}

      <InlineNote>
        项目的授权范围由服务端 TrustedScope 决定；本页显示的是 scope_note 说明字段与真实资产节点。
        资产 {present(nodes.length)} 个，均来自该项目的 asset-graph 接口。
      </InlineNote>
      {projects.error && <ErrorBox message={describeError(projects.error)} onRetry={projects.reload} />}
    </div>
  );


}

function Cell({ label, value }: { label: string; value: number }) {
  return (
    <div className="px-3.5 py-3">
      <div className="t-label">{label}</div>
      <div className="mono mt-1" style={{ fontSize: 20, fontWeight: 600, lineHeight: 1.1 }}>{value}</div>
    </div>
  );

}