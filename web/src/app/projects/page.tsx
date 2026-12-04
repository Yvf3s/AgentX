"use client";
// Projects: the grouping unit for scope, assets and history.
//
// The API exposes project id/name/scope_note/created_at and an asset graph per
// project. Asset counts are therefore derived from each project's real graph, and a
// project whose graph has not been loaded yet says so rather than showing a 0.

import Link from "next/link";
import { useState } from "react";
import { api, type Project } from "@/lib/api";
import { useResource } from "@/lib/hooks";
import { fmtWhen } from "@/lib/format";
import { Badge, Panel } from "@/components/ui";
import { Empty, ErrorBox, InlineNote, Loading } from "@/components/states";
import { Icon } from "@/components/Icon";
import { useTopbar } from "@/components/Topbar";

// ProjectForm is the create/edit dialog. One component for both: the only difference is
// whether it starts with values.
function ProjectForm({
  initial,
  onDone,
  onCancel,
}: {
  initial?: Project;
  onDone: () => void;
  onCancel: () => void;
}) {
  const [name, setName] = useState(initial?.name ?? "");
  const [note, setNote] = useState(initial?.scope_note ?? "");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const submit = async () => {
    if (!name.trim()) {
      setErr("名称必填");
      return;
    }
    setBusy(true);
    setErr(null);
    try {
      if (initial) {
        await api.updateProject(initial.id, { name: name.trim(), scope_note: note.trim() });
      } else {
        await api.createProject({ name: name.trim(), scope_note: note.trim() });
      }
      onDone();
    } catch (e) {
      setErr(e instanceof Error ? e.message : "保存失败");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="panel-flat space-y-2 p-3" data-testid="project-form">
      <label className="block">
        <span className="t-label">项目名称</span>
        <input className="input mt-1 w-full" value={name} onChange={(e) => setName(e.target.value)} data-testid="project-name" />
      </label>
      <label className="block">
        <span className="t-label">授权说明（scope note）</span>
        <input className="input mt-1 w-full" value={note} onChange={(e) => setNote(e.target.value)} data-testid="project-note" />
      </label>
      {err && <InlineNote tone="warn">{err}</InlineNote>}
      <div className="flex gap-2">
        <button className="btn btn-primary" onClick={submit} disabled={busy} data-testid="project-save">
          {busy ? "保存中…" : initial ? "保存" : "创建"}
        </button>
        <button className="btn" onClick={onCancel} disabled={busy}>取消</button>
      </div>
    </div>
  );
}

export default function ProjectsPage() {
  const projects = useResource((signal) => api.listProjects(200, 0, { signal }), []);
  const [query, setQuery] = useState("");
  const [creating, setCreating] = useState(false);
  const [editing, setEditing] = useState<Project | null>(null);
  const [deleting, setDeleting] = useState<Project | null>(null);

  const items = (projects.data?.items ?? []).filter((p) => {
    const q = query.trim().toLowerCase();
    if (!q) return true;
    return p.name.toLowerCase().includes(q) || p.id.toLowerCase().includes(q);
  });

  useTopbar({ onRefresh: projects.reload, refreshing: projects.loading });
  return (
    <div className="space-y-4" data-testid="projects">
      

      <div className="flex items-end justify-between gap-3">
        <div>
          <h1 className="t-page">项目</h1>
          <p className="t-small mt-0.5">项目是资产的挂载点，也是运行归属与历史发现的分组边界。</p>
        </div>
        <div className="flex gap-2">
          <button className="btn" onClick={() => setCreating(true)} data-testid="project-new">
            <Icon name="plus" size={13} /> 新建项目
          </button>
          <Link href="/tasks/new/" className="btn btn-primary">
            <Icon name="play" size={13} /> 在项目中新建任务
          </Link>
        </div>
      </div>

      <Panel flush>
        <div className="flex items-center gap-2 p-2.5">
          <div className="relative flex-1">
            <Icon name="search" size={13} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-[var(--muted)]" />
            <input
              className="input"
              style={{ paddingLeft: 26 }}
              placeholder="搜索项目名称或 ID…"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              data-testid="project-search"
            />
          </div>
          <span className="muted text-xs">{items.length} 个项目</span>
        </div>
      </Panel>

      {projects.error ? (
        <ErrorBox message={projects.error} onRetry={projects.reload} />
      ) : !projects.data ? (
        <Loading rows={4} />
      ) : items.length === 0 ? (
        <Empty
          label={query ? "没有匹配的项目。" : "还没有项目。"}
          hint={
            query
              ? "清除搜索条件试试。"
              : "点「新建项目」创建一个。任务必须在项目下运行。"
          }
        />
      ) : (
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {items.map((p) => (
            <ProjectCard
              key={p.id}
              project={p}
              onEdit={() => setEditing(p)}
              onDelete={() => setDeleting(p)}
            />
          ))}
        </div>
      )}

      {creating && (
        <ProjectForm
          onDone={() => { setCreating(false); projects.reload(); }}
          onCancel={() => setCreating(false)}
        />
      )}
      {editing && (
        <ProjectForm
          initial={editing}
          onDone={() => { setEditing(null); projects.reload(); }}
          onCancel={() => setEditing(null)}
        />
      )}
      {deleting && (
        <Panel title="删除项目" testid="project-delete-confirm">
          <div className="panel-body space-y-2">
            <p className="t-small">
              将永久删除项目 <strong>{deleting.name}</strong> 及其<strong>全部运行、漏洞、证据与图数据</strong>。
              此操作不可撤销。
            </p>
            <div className="flex gap-2">
              <button
                className="btn btn-danger"
                onClick={async () => {
                  await api.deleteProject(deleting.id);
                  setDeleting(null);
                  projects.reload();
                }}
                data-testid="project-delete"
              >
                确认删除
              </button>
              <button className="btn" onClick={() => setDeleting(null)}>取消</button>
            </div>
          </div>
        </Panel>
      )}

      <InlineNote tone="info">
        项目级测试范围由服务端 TrustedScope 决定，接口不回传授权地址列表（避免把授权细节暴露给浏览器）。
        项目上显示的是 scope_note 这一说明字段，不是授权依据。
      </InlineNote>
    </div>
  );


}

function ProjectCard({
  project,
  onEdit,
  onDelete,
}: {
  project: Project;
  onEdit: () => void;
  onDelete: () => void;
}) {
  // Assets are counted from the project's real asset graph.
  const graph = useResource((signal) => api.assetGraph(project.id, { signal }), [project.id]);

  const nodes = graph.data?.nodes ?? [];
  const byKind = nodes.reduce<Record<string, number>>((acc, n) => {
    acc[n.kind] = (acc[n.kind] ?? 0) + 1;
    return acc;
  }, {});

  return (
    <Panel
      flush
      className="transition-colors hover:border-[var(--border-strong)]"
      testid="project-card"
    >
      <div className="panel-body">
        <div className="flex items-start gap-2">
          <Icon name="projects" size={15} className="mt-0.5 text-[var(--accent)]" />
          <div className="min-w-0 flex-1">
            <Link href={`/projects/detail/?id=${encodeURIComponent(project.id)}`} className="link font-medium">
              {project.name}
            </Link>
            <div className="mono muted text-[10.5px]">{project.id}</div>
          </div>
          <div className="flex gap-1">
            <button className="btn btn-sm" onClick={onEdit} title="编辑" data-testid="project-edit">
              <Icon name="edit" size={12} />
            </button>
            <button className="btn btn-sm btn-danger" onClick={onDelete} title="删除" data-testid="project-remove">
              <Icon name="trash" size={12} />
            </button>
          </div>
        </div>

        {project.scope_note ? (
          <p className="mt-2 text-xs" style={{ color: "var(--text-secondary)" }}>
            {project.scope_note}
          </p>
        ) : (
          <p className="muted mt-2 text-xs">无范围说明。</p>
        )}

        <div className="mt-2.5 flex flex-wrap gap-1">
          {graph.loading && !graph.data ? (
            <span className="badge badge-muted">资产加载中…</span>
          ) : graph.error ? (
            <span className="badge badge-err">资产不可用</span>
          ) : nodes.length === 0 ? (
            <span className="badge badge-muted">暂无资产</span>
          ) : (
            Object.entries(byKind).map(([k, n]) => (
              <Badge key={k} tone="neutral">
                {k} {n}
              </Badge>
            ))
          )}
        </div>

        <div className="muted mt-2 flex items-center gap-2 text-[10.5px]">
          <span>创建于 {fmtWhen(project.created_at)}</span>
          <Link
            href={`/projects/detail/?id=${encodeURIComponent(project.id)}`}
            className="link ml-auto flex items-center gap-1"
          >
            打开 <Icon name="chevron" size={11} />
          </Link>
        </div>
      </div>
    </Panel>
  );

}
