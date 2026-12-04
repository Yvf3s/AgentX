"use client";
// Tasks: the run registry. Server-side project/status filters, client-side text
// search (the API has no search endpoint), sortable columns, and the three control
// actions — each of which calls the real control API and requires confirmation.

import Link from "next/link";
import { useMemo, useState } from "react";
import { api, isTerminalRun, type Run } from "@/lib/api";
import { useResource, describeError } from "@/lib/hooks";
import { fmtWhen, present, truncate } from "@/lib/format";
import { Button, Dialog, Panel } from "@/components/ui";
import { Empty, ErrorBox, InlineNote, Loading, StatusBadge } from "@/components/states";
import { Icon } from "@/components/Icon";
import { useTopbar } from "@/components/Topbar";

type SortKey = "created_at" | "status" | "round_count" | "tool_call_count";

export default function TasksPage() {
  const [projectID, setProjectID] = useState("");
  const [status, setStatus] = useState("");
  const [query, setQuery] = useState("");
  const [sort, setSort] = useState<SortKey>("created_at");
  const [asc, setAsc] = useState(false);
  const [notice, setNotice] = useState("");
  const [controlTarget, setControlTarget] = useState<{ run: Run; action: "pause" | "resume" | "cancel" } | null>(null);
  const [busy, setBusy] = useState(false);
  // Editing the goal and deleting the run are separate from the control actions: control
  // changes what the run DOES, these change the record itself.
  const [editTarget, setEditTarget] = useState<Run | null>(null);
  const [editGoal, setEditGoal] = useState("");
  const [deleteTarget, setDeleteTarget] = useState<Run | null>(null);

  const projects = useResource((signal) => api.listProjects(200, 0, { signal }), []);
  const runs = useResource(
    (signal) => api.listRuns({ projectID: projectID || undefined, status: status || undefined, limit: 200 }, { signal }),
    [projectID, status],
  );

  const rows = useMemo(() => {
    const items = runs.data?.items ?? [];
    const q = query.trim().toLowerCase();
    const filtered = q
      ? items.filter((r) => r.goal.toLowerCase().includes(q) || r.id.toLowerCase().includes(q))
      : items;
    const sorted = [...filtered].sort((a, b) => {
      let cmp = 0;
      if (sort === "created_at") cmp = new Date(a.created_at).getTime() - new Date(b.created_at).getTime();
      else if (sort === "status") cmp = a.status.localeCompare(b.status);
      else cmp = (a[sort] as number) - (b[sort] as number);
      return asc ? cmp : -cmp;
    });
    return sorted;
  }, [runs.data, query, sort, asc]);

  const runControl = async () => {
    if (!controlTarget) return;
    setBusy(true);
    setNotice("");
    try {
      const { run, action } = controlTarget;
      if (action === "pause") await api.pause(run.id);
      else if (action === "resume") await api.resume(run.id);
      else await api.cancel(run.id);
      setControlTarget(null);
      runs.reload();
      setNotice(
        action === "pause" ? "已暂停：不再派发新任务。"
        : action === "resume" ? "已恢复：重新允许派发。"
        : "已发出取消请求。注意：取消能否立即停止正在执行的模型/工具调用，取决于运行时是否把取消传导到该 Run 的上下文。",
      );
    } catch (e) {
      setNotice(describeError(e));
    } finally {
      setBusy(false);
    }
  };

  const toggleSort = (k: SortKey) => {
    if (sort === k) setAsc((v) => !v);
    else {
      setSort(k);
      setAsc(k === "created_at" ? false : true);
    }
  };

  useTopbar({ onRefresh: runs.reload, refreshing: runs.loading });
  return (
    <div className="space-y-4" data-testid="tasks">
      

      <div className="flex items-end justify-between gap-3">
        <div>
          <h1 className="t-page">任务</h1>
          <p className="t-small mt-0.5">每一次运行都是一个独立的 Run，拥有自己的意图、计划、Worker 与预算。</p>
        </div>
        <Link href="/tasks/new/" className="btn btn-primary" data-testid="new-task">
          <Icon name="play" size={13} /> 新建任务
        </Link>
      </div>

      {notice && (
        <div
          className="panel-flat panel-body flex items-start gap-2 text-xs"
          data-testid="notice"
          style={{ borderColor: "var(--border-strong)", background: "var(--surface-2)" }}
        >
          <Icon name="alert" size={14} className="mt-0.5 text-[var(--accent)]" />
          <span className="flex-1">{notice}</span>
          <button className="btn btn-ghost btn-sm" onClick={() => setNotice("")}>关闭</button>
        </div>
      )}

      {/* Filters */}
      <Panel flush>
        <div className="flex flex-wrap items-center gap-2 p-2.5">
          <div className="relative" style={{ minWidth: 240, flex: "1 1 260px" }}>
            <Icon name="search" size={13} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-[var(--muted)]" />
            <input
              className="input"
              style={{ paddingLeft: 26 }}
              placeholder="搜索目标或 Run ID…"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              data-testid="task-search"
            />
          </div>

          <select
            className="select"
            style={{ width: 168 }}
            value={projectID}
            onChange={(e) => setProjectID(e.target.value)}
            data-testid="filter-project"
          >
            <option value="">全部项目</option>
            {(projects.data?.items ?? []).map((p) => (
              <option key={p.id} value={p.id}>{p.name}</option>
            ))}
          </select>

          <select
            className="select"
            style={{ width: 140 }}
            value={status}
            onChange={(e) => setStatus(e.target.value)}
            data-testid="filter-status"
          >
            <option value="">全部状态</option>
            {["RUNNING", "CREATED", "COMPLETED", "PARTIAL", "FAILED", "CANCELLED"].map((s) => (
              <option key={s} value={s}>{s}</option>
            ))}
          </select>

          {(query || projectID || status) && (
            <Button
              size="sm"
              variant="ghost"
              onClick={() => { setQuery(""); setProjectID(""); setStatus(""); }}
            >
              清除筛选
            </Button>
          )}

          <span className="muted ml-auto text-xs" data-testid="task-count">
            {rows.length} / {runs.data?.page.total ?? 0} 条
          </span>
        </div>
      </Panel>

      {runs.error ? (
        <ErrorBox message={runs.error} onRetry={runs.reload} />
      ) : !runs.data ? (
        <Loading rows={6} />
      ) : rows.length === 0 ? (
        <Empty
          label={query || projectID || status ? "没有匹配的任务。" : "还没有任务。"}
          hint={query || projectID || status ? "试清除筛选条件。" : "新建一个任务开始。"}
          action={<Link href="/tasks/new/" className="btn btn-sm btn-primary">新建任务</Link>}
        />
      ) : (
        <Panel flush>
          <table className="table" data-testid="tasks-table">
            <thead>
              <tr>
                <th style={{ width: 104 }}>状态</th>
                <th>目标</th>
                <th style={{ width: 128 }}>项目</th>
                <th style={{ width: 78, cursor: "pointer" }} onClick={() => toggleSort("round_count")}>
                  轮数 {sort === "round_count" && (asc ? "↑" : "↓")}
                </th>
                <th style={{ width: 78, cursor: "pointer" }} onClick={() => toggleSort("tool_call_count")}>
                  工具 {sort === "tool_call_count" && (asc ? "↑" : "↓")}
                </th>
                <th style={{ width: 132, cursor: "pointer" }} onClick={() => toggleSort("created_at")}>
                  创建时间 {sort === "created_at" && (asc ? "↑" : "↓")}
                </th>
                <th style={{ width: 150 }}>操作</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => {
                const terminal = isTerminalRun(r.status);
                const paused = r.control_state === "PAUSED";
                const cancelled = r.control_state === "CANCELLED";
                return (
                  <tr key={r.id} data-testid="task-row">
                    <td>
                      <StatusBadge status={r.status} />
                    </td>
                    <td>
                      <Link href={`/tasks/detail/?id=${r.id}`} className="link">
                        {truncate(r.goal, 96)}
                      </Link>
                      <div className="muted mono text-[10.5px]">{r.id}</div>
                    </td>
                    <td className="muted text-xs">
                      {present(r.project_id)}
                    </td>
                    <td className="mono muted">{r.round_count}</td>
                    <td className="mono muted">{r.tool_call_count}</td>
                    <td className="muted text-xs">{fmtWhen(r.created_at)}</td>
                    <td>
                      <div className="flex gap-1">
                        <Button size="sm" variant="ghost" onClick={() => setControlTarget({ run: r, action: paused ? "resume" : "pause" })}
                          disabled={cancelled} title={cancelled ? "已取消的 Run 不可暂停/恢复" : undefined}>
                          {paused ? "恢复" : "暂停"}
                        </Button>
                        <Button
                          size="sm"
                          variant="ghost"
                          disabled={cancelled}
                          onClick={() => setControlTarget({ run: r, action: "cancel" })}
                          title={terminal ? "Run 已结束；取消仍会记录控制状态" : undefined}
                        >
                          取消
                        </Button>
                        <Button
                          size="sm"
                          variant="ghost"
                          onClick={() => { setEditTarget(r); setEditGoal(r.goal); }}
                          title="编辑目标"
                          data-testid="run-edit"
                        >
                          编辑
                        </Button>
                        <Button
                          size="sm"
                          variant="ghost"
                          onClick={() => setDeleteTarget(r)}
                          title="删除任务及其全部数据"
                          data-testid="run-remove"
                        >
                          删除
                        </Button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </Panel>
      )}

      <InlineNote tone="info">
        状态列使用后端真实状态（CREATED / RUNNING / PARTIAL / COMPLETED / FAILED / CANCELLED），
        控制状态（CONTROL_STATE）独立于执行状态，在运行工作区中单独展示。
      </InlineNote>

      <Dialog
        open={controlTarget !== null}
        title={
          controlTarget?.action === "cancel" ? "确认取消运行"
          : controlTarget?.action === "pause" ? "确认暂停运行"
          : "确认恢复运行"
        }
        onClose={() => setControlTarget(null)}
        testid="control-dialog"
        footer={
          <>
            <Button variant="ghost" onClick={() => setControlTarget(null)} disabled={busy}>取消</Button>
            <Button
              variant={controlTarget?.action === "cancel" ? "danger" : "primary"}
              onClick={runControl}
              disabled={busy}
              testid="control-confirm"
            >
              {busy ? "提交中…" : "确认"}
            </Button>
          </>
        }
      >
        {controlTarget && (
          <div className="space-y-2 text-xs">
            <div className="mono muted">{controlTarget.run.id}</div>
            <div>{truncate(controlTarget.run.goal, 240)}</div>
            {controlTarget.action === "cancel" && (
              <InlineNote tone="warn">
                取消是最终的：取消后不可恢复。已发出的审批也不会重新生效。
              </InlineNote>
            )}
            {controlTarget.action === "pause" && (
              <InlineNote>暂停只停止派发新任务；已在执行的 Worker 会完成当前步骤。</InlineNote>
            )}
          </div>
        )}
      </Dialog>

      <Dialog
        open={editTarget !== null}
        title="编辑任务目标"
        onClose={() => setEditTarget(null)}
        testid="run-edit-dialog"
        footer={
          <>
            <Button variant="ghost" onClick={() => setEditTarget(null)} disabled={busy}>取消</Button>
            <Button
              variant="primary"
              disabled={busy || !editGoal.trim()}
              onClick={async () => {
                if (!editTarget) return;
                setBusy(true);
                try {
                  await api.updateRun(editTarget.id, { goal: editGoal.trim() });
                  setEditTarget(null);
                  runs.reload();
                  setNotice("目标已更新。");
                } catch (e) {
                  setNotice(describeError(e));
                } finally {
                  setBusy(false);
                }
              }}
              testid="run-edit-save"
            >
              {busy ? "保存中…" : "保存"}
            </Button>
          </>
        }
      >
        {editTarget && (
          <div className="space-y-2">
            <div className="mono muted text-[10.5px]">{editTarget.id}</div>
            <textarea
              className="input w-full"
              rows={4}
              value={editGoal}
              onChange={(e) => setEditGoal(e.target.value)}
              data-testid="run-goal-input"
            />
            <InlineNote>
              只改目标的<strong>文字</strong>。已发生的执行、证据与漏洞不受影响，也不会重跑。
            </InlineNote>
          </div>
        )}
      </Dialog>

      <Dialog
        open={deleteTarget !== null}
        title="确认删除任务"
        onClose={() => setDeleteTarget(null)}
        testid="run-delete-dialog"
        footer={
          <>
            <Button variant="ghost" onClick={() => setDeleteTarget(null)} disabled={busy}>取消</Button>
            <Button
              variant="danger"
              disabled={busy}
              onClick={async () => {
                if (!deleteTarget) return;
                setBusy(true);
                try {
                  await api.deleteRun(deleteTarget.id);
                  setDeleteTarget(null);
                  runs.reload();
                  setNotice("任务已删除。");
                } catch (e) {
                  setNotice(describeError(e));
                } finally {
                  setBusy(false);
                }
              }}
              testid="run-delete-confirm"
            >
              {busy ? "删除中…" : "确认删除"}
            </Button>
          </>
        }
      >
        {deleteTarget && (
          <div className="space-y-2 text-xs">
            <div className="mono muted">{deleteTarget.id}</div>
            <div>{truncate(deleteTarget.goal, 200)}</div>
            <InlineNote tone="warn">
              将永久删除该任务的<strong>全部运行记录、漏洞、证据与图数据</strong>。此操作不可撤销。
            </InlineNote>
          </div>
        )}
      </Dialog>
    </div>
  );



}
