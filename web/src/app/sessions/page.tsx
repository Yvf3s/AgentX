"use client";
// Sessions: the agent conversations.
//
// A "session" is a run. The list is the entry point to the workspace, where the three agents
// (MainAgent, Planner, Worker) each stream their full reasoning and tool activity.

import Link from "next/link";
import { useMemo, useState } from "react";
import { api, type Run } from "@/lib/api";
import { useResource } from "@/lib/hooks";
import { fmtWhen, truncate } from "@/lib/format";
import { Badge, Panel } from "@/components/ui";
import { Empty, InlineNote, Loading, StatusBadge } from "@/components/states";
import { Icon } from "@/components/Icon";
import { useTopbar } from "@/components/Topbar";

export default function SessionsPage() {
  const [query, setQuery] = useState("");
  const [status, setStatus] = useState("");
  const runs = useResource(
    (signal) => api.listRuns({ status: status || undefined, limit: 200 }, { signal }),
    [status],
  );

  const rows = useMemo(() => {
    const items = runs.data?.items ?? [];
    const q = query.trim().toLowerCase();
    if (!q) return items;
    return items.filter(
      (r) => r.goal.toLowerCase().includes(q) || r.id.toLowerCase().includes(q),
    );
  }, [runs.data, query]);

  useTopbar({ onRefresh: runs.reload, refreshing: runs.loading });

  return (
    <div className="space-y-4" data-testid="sessions">
      <div className="flex items-end justify-between gap-3">
        <div>
          <h1 className="t-page">会话</h1>
          <p className="t-small mt-0.5">
            每个会话是一次运行。点进去可以按 Agent 查看它的完整流式过程：思维链、工具调用与输出。
          </p>
        </div>
        <Link href="/tasks/new/" className="btn btn-primary">
          <Icon name="play" size={13} /> 新建会话
        </Link>
      </div>

      <Panel flush>
        <div className="flex items-center gap-2 p-2.5">
          <div className="relative flex-1">
            <Icon name="search" size={13} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-[var(--muted)]" />
            <input
              className="input"
              style={{ paddingLeft: 26 }}
              placeholder="搜索目标或会话 ID…"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              data-testid="session-search"
            />
          </div>
          <select className="select" value={status} onChange={(e) => setStatus(e.target.value)} data-testid="session-status">
            <option value="">全部状态</option>
            {["RUNNING", "COMPLETED", "PARTIAL", "FAILED", "CANCELLED", "PAUSED"].map((s) => (
              <option key={s} value={s}>{s}</option>
            ))}
          </select>
          <span className="muted text-xs">{rows.length} 个会话</span>
        </div>
      </Panel>

      {runs.error ? (
        <InlineNote tone="warn">无法读取会话：{String(runs.error)}</InlineNote>
      ) : !runs.data ? (
        <Loading rows={5} />
      ) : rows.length === 0 ? (
        <Empty
          label={query ? "没有匹配的会话。" : "还没有会话。"}
          hint={query ? "清除搜索条件试试。" : "点「新建会话」开始一次运行。"}
        />
      ) : (
        <div className="space-y-2">
          {rows.map((r) => (
            <SessionRow key={r.id} run={r} />
          ))}
        </div>
      )}
    </div>
  );
}

function SessionRow({ run }: { run: Run }) {
  return (
    <Panel flush className="transition-colors hover:border-[var(--border-strong)]" testid="session-row">
      <div className="panel-body">
        <div className="flex items-start gap-2">
          <Icon name="tasks" size={14} className="mt-0.5 text-[var(--accent)]" />
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2">
              <Link
                href={`/tasks/detail/?id=${encodeURIComponent(run.id)}`}
                className="link text-sm font-medium"
              >
                {truncate(run.goal, 90)}
              </Link>
              <StatusBadge status={run.status} />
            </div>
            <div className="mono muted mt-0.5 text-[10.5px]">
              {run.id} · {fmtWhen(run.created_at)} · {run.round_count} 轮 · {run.tool_call_count} 工具
            </div>
          </div>
          <div className="flex shrink-0 gap-1">
            {[
              { agent: "main", label: "Main" },
              { agent: "planner", label: "Planner" },
              { agent: "worker", label: "Worker" },
            ].map((a) => (
              <Link
                key={a.agent}
                href={`/tasks/detail/?id=${encodeURIComponent(run.id)}&agent=${a.agent}`}
                className="btn btn-sm"
                data-testid={`session-open-${a.agent}`}
              >
                {a.label}
              </Link>
            ))}
          </div>
        </div>
      </div>
    </Panel>
  );
}
