"use client";
// Task Workspace — the multi-agent execution cockpit.
//
// Layout (desktop): Agent Navigator | Execution Timeline / agent view | Run Context.
// Narrow: both side panels become drawers; the timeline keeps the space.
//
// ## The three design decisions that matter
//
// 1. THE TIMELINE IS THE DEFAULT VIEW. Opening a run shows what the team is doing, not a
//    chat box. Chat is one agent's view, reachable from the navigator.
// 2. ONE PRIMARY STATUS. A run has exactly one lifecycle badge, derived from status +
//    control_state (lib/runstatus.ts). The old header showed "COMPLETED · ACTIVE".
// 3. NEW EVENTS DO NOT YANK THE VIEW. When following is off, arrivals are counted in a
//    banner and the operator jumps when they choose. Auto-scroll only runs while following.

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import {
  api,
  isTerminalRun,
  type ControlResult,
  type Event,
  type Evidence,
  type Finding,
  type RunDetail,
  type Trace,
} from "@/lib/api";
import { describeError, useLatestRef, useResource, useSearchParam } from "@/lib/hooks";
import { useSession } from "@/lib/session";
import { openRunStream, asRecord } from "@/lib/sse";
import { lifecycleOf, runElapsedMs } from "@/lib/runstatus";
import { countToolOutcomes, traceEventsFromTrace } from "@/lib/trace";
import { Badge, Button, ConfirmButton, cx } from "@/components/ui";
import { ErrorBox, Loading } from "@/components/states";
import { Icon } from "@/components/Icon";
import { useTopbar } from "@/components/Topbar";
import { type Selection } from "@/components/AgentNavigator";
import { WorkspaceNav, type WorkspaceView } from "@/components/WorkspaceNav";
import { WorkspaceSection } from "@/components/WorkspaceSection";
import { ExecutionTimeline } from "@/components/ExecutionTimeline";
import { PlannerView } from "@/components/PlannerView";
import { MainAgentView } from "@/components/MainAgentView";
import { RunContextPanel } from "@/components/RunContextPanel";
import { fmtDuration } from "@/lib/format";
import type { TraceCategory } from "@/lib/trace";

const HISTORY_LIMIT = 200;

// SECTION_TITLE names the six non-agent panels of a session.
const SECTION_TITLE: Record<string, string> = {
  overview: "总览",
  findings: "发现",
  retest: "复测",
  surface: "攻击面",
  approvals: "拦截审批",
  report: "报告",
};

export default function WorkspacePage() {
  const { state: sessionState } = useSession();
  const runID = useSearchParam("id");

  // The URL decides which agent opens, because the sidebar's per-agent links carry it.
  // Without this, clicking "Planner" in the sidebar landed on the workspace and showed the
  // default view instead — the link looked broken.
  const agentParam = useSearchParam("agent");
  const initialSelection: Selection =
    agentParam === "planner"
      ? { kind: "planner" }
      : agentParam === "worker"
        ? { kind: "worker", taskKey: "" }
        : agentParam === "main"
          ? { kind: "main" }
          : { kind: "trace" };
  const [selection, setSelection] = useState<Selection>(initialSelection);
  // wsView says which panel the workspace's left nav has selected. It is separate from
  // `selection` because the six non-agent sections are not agent views: conflating them would
  // make "发现" look like a fourth agent.
  const [wsView, setWsView] = useState<WorkspaceView>(
    initialSelection.kind === "trace" || initialSelection.kind === "main" || initialSelection.kind === "planner"
      ? { kind: "agent", selection: initialSelection }
      : { kind: "agent", selection: initialSelection },
  );
  const [events, setEvents] = useState<Event[]>([]);
  const [live, setLive] = useState(false);
  const [now, setNow] = useState(() => Date.now());
  const [message, setMessage] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);

  // Timeline controls. Default view = the execution timeline.
  const [mode, setMode] = useState<"unified" | "swimlane">("unified");
  const [category, setCategory] = useState<TraceCategory | "all">("all");
  const [lane, setLane] = useState("all");
  const [autoFollow, setAutoFollow] = useState(true);
  const [unseen, setUnseen] = useState(0);

  // Responsive drawers.
  const [leftOpen, setLeftOpen] = useState(false);
  const [rightOpen, setRightOpen] = useState(false);

  const scrollRef = useRef<HTMLDivElement | null>(null);

  const detail = useResource(
    (signal) => (runID ? api.getRun(runID, { signal }) : Promise.reject(new Error("缺少运行 ID"))),
    [runID],
  );
  const trace = useResource(
    (signal) => (runID ? api.trace(runID, { signal }) : Promise.resolve(null)),
    [runID],
  );
  const findings = useResource(
    (signal) => (runID ? api.findings(runID, { signal }) : Promise.resolve(null)),
    [runID],
  );
  const evidence = useResource(
    (signal) => (runID ? api.evidence(runID, { signal }) : Promise.resolve(null)),
    [runID],
  );

  useEffect(() => {
    if (!runID || sessionState !== "ready") return;
    let cancelled = false;
    api
      .events(runID, HISTORY_LIMIT)
      .then((list) => {
        if (!cancelled) setEvents(list.items);
      })
      .catch(() => {
        /* the stream and the trace still give a usable view */
      });
    return () => {
      cancelled = true;
    };
  }, [runID, sessionState]);

  const d: RunDetail | null = detail.data;
  // The workers this run actually has, so the tree matches the task board rather than
  // inventing nodes. A run with no tasks shows no worker children.
  const workerAgents = useMemo(
    () =>
      (d?.tasks ?? []).map((t) => ({
        key: t.key,
        label: t.key,
        status: t.status,
      })),
    [d?.tasks],
  );

  const terminal = d ? isTerminalRun(d.run.status) : false;
  const info = useMemo(() => (d ? lifecycleOf(d.run) : null), [d]);

  // Coalesced refresh; the trace and artifacts ride along so a new step appears at once.
  const latest = useLatestRef({ detail, trace, findings, evidence });
  const pendingRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const refreshAll = useCallback(() => {
    if (pendingRef.current) return;
    pendingRef.current = setTimeout(() => {
      pendingRef.current = null;
      const cur = latest.current;
      cur.detail.reload();
      cur.trace.reload();
      cur.findings.reload();
      cur.evidence.reload();
    }, 400);
  }, [latest]);

  // The newest `autoFollow`, readable from the stream handler without re-subscribing it.
  const followingRef = useLatestRef(autoFollow);

  // The stream: append by seq (dedupe), never re-sort, never interrupt reading.
  useEffect(() => {
    if (!runID || sessionState !== "ready") return;
    const close = openRunStream(runID, {
      onEvent: (m) => {
        if (m.event === "open" || m.event === "snapshot" || m.event === "close") return;
        const rec = asRecord(m.data);
        const seq = Number(rec["seq"] ?? m.id ?? 0);
        if (!Number.isFinite(seq) || seq <= 0) return;
        setEvents((prev) => {
          if (prev.some((p) => p.seq === seq)) return prev; // duplicate delivery
          return [...prev, {
            id: Number(rec["id"] ?? 0),
            run_id: runID,
            seq,
            kind: m.event,
            payload: rec["payload"] ?? rec,
            created_at: String(rec["created_at"] ?? new Date().toISOString()),
          }].sort((a, b) => a.seq - b.seq);
        });
        // Count arrivals for the banner only while the operator is reading history.
        setUnseen((n) => (followingRef.current ? 0 : n + 1));
        refreshAll();
      },
      onSnapshot: () => {
        api.events(runID, HISTORY_LIMIT).then((l) => setEvents(l.items)).catch(() => {});
        refreshAll();
      },
      onOpen: () => setLive((v) => (v ? v : true)),
      onClose: () => {
        setLive((v) => (v ? false : v));
        refreshAll();
      },
      onError: () => setLive((v) => (v ? false : v)),
    });
    return close;
    // Following is read through followingRef inside the handler; subscribing on its change
    // would tear down and reopen the stream on every toggle.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [runID, sessionState, refreshAll]);

  // Turning following back on clears the counter at the point the operator does it.
  const changeFollow = useCallback((v: boolean) => {
    setAutoFollow(v);
    if (v) setUnseen(0);
  }, []);

  // Auto-scroll only while following.
  useEffect(() => {
    if (!autoFollow) return;
    const el = scrollRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [events.length, autoFollow]);

  useEffect(() => {
    if (terminal) return;
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, [terminal]);

  useEffect(() => {
    if (terminal || !runID) return;
    const t = setInterval(() => refreshAll(), 6000);
    return () => clearInterval(t);
  }, [terminal, runID, refreshAll]);

  // Statistics come from the TRACE, not from the timeline window.
  //
  // /events returns the FIRST `limit` rows by seq, so on a long run the timeline holds only
  // the beginning. Tallying outcome counts from that window would sit next to the
  // authoritative run.tool_call_count and disagree with it (e.g. "工具调用 350" beside
  // "ALLOW 40"). The trace endpoint reads a much larger window and REPORTS truncation, so the
  // panel can label what it could not see.
  const traceEvents = useMemo(() => (trace.data ? traceEventsFromTrace(trace.data) : events), [trace.data, events]);
  const stats = useMemo(() => countToolOutcomes(traceEvents), [traceEvents]);
  const statsWindow: "complete" | "truncated" = trace.data ? (trace.data.truncated ? "truncated" : "complete") : "truncated";

  // The timeline can only show what /events returned; say so when the journal is longer.
  const timelineWindowed = useMemo(() => trace.data !== null && trace.data.events.length > events.length, [trace.data, events]);
  const elapsed = d ? runElapsedMs(d.run, now, !terminal) : undefined;

  const control = async (fn: () => Promise<ControlResult>, describe: (r: ControlResult) => string) => {
    setBusy(true);
    setNotice("");
    try {
      const res = await fn();
      setNotice(describe(res));
      detail.reload();
    } catch (e) {
      setNotice(describeError(e));
    } finally {
      setBusy(false);
    }
  };

  const send = async () => {
    const content = message.trim();
    if (!content) return;
    setBusy(true);
    setNotice("");
    try {
      await api.sendMessage(runID, content);
      setMessage("");
      detail.reload();
    } catch (e) {
      setNotice(describeError(e));
    } finally {
      setBusy(false);
    }
  };

  useTopbar({
    live,
    onRefresh: () => {
      detail.reload();
      trace.reload();
      findings.reload();
      evidence.reload();
    },
    refreshing: detail.loading,
  });

  if (!runID) {
    if (sessionState !== "ready") return <Loading rows={4} />;
    return <ErrorBox message="缺少运行 ID。请从任务列表打开一个运行。" />;
  }
  if (detail.error) return <ErrorBox message={detail.error} onRetry={detail.reload} />;
  if (!d || !info) return <Loading rows={6} label="加载运行状态…" />;

  const run = d.run;
  const findingsList: Finding[] = findings.data?.items ?? [];
  const evidenceList: Evidence[] = evidence.data?.items ?? [];
  const activeWorkers = d.tasks.filter((t) => t.status === "RUNNING").length;

  return (
    <div className="flex h-[calc(100vh-var(--header-h)-40px)] min-h-[560px] flex-col gap-2" data-testid="run-workspace">
      {/* ---------- Run header ---------- */}
      <header className="panel-flat px-3 py-2" data-testid="run-header">
        <div className="flex flex-wrap items-start gap-2">
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-1.5">
              {/* ONE primary lifecycle badge. Control state is a modifier, not a peer. */}
              <Badge tone={info.tone} dot testid="run-status">
                {info.label}
              </Badge>
              {info.modifier && (
                <Badge tone={info.modifier.tone} title={info.modifier.description} testid="run-status-modifier">
                  {info.modifier.text}
                </Badge>
              )}
              {activeWorkers > 0 && (
                <Badge tone="accent" dot live>
                  {activeWorkers} 个 Worker 执行中
                </Badge>
              )}
              <span className={cx("badge", "badge-muted")} title={info.description}>
                {run.id}
              </span>
            </div>
            <h1 className="mt-1 truncate text-[14px] font-semibold" data-testid="run-goal" title={run.goal}>
              {run.goal}
            </h1>
            {run.scope && (
              <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[10.5px]" data-testid="run-origin-header">
                <span className="muted">授权目标</span>
                <span className="mono" style={{ color: "var(--accent-text)" }}>
                  {run.scope.scheme}://{run.scope.host}:{run.scope.port}
                </span>
              </div>
            )}
            <div className="muted mt-0.5 flex flex-wrap gap-x-3 gap-y-0.5 text-[10.5px]">
              <span>创建 {new Date(run.created_at).toLocaleString("zh-CN")}</span>
              <span data-testid="run-elapsed">时长 {elapsed === undefined ? "未知" : fmtDuration(elapsed / 1000)}</span>
              <span>
                预算{" "}
                {d.budget.unlimited ? "不限" : `$${d.budget.ceiling_usd.toFixed(2)}`} · 已用 ${d.budget.spent_usd.toFixed(4)}
              </span>
              <span>
                {d.tasks.length} 个 Worker · {d.progress.percent}% 任务完成
              </span>
              {run.terminal_reason && <span>终止原因 {run.terminal_reason}</span>}
            </div>
          </div>

          {/* Actions: only what the backend supports in this state. */}
          <div className="flex items-center gap-1">
            <Button
              size="sm"
              variant="ghost"
              onClick={() => setLeftOpen((v) => !v)}
              className="xl:hidden"
              title="Agent 导航"
            >
              <Icon name="tasks" size={13} />
            </Button>
            {info.actions.pause && (
              <Button
                size="sm"
                disabled={busy}
                testid="pause"
                onClick={() => control(() => api.pause(runID), () => "已暂停：不再派发新任务；正在执行的一步会完成。")}
              >
                暂停
              </Button>
            )}
            {info.actions.resume && (
              <Button
                size="sm"
                disabled={busy}
                testid="resume"
                onClick={() => control(() => api.resume(runID), () => "已恢复：重新允许派发。")}
              >
                恢复
              </Button>
            )}
            {info.actions.cancel && (
              <ConfirmButton
                size="sm"
                label="取消"
                confirmLabel="确认取消"
                danger
                disabled={busy}
                testid="cancel"
                onConfirm={() =>
                  control(
                    () => api.cancel(runID),
                    (res) =>
                      res.executing === true
                        ? `已发出取消请求：Run 仍在收尾（状态 ${res.status ?? "未知"}）。进行中的调用已请求中止。`
                        : res.executing === false && res.status && isTerminalRun(res.status)
                          ? `取消请求已登记：运行已结束，状态 ${res.status}。`
                          : "已发出取消请求：以状态为准。",
                  )
                }
              />
            )}
            <Button
              size="sm"
              variant="ghost"
              onClick={() => setRightOpen((v) => !v)}
              className="xl:hidden"
              title="Run 上下文"
            >
              <Icon name="evidence" size={13} />
            </Button>
          </div>
        </div>
        {notice && (
          <div className="mt-1.5 rounded px-2 py-1 text-[11px]" style={{ background: "var(--surface-2)" }} data-testid="ws-notice">
            {notice}
          </div>
        )}
      </header>

      {/* ---------- Three columns ---------- */}
      <div className="grid min-h-0 flex-1 gap-2 xl:grid-cols-[minmax(200px,230px)_minmax(0,1fr)_minmax(260px,300px)]">
        {/* Left: navigator (drawer below xl) */}
        <aside
          className={cx(
            "panel-flat min-h-0 overflow-hidden",
            "max-xl:fixed max-xl:left-0 max-xl:top-[var(--header-h)] max-xl:z-30 max-xl:h-[calc(100%-var(--header-h))] max-xl:w-[260px] max-xl:shadow-lg",
            leftOpen ? "max-xl:block" : "max-xl:hidden",
          )}
          data-testid="left-panel"
        >
          <div className="flex items-center gap-1 border-b px-2 py-1.5" style={{ borderColor: "var(--border)" }}>
            <span className="t-label">智能体</span>
            <button className="btn btn-ghost btn-icon ml-auto xl:hidden" onClick={() => setLeftOpen(false)} aria-label="关闭">
              ✕
            </button>
          </div>
          <WorkspaceNav
            view={wsView}
            onChange={(v) => {
              setWsView(v);
              if (v.kind === "agent") {
                setSelection(v.selection);
                setLane("all");
              }
              setLeftOpen(false);
            }}
            agents={workerAgents}
          />
        </aside>

        {/* Centre */}
        <section className="panel-flat flex min-h-0 flex-col overflow-hidden" data-testid="centre-panel">
          <div className="flex items-center gap-1.5 border-b px-2 py-1.5" style={{ borderColor: "var(--border)" }}>
            <span className="t-label">
              {wsView.kind === "section"
                ? SECTION_TITLE[wsView.section]
                : selection.kind === "main"
                ? "MainAgent"
                : selection.kind === "planner"
                  ? "Planner"
                  : selection.kind === "trace"
                    ? "全部 Agent"
                    : `Worker · ${selection.taskKey || "全部"}`}
            </span>
            <div className="ml-auto flex gap-1">
              {wsView.kind === "agent" && (
              <button
                className={cx("btn btn-sm", selection.kind === "trace" && "btn-primary")}
                onClick={() => {
                  setSelection({ kind: "trace" });
                  setWsView({ kind: "agent", selection: { kind: "trace" } });
                  setLane("all");
                }}
                data-testid="view-timeline"
              >
                执行轨迹（全部 Agent）
              </button>
              )}
              <button
                className={cx("btn btn-sm", selection.kind === "worker" && "btn-primary")}
                disabled
                style={{ display: "none" }}
                aria-hidden
              />
            </div>
          </div>

          {wsView.kind === "section" ? (
            <div className="min-h-0 flex-1 overflow-y-auto p-2">
              <WorkspaceSection
                view={wsView}
                detail={d}
                findings={findings.data?.items ?? []}
                evidence={evidence.data?.items ?? []}
                events={events}
              />
            </div>
          ) : selection.kind === "main" || selection.kind === "planner" ? (
            <AgentStream
              detail={d}
              selection={selection}
              events={events}
              trace={trace.data}
              mode={mode}
              onModeChange={setMode}
              categoryFilter={category}
              onCategoryChange={setCategory}
              laneFilter={lane}
              onLaneChange={setLane}
              autoFollow={autoFollow}
              onAutoFollowChange={changeFollow}
              scrollRef={scrollRef}
              chat={{
                message,
                onMessageChange: setMessage,
                onSend: send,
                busy,
                canSend: !terminal,
              }}
            />
          ) : (
            <ExecutionTimeline
              events={events}
              trace={trace.data}
              selection={selection}
              mode={mode}
              onModeChange={setMode}
              categoryFilter={category}
              onCategoryChange={setCategory}
              laneFilter={lane}
              onLaneChange={setLane}
              autoFollow={autoFollow}
              onAutoFollowChange={changeFollow}
              scrollRef={scrollRef}
              indicator={
                <>
                  {timelineWindowed && (
                    <div
                      className="px-2 py-1 text-[10.5px]"
                      style={{ background: "var(--warn-dim)", color: "var(--warn)" }}
                      data-testid="timeline-windowed"
                    >
                      时间线只显示已加载的事件窗口（{events.length} 条）；完整统计见右侧 Run Context。
                    </div>
                  )}
                  {unseen > 0 && (
                  <button
                    className="flex w-full items-center gap-1.5 px-2 py-1 text-[11px]"
                    style={{ background: "var(--accent-dim)", color: "var(--accent-text)" }}
                    onClick={() => changeFollow(true)}
                    data-testid="new-activity"
                  >
                    <Icon name="alert" size={12} />
                    {unseen} 条新活动 · 点击跳到最新
                  </button>
                  )}
                </>
              }
            />
          )}
        </section>

        {/* Right: run context (drawer below xl) */}
        <aside
          className={cx(
            "min-h-0 overflow-y-auto p-0",
            "max-xl:fixed max-xl:right-0 max-xl:top-[var(--header-h)] max-xl:z-30 max-xl:h-[calc(100%-var(--header-h))] max-xl:w-[300px] max-xl:bg-[var(--surface-1)] max-xl:p-2 max-xl:shadow-lg",
            rightOpen ? "max-xl:block" : "max-xl:hidden",
          )}
          data-testid="right-panel"
        >
          <div className="mb-1 flex items-center gap-1 xl:hidden">
            <span className="t-label">Run 上下文</span>
            <button className="btn btn-ghost btn-icon ml-auto" onClick={() => setRightOpen(false)} aria-label="关闭">
              ✕
            </button>
          </div>
          <RunContextPanel
            detail={d}
            stats={stats}
            statsWindow={statsWindow}
            findings={findingsList}
            evidenceCount={evidenceList.length}
            elapsedMs={elapsed}
            selection={selection}
          />
        </aside>
      </div>

      {terminal && (
        <div className="muted flex items-center gap-1.5 text-[10.5px]" data-testid="terminal-note">
          <Icon name="check" size={11} />
          运行已结束（{run.status}）。顶部「{info.label}」是唯一主状态；执行轨迹为历史回放，不再接收实时事件。
        </div>
      )}
      <Link href="/tasks/" className="sr-only">
        返回任务列表
      </Link>
    </div>
  );
}

// AgentStream renders ONE agent's complete stream: its chain of thought, every tool call with
// its arguments and output, and the messages exchanged with it.
//
// WHY THE SUMMARY PANEL SITS ABOVE THE STREAM
// -------------------------------------------
// A chat box alone hides what the agent DID; a plan table alone hides what it THOUGHT. The
// operator asked for the full streaming view of one agent, so the panel that summarises it is
// kept — collapsed and above — and the stream below is the authoritative record.
function AgentStream({
  detail,
  selection,
  events,
  trace,
  mode,
  onModeChange,
  categoryFilter,
  onCategoryChange,
  laneFilter,
  onLaneChange,
  autoFollow,
  onAutoFollowChange,
  scrollRef,
  chat,
}: {
  detail: RunDetail;
  selection: Selection;
  events: Event[];
  trace: Trace | null;
  mode: "unified" | "swimlane";
  onModeChange: (m: "unified" | "swimlane") => void;
  categoryFilter: TraceCategory | "all";
  onCategoryChange: (c: TraceCategory | "all") => void;
  laneFilter: string;
  onLaneChange: (l: string) => void;
  autoFollow: boolean;
  onAutoFollowChange: (v: boolean) => void;
  scrollRef: React.RefObject<HTMLDivElement | null>;
  chat: {
    message: string;
    onMessageChange: (v: string) => void;
    onSend: () => void;
    busy: boolean;
    canSend: boolean;
  };
}) {
  const [summaryOpen, setSummaryOpen] = useState(selection.kind === "main");

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="shrink-0 border-b" style={{ borderColor: "var(--border)" }}>
        <button
          className="flex w-full items-center gap-1.5 px-2 py-1.5 text-left"
          onClick={() => setSummaryOpen((v) => !v)}
          data-testid="agent-summary-toggle"
        >
          <Icon name="chevron" size={11} className={cx("transition-transform", summaryOpen && "rotate-90")} />
          <span className="t-label">
            {selection.kind === "main" ? "意图与对话" : "计划与调度"}
          </span>
          <span className="muted ml-auto text-[10.5px]">
            {summaryOpen ? "收起" : "展开"}
          </span>
        </button>
        {summaryOpen && (
          <div className="max-h-[38vh] overflow-y-auto px-2 pb-2">
            {selection.kind === "main" ? (
              <MainAgentView
                detail={detail}
                message={chat.message}
                onMessageChange={chat.onMessageChange}
                onSend={chat.onSend}
                busy={chat.busy}
                canSend={chat.canSend}
              />
            ) : (
              <PlannerView detail={detail} />
            )}
          </div>
        )}
      </div>

      <div className="min-h-0 flex-1">
        <ExecutionTimeline
          events={events}
          trace={trace}
          selection={selection}
          mode={mode}
          onModeChange={onModeChange}
          categoryFilter={categoryFilter}
          onCategoryChange={onCategoryChange}
          laneFilter={laneFilter}
          onLaneChange={onLaneChange}
          autoFollow={autoFollow}
          onAutoFollowChange={onAutoFollowChange}
          scrollRef={scrollRef}
          indicator={null}
        />
      </div>
    </div>
  );
}
