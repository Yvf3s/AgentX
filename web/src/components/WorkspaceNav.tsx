"use client";
// WorkspaceNav: the workspace's own left panel.
//
// WHY THIS IS NOT THE SIDEBAR
// ---------------------------
// The global sidebar is the product's resource map (总览 / 项目 / 任务 / 攻击面 / 发现 / 证据 /
// 技能 / 审批 / 设置). This panel is scoped to ONE run and answers a different question:
// "inside this session, where am I and which agent am I watching".
//
// The seven entries are the operator's loop within a session:
//
//   会话      the agents of this run — MainAgent, Planner, then the Worker group
//   总览      the run's state, budget and progress
//   证据复核  each verified goal traced back to the observation that proved it
//   发现      the findings this run produced
//   复测      findings that can be verified again
//   攻击面    the assets this run touched
//   拦截审批  what the platform refused, or a human must decide
//   报告      the deliverable for this run
//
// 会话 is the only expandable entry. Its children are the three agents, and clicking one
// opens that agent's COMPLETE stream: chain of thought, every tool call with its arguments and
// output, and the messages exchanged.

import { useState } from "react";
import { Icon, type IconName } from "./Icon";
import { cx } from "./ui";
import type { Selection } from "./AgentNavigator";

type Section = "overview" | "proofs" | "findings" | "retest" | "surface" | "approvals" | "report";

const SECTIONS: Array<{ key: Section; label: string; icon: IconName }> = [
  { key: "overview", label: "总览", icon: "overview" },
  { key: "proofs", label: "证据复核", icon: "evidence" },
  { key: "findings", label: "发现", icon: "findings" },
  { key: "retest", label: "复测", icon: "refresh" },
  { key: "surface", label: "攻击面", icon: "surface" },
  { key: "approvals", label: "拦截审批", icon: "approvals" },
  { key: "report", label: "报告", icon: "report" },
];

export type WorkspaceView = { kind: "agent"; selection: Selection } | { kind: "section"; section: Section };

export function WorkspaceNav({
  view,
  onChange,
  agents,
}: {
  view: WorkspaceView;
  onChange: (v: WorkspaceView) => void;
  /** agents lists the workers this run actually has, so the tree matches the task board. */
  agents: Array<{ key: string; label: string; status: string }>;
}) {
  const [open, setOpen] = useState(true);
  const activeAgent = view.kind === "agent" ? view.selection : null;

  return (
    <div className="flex h-full flex-col" data-testid="workspace-nav">
      <div className="flex-1 overflow-y-auto p-1.5">
        {/* 会话: the agents of this run. */}
        <div className="flex items-center">
          <button
            className="nav-item flex-1"
            onClick={() => {
              setOpen((v) => !v);
              if (view.kind !== "agent") onChange({ kind: "agent", selection: { kind: "trace" } });
            }}
            aria-expanded={open}
            data-testid="ws-nav-sessions"
          >
            <Icon name="tasks" size={15} />
            <span>会话</span>
          </button>
          <button
            className="btn btn-ghost btn-icon"
            onClick={() => setOpen((v) => !v)}
            aria-label={open ? "收起会话" : "展开会话"}
          >
            <Icon name="chevron" size={11} className={cx("transition-transform", open && "rotate-90")} />
          </button>
        </div>

        {open && (
          <div className="ml-3 mt-0.5 space-y-0.5 border-l pl-2" style={{ borderColor: "var(--border)" }}>
            <AgentRow
              label="MainAgent"
              active={activeAgent?.kind === "main"}
              onClick={() => onChange({ kind: "agent", selection: { kind: "main" } })}
              testid="ws-agent-main"
            />
            <AgentRow
              label="Planner"
              active={activeAgent?.kind === "planner"}
              onClick={() => onChange({ kind: "agent", selection: { kind: "planner" } })}
              testid="ws-agent-planner"
            />
            {/* Workers are their own group. They used to sit flat beside MainAgent and Planner,
                which read as three peers — but a worker is a child of a planner task, and a run
                can have several. The group header also replaces the old "Worker（全部）" row,
                which only existed to open a merged stream nobody asked for. */}
            {agents.length > 0 && (
              <div className="pt-1" data-testid="ws-worker-group">
                <div className="t-label px-1 pb-0.5" style={{ fontSize: 10 }}>
                  Worker（{agents.length}）
                </div>
                {agents.map((a) => (
                  <AgentRow
                    key={a.key}
                    label={a.label}
                    status={a.status}
                    active={activeAgent?.kind === "worker" && activeAgent.taskKey === a.key}
                    onClick={() => onChange({ kind: "agent", selection: { kind: "worker", taskKey: a.key } })}
                    testid={`ws-agent-worker-${a.key}`}
                  />
                ))}
              </div>
            )}
          </div>
        )}

        <div className="mt-3 space-y-0.5">
          {SECTIONS.map((s) => {
            const active = view.kind === "section" && view.section === s.key;
            return (
              <button
                key={s.key}
                className="nav-item w-full"
                aria-current={active ? "page" : undefined}
                onClick={() => onChange({ kind: "section", section: s.key })}
                data-testid={`ws-nav-${s.key}`}
              >
                <Icon name={s.icon} size={15} />
                <span>{s.label}</span>
              </button>
            );
          })}
        </div>
      </div>
    </div>
  );
}

function AgentRow({
  label,
  status,
  active,
  onClick,
  testid,
}: {
  label: string;
  status?: string;
  active: boolean;
  onClick: () => void;
  testid?: string;
}) {
  return (
    <button
      className="nav-item w-full"
      aria-current={active ? "page" : undefined}
      onClick={onClick}
      data-testid={testid}
    >
      <Icon name="brain" size={13} />
      <span className="truncate text-[12px]">{label}</span>
      {status && (
        <span className="muted ml-auto text-[9.5px]">{status.slice(0, 4)}</span>
      )}
    </button>
  );
}
