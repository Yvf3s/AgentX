"use client";
// Reasoning: what each agent actually thought, step by step.
//
// WHY THIS EXISTS
// ---------------
// The execution trace shows tool CALLS — what the system did. It does not show what an agent
// concluded before doing it. Those steps were journaled all along as step.agent events
// (objective / hypothesis / decision / summary) but were only reachable by filtering the raw
// event stream, which is reading the journal rather than reading a chain of thought.
//
// The data is assembled SERVER-side from the same events the trace uses, so the two views can
// never disagree about what happened.

import { useState } from "react";
import { api, type AgentReasoning } from "@/lib/api";
import { useResource } from "@/lib/hooks";
import { Badge, Panel } from "@/components/ui";
import { Empty, InlineNote, Loading } from "@/components/states";
import { fmtWhen } from "@/lib/format";

const AGENT_LABEL: Record<string, string> = {
  main: "MainAgent",
  planner: "Planner",
  worker: "Worker",
};

export function ReasoningView({ runID }: { runID: string }) {
  const data = useResource((signal) => api.reasoning(runID, { signal }), [runID]);
  const [open, setOpen] = useState<string | null>(null);

  if (data.error) {
    return <InlineNote tone="warn">无法读取推理记录：{String(data.error)}</InlineNote>;
  }
  if (!data.data) return <Loading rows={4} />;

  const agents = data.data.agents;
  if (agents.length === 0) {
    return (
      <Empty
        label="还没有推理记录。"
        hint="每个 Agent 的每个步骤都会在这里按顺序展开。"
      />
    );
  }

  return (
    <div className="space-y-2" data-testid="reasoning-view">
      {agents.map((a) => (
        <AgentReasoningCard
          key={a.agent}
          agent={a}
          open={open === a.agent}
          onToggle={() => setOpen(open === a.agent ? null : a.agent)}
        />
      ))}
    </div>
  );
}

function AgentReasoningCard({
  agent,
  open,
  onToggle,
}: {
  agent: AgentReasoning;
  open: boolean;
  onToggle: () => void;
}) {
  const label = AGENT_LABEL[agent.agent] ?? agent.agent;
  return (
    <Panel
      flush
      title={`${label} · ${agent.steps.length} 步`}
      testid={`reasoning-${agent.agent}`}
    >
      <div className="panel-body space-y-2">
        <div className="flex flex-wrap items-center gap-2 text-[11px]">
          <Badge tone="neutral">{agent.model_turns} 次模型调用</Badge>
          <Badge tone="neutral">{agent.tool_calls} 次工具调用</Badge>
          <button className="link ml-auto" onClick={onToggle} data-testid={`reasoning-toggle-${agent.agent}`}>
            {open ? "收起" : "展开全部"}
          </button>
        </div>

        {agent.steps.length === 0 ? (
          <InlineNote>该 Agent 还没有记录任何推理步骤。</InlineNote>
        ) : (
          <ol className="space-y-2">
            {(open ? agent.steps : agent.steps.slice(0, 4)).map((st) => (
              <li key={st.seq} className="panel-flat px-2.5 py-2">
                <div className="flex flex-wrap items-center gap-1.5 text-[10.5px]">
                  <span className="mono muted">#{st.seq}</span>
                  {st.phase && <Badge tone="neutral">{st.phase}</Badge>}
                  {st.round !== undefined && st.round > 0 && (
                    <span className="muted">轮次 {st.round}</span>
                  )}
                  {st.task_key && <span className="mono muted">{st.task_key}</span>}
                  <span className="muted ml-auto">{fmtWhen(st.at)}</span>
                </div>
                {st.objective && (
                  <div className="mt-1 text-[11px]">
                    <span className="t-label">目标</span>{" "}
                    <span style={{ color: "var(--text-secondary)" }}>{st.objective}</span>
                  </div>
                )}
                {st.hypothesis && st.hypothesis !== st.objective && (
                  <div className="mt-0.5 text-[11px]">
                    <span className="t-label">假设</span>{" "}
                    <span style={{ color: "var(--text-secondary)" }}>{st.hypothesis}</span>
                  </div>
                )}
                {st.decision && (
                  <div className="mt-0.5 text-[11px]">
                    <span className="t-label">判断</span>{" "}
                    <span style={{ color: "var(--text-primary)" }}>{st.decision}</span>
                  </div>
                )}
                {st.next_action && st.next_action.length > 0 && (
                  <div className="mt-0.5 flex flex-wrap items-center gap-1 text-[10.5px]">
                    <span className="t-label">下一步</span>
                    {st.next_action.map((n) => (
                      <span key={n} className="mono" style={{ color: "var(--text-tertiary)" }}>{n}</span>
                    ))}
                  </div>
                )}
                {st.summary && (
                  <div className="mt-0.5 text-[11px]">
                    <span className="t-label">小结</span>{" "}
                    <span style={{ color: "var(--text-secondary)" }}>{st.summary}</span>
                  </div>
                )}
              </li>
            ))}
          </ol>
        )}
        {!open && agent.steps.length > 4 && (
          <InlineNote>还有 {agent.steps.length - 4} 步，点「展开全部」查看。</InlineNote>
        )}
      </div>
    </Panel>
  );
}
