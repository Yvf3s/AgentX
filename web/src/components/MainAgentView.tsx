"use client";
// MainAgent view: what the agent understood, what it was told, and what it reported.
//
// The conversation is a real `run_messages` thread. The structured intent is the
// `intent.confirmed` record. The final report is the MainAgent's closing message. Nothing
// here is reconstructed: if the operator sent no message, the thread says so.

import { useState } from "react";
import type { RunDetail } from "@/lib/api";
import { Badge, Button, Panel } from "./ui";
import { Empty, InlineNote } from "./states";
import { fmtWhen } from "@/lib/format";

export function MainAgentView({
  detail,
  message,
  onMessageChange,
  onSend,
  busy,
  canSend,
}: {
  detail: RunDetail;
  message: string;
  onMessageChange: (v: string) => void;
  onSend: () => void;
  busy: boolean;
  canSend: boolean;
}) {
  const intent = detail.intent;
  const messages = detail.messages;

  // The operator's own turns vs the agent's, so the thread reads as a conversation.
  const closing = [...messages].reverse().find((m) => m.role === "main_agent");

  return (
    <div className="space-y-2" data-testid="mainagent-view">
      <Panel flush title="用户任务与结构化意图" testid="mainagent-intent">
        <div className="panel-body space-y-2">
          <div>
            <div className="t-label mb-0.5">原始任务描述</div>
            <pre className="pre m-0" style={{ maxHeight: 120 }}>
              {detail.run.goal}
            </pre>
          </div>

          {!intent ? (
            <InlineNote tone="warn">
              结构化意图尚未记录。MainAgent 在运行开始时解析目标并写入 intent.confirmed；没有这条记录就不展示任何推断。
            </InlineNote>
          ) : (
            <div className="grid gap-2 md:grid-cols-2">
              <IntentBlock label="目标 (Goals)" items={intent.goals} />
              <IntentBlock label="约束 (Constraints)" items={intent.constraints} />
              <IntentBlock label="验收标准" items={intent.success_criteria} />
              <IntentBlock label="命名目标 (Targets)" items={intent.targets} mono />
              <IntentBlock
                label="被拒绝的目标"
                items={intent.rejected_targets}
                tone="err"
                note="不在服务端授权范围内，平台不会对其发起任何请求。"
              />
              <IntentBlock
                label="未知项"
                items={intent.unknowns}
                tone="warn"
                note="存在未知项时，MainAgent 应停下等待澄清而不是继续规划。"
              />
            </div>
          )}
        </div>
      </Panel>

      <Panel flush title="对话" testid="mainagent-chat">
        <div className="scroll-y p-2" style={{ maxHeight: 320 }}>
          {messages.length === 0 ? (
            <Empty label="暂无对话记录。" hint="MainAgent 与操作员的往来消息保存在 run_messages。" />
          ) : (
            <div className="space-y-2">
              {messages.map((m) => (
                <div key={m.id} data-testid="chat-message">
                  <div className="mb-0.5 flex items-center gap-1.5">
                    <Badge tone={m.role === "operator" || m.role === "user" ? "accent" : "neutral"}>
                      {m.role}
                    </Badge>
                    <span className="muted text-[10px]">{fmtWhen(m.created_at)}</span>
                  </div>
                  <div className="whitespace-pre-wrap text-[11.5px]" style={{ color: "var(--text-secondary)" }}>
                    {m.content}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
        <div className="flex gap-1.5 border-t p-2" style={{ borderColor: "var(--border)" }}>
          <input
            className="input flex-1"
            placeholder={canSend ? "向 MainAgent 追加要求…" : "Run 已终止，不再接受新消息"}
            value={message}
            onChange={(e) => onMessageChange(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && !e.shiftKey && canSend && onSend()}
            disabled={busy || !canSend}
            data-testid="message-input"
          />
          <Button variant="primary" size="sm" onClick={onSend} disabled={busy || !canSend || !message.trim()} testid="send-message">
            发送
          </Button>
        </div>
        <InlineNote>
          消息经后端 API 交付给 MainAgent，**不会**改变授权范围或代码侧硬上限。终态 Run 拒绝新消息（后端返回 409）。
        </InlineNote>
      </Panel>

      {closing && (
        <Panel flush title="MainAgent 最终汇报" testid="mainagent-report">
          <div className="panel-body">
            <div className="whitespace-pre-wrap text-[11.5px]" style={{ color: "var(--text-secondary)" }}>
              {closing.content}
            </div>
            <InlineNote>这是 MainAgent 自己的收尾文本；可核对的事实见执行轨迹与 Worker 汇报。</InlineNote>
          </div>
        </Panel>
      )}
    </div>
  );
}

function IntentBlock({
  label,
  items,
  mono,
  tone,
  note,
}: {
  label: string;
  items?: string[];
  mono?: boolean;
  tone?: "warn" | "err";
  note?: string;
}) {
  if (!items || items.length === 0) return null;
  const color = tone === "err" ? "var(--err)" : tone === "warn" ? "var(--warn)" : "var(--text-secondary)";
  return (
    <div>
      <div className="t-label mb-0.5">{label}</div>
      <ul style={{ listStyle: "disc", paddingLeft: 14 }}>
        {items.map((it, i) => (
          <li key={i} className={mono ? "mono text-[11px]" : "text-[11px]"} style={{ color }}>
            {it}
          </li>
        ))}
      </ul>
      {note && <InlineNote tone={tone === "warn" ? "warn" : "neutral"}>{note}</InlineNote>}
    </div>
  );
}