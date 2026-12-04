"use client";
// Proofs: each verified goal traced back to the observation that proved it.
//
// WHAT THIS ANSWERS
// -----------------
// "12 goals verified" is a claim. This panel answers the question behind it: which
// observation proved this one, what did it actually say, and where was it observed?
//
// THE DISTINCTION IT KEEPS
// ------------------------
// The platform can prove things about its OWN records — that a citation resolves, that the
// node carries an excerpt, that it is anchored to an asset, that the proves edge exists.
// It cannot prove that the evidence is sufficient for the conclusion; that stays with the
// operator. So every row reports the trace state and never says "reviewed" or "confirmed".
//
// A goal from a run that predates the anchor feature shows `no_anchor` rather than being
// hidden or silently upgraded: the absence of a link is information, not noise.

import { useResource } from "@/lib/hooks";
import { api, type Proof } from "@/lib/api";
import { fmtWhen, truncate } from "@/lib/format";
import { Badge, Panel } from "@/components/ui";
import { Empty, InlineNote } from "@/components/states";

/** TRACE_COPY is the operator-facing meaning of each trace state. */
const TRACE_COPY: Record<string, { label: string; tone: "ok" | "warn" | "err" | "neutral"; hint: string }> = {
  traceable: {
    label: "可追溯",
    tone: "ok",
    hint: "引用可解析、有观测内容、并关联到资产。结论是否成立仍需你判断。",
  },
  no_anchor: {
    label: "无资产关联",
    tone: "warn",
    hint: "证据存在，但该观测没有关联到任何资产——通常是早于锚点功能的运行。",
  },
  no_excerpt: {
    label: "无观测内容",
    tone: "warn",
    hint: "引用节点存在，但没有记录请求/响应内容，无法据此判断结论。",
  },
  unresolved: {
    label: "引用失效",
    tone: "err",
    hint: "引用的节点在本运行中不存在，可能是历史数据或已被清理。",
  },
  citation_missing: {
    label: "未记录引用",
    tone: "err",
    hint: "目标标为已验证，但没有记录引用哪条证据。",
  },
  not_verified: {
    label: "未验证",
    tone: "neutral",
    hint: "目标仍处于未验证状态，暂无证据可复核。",
  },
};

export function Proofs({ runID }: { runID: string }) {
  const res = useResource((signal) => api.proofs(runID, { signal }), [runID]);

  if (res.loading && !res.data) {
    return <Empty label="正在读取证明链…" />;
  }
  if (res.error) {
    return <Empty label="无法读取证明链。" hint={res.error} />;
  }
  const items = res.data?.items ?? [];
  if (items.length === 0) {
    return <Empty label="本会话还没有登记目标。" hint="目标由 MainAgent 的 set_goals 登记。" />;
  }

  // Only goals that carry a verdict can be reviewed; an open goal is not a gap.
  const judged = items.filter((p) => p.trace !== "not_verified");
  const traceable = judged.filter((p) => p.trace === "traceable").length;
  const gaps = judged.length - traceable;

  return (
    <div className="space-y-2">
      <Panel flush title="证据复核">
        <div className="panel-body space-y-1.5">
          <div className="flex items-baseline gap-2 text-xs">
            <span className="mono" style={{ color: "var(--text)" }}>
              {traceable} / {judged.length}
            </span>
            <span className="muted">个已判定目标可完整追溯</span>
            {gaps > 0 && <Badge tone="warn">{gaps} 个存在缺口</Badge>}
          </div>
          <InlineNote>
            这里只说明平台能证明的事：引用能否解析、是否留下观测内容、是否关联到资产、
            证明边是否存在。<strong>证据是否足以支持结论，仍由你判断。</strong>
          </InlineNote>
        </div>
      </Panel>

      <Panel flush title={`目标（${items.length}）`}>
        <div className="divide-y" style={{ borderColor: "var(--border)" }}>
          {items.map((p) => (
            <ProofRow key={p.goal_seq} proof={p} />
          ))}
        </div>
      </Panel>
    </div>
  );
}

function ProofRow({ proof }: { proof: Proof }) {
  const copy = TRACE_COPY[proof.trace] ?? {
    label: proof.trace,
    tone: "neutral" as const,
    hint: "",
  };
  const showEvidence = proof.trace !== "not_verified";

  return (
    <div className="panel-body space-y-1.5">
      <div className="flex flex-wrap items-center gap-2">
        <Badge tone={copy.tone}>{copy.label}</Badge>
        <span className="text-xs font-medium">{truncate(proof.goal_key, 90)}</span>
        {proof.required && <Badge tone="neutral">必需</Badge>}
        <span className="mono muted ml-auto text-[10px]">目标 #{proof.goal_seq}</span>
      </div>

      {proof.note && (
        <div className="text-[11px]" style={{ color: "var(--muted)" }}>
          {proof.note}
        </div>
      )}

      {showEvidence && proof.source && (
        <div className="space-y-1 rounded border p-2" style={{ borderColor: "var(--border)" }}>
          <div className="flex flex-wrap items-center gap-2 text-[10px]">
            <span className="muted">引用</span>
            <span className="mono">{proof.source.kind}</span>
            <span className="mono muted">#{proof.source.seq}</span>
            {proof.source.confidence && <Badge tone="neutral">{proof.source.confidence}</Badge>}
            <span className="muted ml-auto">{fmtWhen(proof.source.at)}</span>
          </div>
          {proof.source.excerpt ? (
            <>
              <pre
                className="scroll-y mono text-[10px]"
                style={{
                  maxHeight: 160,
                  whiteSpace: "pre-wrap",
                  wordBreak: "break-word",
                  color: "var(--text-secondary)",
                  margin: 0,
                }}
              >
                {proof.source.excerpt}
              </pre>
              {proof.source.excerpt_truncated && (
                <div className="muted text-[10px]">观测内容较长，此处已截断。</div>
              )}
            </>
          ) : (
            <div className="muted text-[10px]">该节点没有记录观测内容。</div>
          )}

          <div className="flex flex-wrap items-center gap-2 text-[10px]">
            <span className="muted">证明边</span>
            {proof.proves_edge ? (
              <Badge tone="ok">已写入</Badge>
            ) : (
              <Badge tone="warn">缺失</Badge>
            )}
            <span className="muted ml-2">资产</span>
            {proof.assets.length === 0 ? (
              <Badge tone="warn">未关联</Badge>
            ) : (
              proof.assets.map((a) => (
                <span key={a.id} className="mono" style={{ color: "var(--text-secondary)" }}>
                  {a.kind}:{a.key}
                </span>
              ))
            )}
          </div>
        </div>
      )}

      {copy.hint && (
        <div className="text-[10px]" style={{ color: "var(--muted)" }}>
          {copy.hint}
        </div>
      )}
    </div>
  );
}
