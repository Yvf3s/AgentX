"use client";
// Loading / empty / error states plus the status badge that binds a backend value
// to the vocabulary. A status the UI does not recognise renders as itself in
// neutral grey — never silently coerced into "success".

import type { ReactNode } from "react";
import { Badge } from "./ui";
import {
  APPROVAL_STATE,
  CONFIDENCE,
  CONTROL_STATE,
  INTENT_STATUS,
  RUN_STATUS,
  SEVERITY,
  TASK_STATUS,
  type Token,
} from "@/lib/vocab";
import type { ApprovalState, FindingConfidence, Severity } from "@/lib/api";

export function Loading({ label = "加载中…", rows = 3 }: { label?: string; rows?: number }) {
  return (
    <div className="space-y-2 p-1" data-testid="loading" aria-busy="true" aria-label={label}>
      {Array.from({ length: rows }).map((_, i) => (
        <div key={i} className="skeleton" style={{ height: 30, opacity: 1 - i * 0.18 }} />
      ))}
      <div className="muted pt-1 text-xs">{label}</div>
    </div>
  );
}

export function Empty({
  label = "暂无内容。",
  hint,
  action,
  testid = "empty",
  icon,
}: {
  label?: string;
  hint?: ReactNode;
  action?: ReactNode;
  testid?: string;
  icon?: string;
}) {
  return (
    <div className="flex flex-col items-center gap-2 px-4 py-10 text-center" data-testid={testid}>
      {icon && <div style={{ fontSize: 22, opacity: 0.35 }}>{icon}</div>}
      <div className="t-small" style={{ color: "var(--text-secondary)" }}>{label}</div>
      {hint && <div className="muted text-xs" style={{ maxWidth: 460 }}>{hint}</div>}
      {action && <div className="pt-1">{action}</div>}
    </div>
  );
}

export function ErrorBox({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div
      className="panel-flat panel-body flex items-start gap-2"
      style={{ borderColor: "var(--err)", background: "var(--err-dim)" }}
      data-testid="error"
      role="alert"
    >
      <span aria-hidden style={{ color: "var(--err)" }}>⚠</span>
      <div className="flex-1">
        <div style={{ color: "#ffb4a6" }}>{message}</div>
      </div>
      {onRetry && (
        <button className="btn btn-sm" onClick={onRetry}>
          重试
        </button>
      )}
    </div>
  );
}

/** StatusBadge renders a backend status with its registered label and tone. */
export function StatusBadge({
  status,
  kind = "run",
  testid,
}: {
  status: string;
  kind?: "run" | "task" | "control" | "intent";
  testid?: string;
}) {
  const table: Record<string, Record<string, Token>> = {
    run: RUN_STATUS,
    task: TASK_STATUS,
    control: CONTROL_STATE,
    intent: INTENT_STATUS,
  };
  const token = table[kind]?.[status];
  return (
    <Badge tone={token?.tone ?? "neutral"} dot title={token?.description} testid={testid}>
      {token?.label ?? status}
    </Badge>
  );
}

export function SeverityBadge({ severity }: { severity: string }) {
  const t = SEVERITY[severity as Severity];
  return <Badge tone={t?.tone ?? "neutral"}>{t?.label ?? severity}</Badge>;
}

export function ConfidenceBadge({ confidence }: { confidence: string }) {
  const c = CONFIDENCE[confidence as FindingConfidence];
  return (
    <Badge tone={c?.tone ?? "neutral"} title={c?.blurb}>
      {c?.label ?? confidence}
    </Badge>
  );
}

export function ApprovalBadge({ state }: { state: ApprovalState }) {
  const t = APPROVAL_STATE[state];
  return (
    <Badge tone={t.tone} title={t.description}>
      {t.label}
    </Badge>
  );
}

/** InlineNote is a quiet, non-alarming explanation under a section. */
export function InlineNote({
  children,
  tone = "neutral",
}: {
  children: ReactNode;
  tone?: "neutral" | "warn" | "info";
}) {
  const color = tone === "warn" ? "var(--warn)" : tone === "info" ? "var(--info)" : "var(--muted)";
  return (
    <p className="text-xs" style={{ color, margin: "6px 0 0" }}>
      {children}
    </p>
  );
}