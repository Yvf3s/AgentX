// UI vocabularies: the single place where a backend value becomes a label and a
// tone. Keep this file declarative — if a status is not listed here it renders as
// itself in neutral grey rather than being guessed into a colour.

import type { ApprovalState, FindingConfidence, Severity } from "./api";

export type Tone = "neutral" | "ok" | "warn" | "err" | "info" | "accent";

export type Token = { label: string; tone: Tone; description?: string };

// --- runs ------------------------------------------------------------------

export const RUN_STATUS: Record<string, Token> = {
  CREATED: { label: "CREATED", tone: "neutral", description: "已创建，尚未开始" },
  RUNNING: { label: "RUNNING", tone: "accent", description: "正在执行" },
  PARTIAL: { label: "PARTIAL", tone: "warn", description: "部分完成" },
  COMPLETED: { label: "COMPLETED", tone: "ok", description: "已完成" },
  FAILED: { label: "FAILED", tone: "err", description: "执行失败" },
  CANCELLED: { label: "CANCELLED", tone: "err", description: "已取消" },
};

export const CONTROL_STATE: Record<string, Token> = {
  ACTIVE: { label: "ACTIVE", tone: "ok", description: "可调度" },
  PAUSED: { label: "PAUSED", tone: "warn", description: "已暂停：不再派发新任务" },
  CANCELLED: { label: "CANCELLED", tone: "err", description: "已取消：不可恢复" },
};

// --- tasks -----------------------------------------------------------------

export const TASK_STATUS: Record<string, Token> = {
  PENDING: { label: "PENDING", tone: "neutral", description: "等待领取" },
  RUNNING: { label: "RUNNING", tone: "accent", description: "Worker 执行中" },
  SUCCEEDED: { label: "SUCCEEDED", tone: "ok", description: "成功" },
  FAILED: { label: "FAILED", tone: "err", description: "失败" },
  CANCELLED: { label: "CANCELLED", tone: "err", description: "已取消" },
  UNVERIFIED: { label: "UNVERIFIED", tone: "warn", description: "未能验证结论" },
  BLOCKED: { label: "BLOCKED", tone: "warn", description: "被阻塞，等待条件满足" },
};

// --- intents ---------------------------------------------------------------

export const INTENT_STATUS: Record<string, Token> = {
  PENDING: { label: "PENDING", tone: "neutral" },
  ACTIVE: { label: "ACTIVE", tone: "accent" },
  DONE: { label: "DONE", tone: "ok" },
  FAILED: { label: "FAILED", tone: "err" },
  CANCELLED: { label: "CANCELLED", tone: "err" },
};

// --- findings --------------------------------------------------------------

/**
 * The confidence vocabulary is 'hypothesis' | 'supported' | 'confirmed' (migration
 * 0004). 'confirmed' is DB-enforced to cite evidence; the labels say exactly that
 * and never inflate a level.
 */
export const CONFIDENCE: Record<FindingConfidence, Token & { blurb: string }> = {
  hypothesis: {
    label: "推测",
    tone: "neutral",
    blurb: "尚无证据支撑的判断，仅记录线索。",
  },
  supported: {
    label: "有据",
    tone: "warn",
    blurb: "有真实观测支撑，但未完成确认。",
  },
  confirmed: {
    label: "已确认",
    tone: "ok",
    blurb: "已引用同一 Run 内的证据记录；数据库强制要求至少一条证据。",
  },
};

export const CONFIDENCE_ORDER: FindingConfidence[] = ["confirmed", "supported", "hypothesis"];

export const SEVERITY: Record<Severity, Token> = {
  critical: { label: "严重", tone: "err" },
  high: { label: "高危", tone: "err" },
  medium: { label: "中危", tone: "warn" },
  low: { label: "低危", tone: "info" },
  info: { label: "信息", tone: "neutral" },
};

export const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];

/** severityColor returns the CSS variable for a severity, for the dot/rail. */
export function severityColor(sev: string): string {
  switch (sev) {
    case "critical":
      return "var(--sev-critical)";
    case "high":
      return "var(--sev-high)";
    case "medium":
      return "var(--sev-medium)";
    case "low":
      return "var(--sev-low)";
    default:
      return "var(--sev-info)";
  }
}

// --- approvals -------------------------------------------------------------

export const APPROVAL_STATE: Record<ApprovalState, Token> = {
  PENDING: { label: "待审批", tone: "warn", description: "等待操作员通过 CLI 创建审批" },
  CONSUMED: { label: "已使用", tone: "neutral", description: "已被一次工具调用消费；不可复用" },
  REVOKED: { label: "已撤销", tone: "err", description: "操作员已撤销" },
  EXPIRED: { label: "已过期", tone: "neutral", description: "超过有效期，不再可用" },
};

// --- assets ----------------------------------------------------------------

export const ASSET_KIND: Record<string, Token> = {
  domain: { label: "域名", tone: "info" },
  ip: { label: "IP 地址", tone: "info" },
  service: { label: "服务", tone: "accent" },
  endpoint: { label: "端点", tone: "warn" },
  application: { label: "Web 应用", tone: "accent" },
};

export const EDGE_RELATION: Record<string, string> = {
  resolves_to: "解析到",
  exposes: "暴露",
  hosts: "承载",
  belongs_to: "属于",
};