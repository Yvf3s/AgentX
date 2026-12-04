"use client";
// Core UI primitives. Every page composes from these: adding a button shape or a
// badge tone in one page instead of here is what makes a product drift.

import { useEffect, useRef, useState, type ReactNode } from "react";
import type { Tone } from "@/lib/vocab";

export function cx(...parts: Array<string | false | null | undefined>): string {
  return parts.filter(Boolean).join(" ");
}

// --- Button ---------------------------------------------------------------

type ButtonProps = {
  children: ReactNode;
  onClick?: () => void;
  variant?: "default" | "primary" | "danger" | "ghost";
  size?: "sm" | "md";
  disabled?: boolean;
  title?: string;
  testid?: string;
  type?: "button" | "submit";
  className?: string;
};

export function Button({
  children,
  onClick,
  variant = "default",
  size = "md",
  disabled,
  title,
  testid,
  type = "button",
  className,
}: ButtonProps) {
  return (
    <button
      type={type}
      className={cx("btn", variant !== "default" && `btn-${variant}`, size === "sm" && "btn-sm", className)}
      onClick={onClick}
      disabled={disabled}
      title={title}
      data-testid={testid}
    >
      {children}
    </button>
  );
}

// --- ConfirmButton: two-step confirm for consequential actions -------------

export function ConfirmButton({
  label,
  confirmLabel,
  onConfirm,
  danger,
  testid,
  disabled,
  size = "md",
  title,
}: {
  label: string;
  confirmLabel: string;
  onConfirm: () => void | Promise<void>;
  danger?: boolean;
  testid?: string;
  disabled?: boolean;
  size?: "sm" | "md";
  title?: string;
}) {
  const [armed, setArmed] = useState(false);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => () => { if (timer.current) clearTimeout(timer.current); }, []);

  return (
    <Button
      variant={danger ? "danger" : "default"}
      size={size}
      disabled={disabled}
      testid={testid}
      title={title}
      onClick={() => {
        if (!armed) {
          setArmed(true);
          timer.current = setTimeout(() => setArmed(false), 4000);
          return;
        }
        setArmed(false);
        void onConfirm();
      }}
    >
      {armed ? confirmLabel : label}
    </Button>
  );
}

// --- Badge ----------------------------------------------------------------

export function Badge({
  children,
  tone = "neutral",
  dot,
  live,
  title,
  testid,
  className,
}: {
  children: ReactNode;
  tone?: Tone;
  dot?: boolean;
  live?: boolean;
  title?: string;
  testid?: string;
  className?: string;
}) {
  const toneCls = tone === "neutral" ? "" : `badge-${tone}`;
  return (
    <span
      className={cx("badge", toneCls, dot && "badge-dot", live && "badge-live", className)}
      title={title}
      data-testid={testid}
    >
      {children}
    </span>
  );
}

// --- Panel ----------------------------------------------------------------

export function Panel({
  title,
  actions,
  children,
  flush,
  testid,
  className,
  bodyClass,
}: {
  title?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  flush?: boolean;
  testid?: string;
  className?: string;
  bodyClass?: string;
}) {
  return (
    <section className={cx("panel-flat", className)} data-testid={testid}>
      {title !== undefined && (
        <header className="panel-header">
          <div className="t-section">{title}</div>
          {actions && <div className="ml-auto flex items-center gap-1.5">{actions}</div>}
        </header>
      )}
      {flush ? children : <div className={cx("panel-body", bodyClass)}>{children}</div>}
    </section>
  );
}

// --- Field / Input --------------------------------------------------------

export function Field({
  label,
  hint,
  required,
  error,
  children,
  htmlFor,
}: {
  label: string;
  hint?: ReactNode;
  required?: boolean;
  error?: string;
  children: ReactNode;
  htmlFor?: string;
}) {
  return (
    <div className="field">
      <label className="field-label" htmlFor={htmlFor}>
        {label}
        {required && <span style={{ color: "var(--err)" }}> *</span>}
      </label>
      {children}
      {error ? (
        <span className="field-hint" style={{ color: "var(--err)" }}>{error}</span>
      ) : (
        hint && <span className="field-hint">{hint}</span>
      )}
    </div>
  );
}

// --- Dialog ---------------------------------------------------------------

export function Dialog({
  open,
  title,
  onClose,
  children,
  footer,
  width,
  testid,
}: {
  open: boolean;
  title: string;
  onClose: () => void;
  children: ReactNode;
  footer?: ReactNode;
  width?: number;
  testid?: string;
}) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    document.addEventListener("keydown", onKey);
    const prev = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    return () => {
      document.removeEventListener("keydown", onKey);
      document.body.style.overflow = prev;
    };
  }, [open, onClose]);

  if (!open) return null;
  return (
    <div
      className="overlay"
      role="presentation"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        className="dialog"
        role="dialog"
        aria-modal="true"
        aria-label={title}
        style={width ? { width: `min(${width}px, 100%)` } : undefined}
        data-testid={testid}
      >
        <div className="dialog-header">
          <h2 className="t-section">{title}</h2>
          <button className="btn btn-ghost btn-icon ml-auto" onClick={onClose} aria-label="关闭">
            ✕
          </button>
        </div>
        <div className="dialog-body">{children}</div>
        {footer && <div className="dialog-footer">{footer}</div>}
      </div>
    </div>
  );
}

// --- Tabs -----------------------------------------------------------------

export function Tabs<T extends string>({
  tabs,
  value,
  onChange,
  testid,
}: {
  tabs: Array<{ id: T; label: string; count?: number }>;
  value: T;
  onChange: (id: T) => void;
  testid?: string;
}) {
  return (
    <div className="tabs" role="tablist" data-testid={testid}>
      {tabs.map((t) => (
        <button
          key={t.id}
          role="tab"
          className="tab"
          aria-selected={value === t.id}
          onClick={() => onChange(t.id)}
        >
          {t.label}
          {t.count !== undefined && <span className="muted">{t.count}</span>}
        </button>
      ))}
    </div>
  );
}

// --- Tooltip --------------------------------------------------------------

export function Tooltip({ label, children }: { label: string; children: ReactNode }) {
  return (
    <span className="tip" tabIndex={0}>
      {children}
      <span data-tip="">{label}</span>
    </span>
  );
}

// --- Key/Value ------------------------------------------------------------

export function KV({ items }: { items: Array<{ k: string; v: ReactNode }> }) {
  return (
    <dl className="kv">
      {items.map((it) => (
        <div key={it.k} style={{ display: "contents" }}>
          <dt>{it.k}</dt>
          <dd>{it.v}</dd>
        </div>
      ))}
    </dl>
  );
}

// --- Progress -------------------------------------------------------------

export function ProgressBar({
  percent,
  tone = "accent",
  testid,
  height = 4,
}: {
  percent: number;
  tone?: "accent" | "ok" | "warn" | "err";
  testid?: string;
  height?: number;
}) {
  const cls = tone === "accent" ? "" : `progress-fill-${tone}`;
  return (
    <div className="progress-track" style={{ height }} data-testid={testid}>
      <div
        className={cx("progress-fill", cls)}
        style={{ width: `${Math.min(100, Math.max(0, percent))}%` }}
      />
    </div>
  );
}