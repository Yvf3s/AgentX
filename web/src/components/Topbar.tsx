"use client";
// Top bar: breadcrumb, global refresh and a live connection indicator.
// Deliberately thin — the sidebar carries navigation, the workspace carries work.
//
// Rendered ONCE by AppShell. Pages do not render their own header: they publish their
// refresh handler and live state through useTopbar(), which the single Topbar reads.
// (Two copies of the bar was a real bug: every page mounted its own inside the shell.)

import { usePathname } from "next/navigation";
import Link from "next/link";
import { Icon } from "./Icon";
import { Badge, cx } from "./ui";
import { useTopbarState } from "@/lib/topbar";

// The registry lives in @/lib/topbar; the FULL surface is re-exported so pages and the
// bar itself import from one path and the list cannot drift.
export {
  TopbarProvider,
  useTopbar,
  useTopbarState,
  type TopbarState,
  type TopbarSetter,
} from "@/lib/topbar";

const CRUMBS: Array<{ match: (p: string) => boolean; parts: Array<{ label: string; href?: string }> }> = [
  { match: (p) => p === "/", parts: [{ label: "总览" }] },
  { match: (p) => p.startsWith("/tasks/detail"), parts: [{ label: "任务", href: "/tasks/" }, { label: "工作区" }] },
  { match: (p) => p.startsWith("/tasks/new"), parts: [{ label: "任务", href: "/tasks/" }, { label: "新建任务" }] },
  { match: (p) => p.startsWith("/tasks"), parts: [{ label: "任务" }] },
  { match: (p) => p.startsWith("/projects/"), parts: [{ label: "项目", href: "/projects/" }, { label: "项目详情" }] },
  { match: (p) => p.startsWith("/projects"), parts: [{ label: "项目" }] },
  { match: (p) => p.startsWith("/surface"), parts: [{ label: "攻击面" }] },
  { match: (p) => p.startsWith("/findings/"), parts: [{ label: "发现", href: "/findings/" }, { label: "详情" }] },
  { match: (p) => p.startsWith("/findings"), parts: [{ label: "发现" }] },
  { match: (p) => p.startsWith("/evidence/"), parts: [{ label: "证据", href: "/evidence/" }, { label: "详情" }] },
  { match: (p) => p.startsWith("/evidence"), parts: [{ label: "证据" }] },
  { match: (p) => p.startsWith("/settings"), parts: [{ label: "设置" }] },
];

export function Topbar() {
  const { live, onRefresh, refreshing } = useTopbarState();
  const pathname = usePathname() ?? "/";
  const crumb = CRUMBS.find((c) => c.match(pathname))?.parts ?? [];

  return (
    <header
      className="fixed left-0 right-0 top-0 z-20 flex items-center gap-3 border-b px-4"
      style={{
        height: "var(--header-h)",
        marginLeft: "var(--sidebar-w)",
        borderColor: "var(--border)",
        background: "color-mix(in srgb, var(--surface-1) 88%, transparent)",
        backdropFilter: "blur(8px)",
      }}
      data-testid="topbar"
    >
      <nav className="flex items-center gap-1.5 text-xs" aria-label="面包屑">
        {crumb.map((c, i) => (
          <span key={i} className="flex items-center gap-1.5">
            {i > 0 && <Icon name="chevron" size={12} className="text-[var(--muted)]" />}
            {c.href ? (
              <Link href={c.href} className="muted hover:text-[var(--text)]">
                {c.label}
              </Link>
            ) : (
              <span style={{ color: i === crumb.length - 1 ? "var(--text)" : "var(--muted)" }}>{c.label}</span>
            )}
          </span>
        ))}
      </nav>

      <div className="ml-auto flex items-center gap-2">
        {live !== undefined && (
          <Badge tone={live ? "ok" : "neutral"} dot live={live} testid="live-indicator">
            {live ? "实时" : "离线"}
          </Badge>
        )}
        {onRefresh && (
          <button
            className={cx("btn btn-ghost btn-icon")}
            onClick={onRefresh}
            title="刷新"
            aria-label="刷新"
            disabled={refreshing}
            data-testid="refresh"
          >
            <Icon name="refresh" size={14} className={refreshing ? "opacity-50" : ""} />
          </button>
        )}
      </div>
    </header>
  );
}