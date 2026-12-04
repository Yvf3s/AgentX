"use client";
// Sidebar navigation. Sections mirror the product information architecture;
// the active item follows the route so a deep link highlights correctly.

import Image from "next/image";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { Icon, type IconName } from "./Icon";

type NavEntry = { href: string; label: string; icon: IconName };

const SECTIONS: Array<{ title?: string; entries: NavEntry[] }> = [
  {
    entries: [
      { href: "/", label: "总览", icon: "overview" },
      { href: "/projects/", label: "项目", icon: "projects" },
      { href: "/tasks/", label: "任务", icon: "tasks" },
    ],
  },
  {
    title: "分析",
    entries: [
      { href: "/surface/", label: "攻击面", icon: "surface" },
      { href: "/findings/", label: "发现", icon: "findings" },
      { href: "/evidence/", label: "证据", icon: "evidence" },
    ],
  },
  {
    title: "治理",
    entries: [
      { href: "/skills/", label: "技能", icon: "brain" },
      { href: "/mcp/", label: "MCP", icon: "shield" },
      { href: "/settings/", label: "设置", icon: "settings" },
    ],
  },
];

/** isActive matches a route, treating "/" as exact and others as prefixes. */
export function isActive(pathname: string, href: string): boolean {
  if (href === "/") return pathname === "/";
  const bare = href.replace(/\/$/, "");
  return pathname === href || pathname === bare || pathname.startsWith(`${bare}/`);
}

export function Sidebar() {
  const pathname = usePathname() ?? "/";
  return (
    <aside
      className="fixed left-0 top-0 z-30 flex h-full flex-col border-r"
      style={{ width: "var(--sidebar-w)", borderColor: "var(--border)", background: "var(--surface-1)" }}
      data-testid="sidebar"
    >
      <div
        className="flex items-center gap-2 border-b px-3"
        style={{ height: "var(--header-h)", borderColor: "var(--border)" }}
      >
        <Image
          src="/logo.png"
          alt="AgentX"
          width={26}
          height={26}
          priority
          style={{ flex: "none" }}
        />
        <span className="font-semibold tracking-tight">AgentX</span>
        <span className="badge badge-muted ml-auto">v1.0</span>
      </div>

      <nav className="scroll-y flex-1 px-2 py-3">
        {SECTIONS.map((section, i) => (
          <div key={i} className={i > 0 ? "mt-4" : ""}>
            {section.title && <div className="t-label px-2 pb-1.5">{section.title}</div>}
            <div className="space-y-0.5">
              {section.entries.map((e) => {
                const active = isActive(pathname, e.href);
                return (
                  <Link
                    key={e.href}
                    href={e.href}
                    className="nav-item"
                    aria-current={active ? "page" : undefined}
                    data-testid={`nav-${e.label}`}
                  >
                    <Icon name={e.icon} size={15} />
                    <span>{e.label}</span>
                  </Link>
                );
              })}
            </div>
          </div>
        ))}
      </nav>

      <div className="border-t px-3 py-2" style={{ borderColor: "var(--border)" }}>
        <div className="muted text-[11px] leading-relaxed">AgentX</div>
      </div>
    </aside>
  );
}