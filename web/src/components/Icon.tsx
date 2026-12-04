"use client";
// A minimal, dependency-free icon set: 16px stroked paths, one visual language.
// Using an icon library here would add a dependency for ~12 glyphs.

type IconName =
  | "overview"
  | "plus"
  | "edit"
  | "trash"
  | "report"
  | "brain"
  | "projects"
  | "tasks"
  | "surface"
  | "findings"
  | "evidence"
  | "approvals"
  | "settings"
  | "chevron"
  | "search"
  | "close"
  | "refresh"
  | "play"
  | "pause"
  | "stop"
  | "external"
  | "check"
  | "alert"
  | "clock"
  | "cpu"
  | "shield";

const PATHS: Record<IconName, string> = {
  overview: "M3 3h7v7H3zM14 3h7v4h-7zM14 11h7v10h-7zM3 14h7v7H3z",
  projects: "M3 7h6l2 2h10v10H3zM3 7V5h6l2 2",
  tasks: "M4 6h16M4 12h16M4 18h10",
  surface: "M12 3a9 9 0 100 18 9 9 0 000-18zM3 12h18M12 3c2.5 3 3.8 6 3.8 9s-1.3 6-3.8 9c-2.5-3-3.8-6-3.8-9s1.3-6 3.8-9z",
  findings: "M12 3l9 16H3zM12 9v5M12 17h.01",
  evidence: "M4 4h11l5 5v11H4zM15 4v5h5M8 13h8M8 17h5",
  approvals: "M12 3l7 3v6c0 4-3 7-7 9-4-2-7-5-7-9V6z M9 12l2 2 4-4",
  settings: "M12 15a3 3 0 100-6 3 3 0 000 6zM19.4 15a1.6 1.6 0 00.3 1.8l.1.1a2 2 0 11-2.8 2.8l-.1-.1a1.6 1.6 0 00-1.8-.3 1.6 1.6 0 00-1 1.5V21a2 2 0 11-4 0v-.1a1.6 1.6 0 00-4.5-1.5 1.6 1.6 0 00-1.8.3l-.1.1a2 2 0 11-2.8-2.8l.1-.1a1.6 1.6 0 00.3-1.8 1.6 1.6 0 00-1.5-1H3a2 2 0 110-4h.1a1.6 1.6 0 001.5-4.5 1.6 1.6 0 00-.3-1.8l-.1-.1a2 2 0 112.8-2.8l.1.1a1.6 1.6 0 001.8.3H9a1.6 1.6 0 001-1.5V3a2 2 0 114 0v.1a1.6 1.6 0 001 1.5 1.6 1.6 0 001.8-.3l.1-.1a2 2 0 112.8 2.8l-.1.1a1.6 1.6 0 00-.3 1.8V9a1.6 1.6 0 001.5 1H21a2 2 0 110 4h-.1a1.6 1.6 0 00-1.5 1z",
  chevron: "M9 6l6 6-6 6",
  search: "M11 19a8 8 0 100-16 8 8 0 000 16zM21 21l-4.3-4.3",
  close: "M6 6l12 12M18 6L6 18",
  refresh: "M3 12a9 9 0 0115.5-6.3L21 8M21 3v5h-5M21 12a9 9 0 01-15.5 6.3L3 16M3 21v-5h5",
  play: "M7 4l13 8-13 8z",
  pause: "M8 5v14M16 5v14",
  stop: "M6 6h12v12H6z",
  external: "M14 4h6v6M20 4l-9 9M18 14v6H4V6h6",
  check: "M4 12l5 5L20 6",
  alert: "M12 8v5M12 16h.01",
  clock: "M12 21a9 9 0 100-18 9 9 0 000 18zM12 7v5l3 2",
  cpu: "M6 6h12v12H6zM9 9h6v6H9zM3 10h3M3 14h3M18 10h3M18 14h3M10 3v3M14 3v3M10 18v3M14 18v3",
  shield: "M12 3l7 3v6c0 4-3 7-7 9-4-2-7-5-7-9V6z",
  plus: "M12 5v14M5 12h14",
  edit: "M4 20h4L20 8l-4-4L4 16zM14 6l4 4",
  trash: "M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13M10 11v6M14 11v6",
  report: "M6 3h9l5 5v13H6zM15 3v5h5M9 12h7M9 16h5",
  brain: "M12 4a3 3 0 00-3 3v1a3 3 0 000 6v1a3 3 0 006 0v-1a3 3 0 000-6V7a3 3 0 00-3-3zM12 4v16",
};

export function Icon({
  name,
  size = 16,
  className,
}: {
  name: IconName;
  size?: number;
  className?: string;
}) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.7}
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      aria-hidden="true"
      style={{ flex: "none" }}
    >
      <path d={PATHS[name]} />
    </svg>
  );
}

export type { IconName };