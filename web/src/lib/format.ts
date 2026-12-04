// Display formatters. Every function here is lossless about what the data means:
// unknown stays unknown, unlimited stays unlimited. A number the backend did not
// compute is never rendered as "0".

/** fmtWhen renders an ISO timestamp in local time, short form. */
export function fmtWhen(iso?: string): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleString("zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

/** fmtWhenFull includes seconds and the year, for evidence provenance. */
export function fmtWhenFull(iso?: string): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleString("zh-CN", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

/** fmtDuration renders seconds compactly: 45s, 3m 12s, 1h 4m. */
export function fmtDuration(seconds?: number): string {
  if (seconds === undefined || seconds === null || Number.isNaN(seconds)) return "—";
  const s = Math.max(0, Math.round(seconds));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
  return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
}

/** fmtUSD renders a cost with 4 decimals only when the amount is sub-cent. */
export function fmtUSD(v?: number): string {
  if (v === undefined || v === null || Number.isNaN(v)) return "—";
  if (v === 0) return "$0";
  if (Math.abs(v) < 0.01) return `$${v.toFixed(4)}`;
  return `$${v.toFixed(2)}`;
}

/**
 * BudgetText renders a ceiling/remaining pair where 0 legitimately means
 * "unlimited" — the single most common place a dashboard lies, printing $0.00 for
 * an uncapped run.
 */
export function budgetCeiling(ceilingUSD: number, unlimited: boolean): string {
  if (unlimited) return "不限";
  return fmtUSD(ceilingUSD);
}

/** fmtBytes renders a byte count. */
export function fmtBytes(n?: number): string {
  if (n === undefined || n === null) return "—";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

/** shortDigest shows "sha256:abcd1234…" style provenance without hiding the algo. */
export function shortDigest(digest?: string): string {
  if (!digest) return "—";
  const [algo, value] = digest.includes(":") ? digest.split(":", 2) : ["", digest];
  const head = value.slice(0, 16);
  return algo ? `${algo}:${head}…` : `${head}…`;
}

/** relativeTime renders "3 分钟前" for recent items, absolute for older. */
export function relativeTime(iso?: string): string {
  if (!iso) return "—";
  const t = new Date(iso).getTime();
  if (Number.isNaN(t)) return "—";
  const diff = Date.now() - t;
  const min = Math.floor(diff / 60000);
  if (min < 1) return "刚刚";
  if (min < 60) return `${min} 分钟前`;
  const hr = Math.floor(min / 60);
  if (hr < 24) return `${hr} 小时前`;
  const day = Math.floor(hr / 24);
  if (day < 7) return `${day} 天前`;
  return fmtWhen(iso);
}

/** percentOf clamps a used/allocated ratio for a bar. 0 allocation means "no cap". */
export function percentOf(used: number, allocated: number): number {
  if (!allocated || allocated <= 0) return 0;
  return Math.min(100, Math.max(0, Math.round((used / allocated) * 100)));
}

/** truncate shortens text for dense cells, keeping an ellipsis marker. */
export function truncate(s: string, n: number): string {
  if (!s) return "";
  return s.length <= n ? s : `${s.slice(0, n - 1)}…`;
}

/** present renders "—" for an empty value instead of an empty cell. */
export function present(v?: string | number | null): string {
  if (v === undefined || v === null || v === "") return "—";
  return String(v);
}
/**
 * fmtMs renders a MEASURED duration in milliseconds.
 *
 * 0 is a real measurement ("the handler took under a millisecond"), not "unknown": the
 * gateway records an actual elapsed time, so 0 must not be collapsed to "—".
 */
export function fmtMs(ms?: number): string {
  if (ms === undefined || ms === null || Number.isNaN(ms)) return "—";
  if (ms < 1000) return `${ms} ms`;
  return `${(ms / 1000).toFixed(2)} s`;
}
