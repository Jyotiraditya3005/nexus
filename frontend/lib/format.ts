export const time = (iso: string | null) => (iso ? new Date(iso).toLocaleTimeString([], { hour12: false }) : "—");
export const dateTime = (iso: string | null) =>
  iso ? new Date(iso).toLocaleString([], { dateStyle: "medium", timeStyle: "short" }) : "—";
export const ms = (v: number | null | undefined) => (v == null ? "—" : v < 10 ? `${v.toFixed(1)} ms` : `${Math.round(v)} ms`);
export const words = (s: string) => s.replaceAll("_", " ");

export function ago(iso: string | null, now = Date.now()): string {
  if (!iso) return "never";
  const s = Math.round((now - new Date(iso).getTime()) / 1000);
  const abs = Math.abs(s);
  const text = abs < 5 ? "now" : abs < 60 ? `${abs}s` : abs < 3600 ? `${Math.floor(abs / 60)}m` : abs < 86400 ? `${Math.floor(abs / 3600)}h` : `${Math.floor(abs / 86400)}d`;
  return text === "now" ? "just now" : s >= 0 ? `${text} ago` : `in ${text}`;
}

const TONES: Record<string, "live" | "danger" | "warn"> = {
  success: "live", allow: "live", healthy: "live", approved: "live", active: "live", low: "live", read: "live",
  denied: "danger", deny: "danger", failed: "danger", unhealthy: "danger", critical: "danger", interrupted: "danger", destructive: "danger",
  awaiting_approval: "warn", require_approval: "warn", pending: "warn", medium: "warn", high: "warn", running: "warn", expired: "warn",
  destructive_attempt: "danger", unreachable: "danger", ambiguous: "warn", production: "warn",
};
export const tone = (value: string) => TONES[value] ?? "idle";

/** One entry per hour or day up to now, so quiet periods show as gaps instead of disappearing. */
export function fill<T>(rows: T[], key: (row: T) => string, unit: "hour" | "day", count: number, blank: (key: string) => T, now = Date.now()): T[] {
  const step = unit === "hour" ? 3_600_000 : 86_400_000;
  const known = new Map(rows.map((r) => [key(r), r]));
  return Array.from({ length: count }, (_, i) => {
    const iso = new Date(Math.floor(now / step) * step - (count - 1 - i) * step).toISOString();
    const k = unit === "hour" ? `${iso.slice(0, 13)}:00:00Z` : iso.slice(0, 10);
    return known.get(k) ?? blank(k);
  });
}
