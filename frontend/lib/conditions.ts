// The policy condition builder: form state to and from the API's JSON.

export const OPERATORS = {
  equals: "is", not_equals: "is not", in: "is one of", not_in: "is none of", matches: "matches pattern", lte: "is at most", gte: "is at least",
  exists: "is given", missing: "is not given",
} as const;
export type Operator = keyof typeof OPERATORS;
export interface ArgumentRow { path: string; op: Operator; value: string }
export interface Draft {
  environment: string; operations: string[]; agents: string; maxRisk: string; hours: boolean; start: string; end: string; timezone: string;
  days: number[]; args: ArgumentRow[];
}
export const DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
export const emptyDraft: Draft = {
  environment: "", operations: [], agents: "", maxRisk: "", hours: false, start: "09:00", end: "18:00", timezone: "UTC", days: [0, 1, 2, 3, 4], args: [],
};
export const needsValue = (op: Operator) => op !== "exists" && op !== "missing";

const list = (s: string) => s.split(",").map((v) => v.trim()).filter(Boolean);
/** 5 and true become a number and a boolean; "5" in quotes stays text. */
function scalar(text: string): unknown {
  const t = text.trim();
  if (/^".*"$/.test(t)) return t.slice(1, -1);
  if (t === "true" || t === "false") return t === "true";
  return t !== "" && Number.isFinite(Number(t)) ? Number(t) : t;
}

export function toConditions(d: Draft): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (d.environment) out.environment = [d.environment];
  if (d.operations.length) out.operation = d.operations;
  if (list(d.agents).length) out.agents = list(d.agents);
  if (d.maxRisk !== "") out.max_risk_score = Number(d.maxRisk);
  if (d.hours) {
    if (!d.days.length) throw new Error("Choose at least one day.");
    out.time_window = { start: d.start, end: d.end, timezone: d.timezone, days: [...d.days].sort() };
  }
  if (d.args.length) {
    out.arguments = d.args.map(({ path, op, value }) => {
      if (!path.trim()) throw new Error("Name the argument each condition checks.");
      if (op === "missing") return { path, op: "exists", value: false };
      if (op === "exists") return { path, op };
      if (value.trim() === "") throw new Error(`Give a value for ${path}.`);
      if (op === "in" || op === "not_in") return { path, op, value: list(value).map(scalar) };
      if (op === "matches") return { path, op, value: value.trim() };
      if (op === "lte" || op === "gte") {
        if (!Number.isFinite(Number(value))) throw new Error(`${path} must be compared with a number.`);
        return { path, op, value: Number(value) };
      }
      return { path, op, value: scalar(value) };
    });
  }
  return out;
}

const show = (v: unknown) => (Array.isArray(v) ? v.join(", ") : String(v));

/** One plain sentence per condition, for the policy list. */
export function describe(c: Record<string, unknown>): string[] {
  const out: string[] = [];
  if (c.environment) out.push(`only in ${show(c.environment)}`);
  if (c.operation) out.push(`only for ${show(c.operation)}`);
  if (c.agents) out.push(`only for ${show(c.agents)}`);
  if (c.max_risk_score != null) out.push(`risk score up to ${show(c.max_risk_score)}`);
  const w = c.time_window as { start: string; end: string; timezone: string; days?: number[] } | undefined;
  if (w) out.push(`${(w.days ?? [0, 1, 2, 3, 4, 5, 6]).map((d) => DAYS[d]).join(" ")}, ${w.start.slice(0, 5)}–${w.end.slice(0, 5)} ${w.timezone}`);
  for (const a of (c.arguments as { path: string; op: Operator; value?: unknown }[] | undefined) ?? []) {
    const op = a.op === "exists" && a.value === false ? "missing" : a.op;
    out.push(`${a.path} ${OPERATORS[op]}${needsValue(op) ? ` ${show(a.value)}` : ""}`);
  }
  return out;
}
