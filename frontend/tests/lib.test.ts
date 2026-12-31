import { ago, fill, ms } from "@/lib/format";
import { fieldsOf, toArguments } from "@/lib/schema";
import { createSseParser, follow, type SseMessage } from "@/lib/sse";
import { stagesOf } from "@/lib/topology";
import type { AuditEvent, Execution } from "@/lib/types";
import { describe, expect, it } from "vitest";

describe("schema forms", () => {
  const fields = fieldsOf({
    type: "object", required: ["sql", "n"],
    properties: { sql: { type: "string" }, n: { type: "integer" }, max: { type: "integer", default: 200 }, dry: { type: "boolean" },
      ref: { anyOf: [{ type: "string" }, { type: "null" }] }, tags: { type: "array" }, mode: { enum: [1, 2] } },
  });
  it("maps types to inputs", () => {
    expect(fields.map((f) => f.kind)).toEqual(["text", "integer", "integer", "boolean", "text", "json", "select"]);
  });
  it("builds typed arguments and leaves out blanks", () => {
    expect(toArguments(fields, { sql: "SELECT 1", n: "3", dry: "false", tags: '["a"]', mode: "2" })).toEqual({ sql: "SELECT 1", n: 3, max: 200, dry: false, tags: ["a"], mode: 2 });
  });
  it.each([[{ sql: "x" }, "n is required"], [{ sql: "x", n: "1.5" }, "whole number"], [{ sql: "x", n: "1", tags: "[" }, "valid JSON"]])("explains bad input %j", (values, message) => {
    expect(() => toArguments(fields, values as Record<string, string>)).toThrow(message);
  });
});

describe("event stream", () => {
  it("handles messages split anywhere, and comments", () => {
    const seen: SseMessage[] = [];
    const parse = createSseParser((m) => seen.push(m));
    for (const c of ": hi\n\nid: 7\ndata: {\"a\":1}\n\n: keep-alive\n\nid: 8\ndata: x\n\n") parse(c);
    expect(seen).toEqual([{ id: "7", data: '{"a":1}' }, { id: "8", data: "x" }]);
  });
  it("resumes after the last event, and stops when access is refused", async () => {
    const asked: (string | null)[] = [];
    const abort = new AbortController();
    await follow(async (last) => {
      asked.push(last);
      if (asked.length === 2) throw Object.assign(new Error(), { status: 401 });
      return new Response("id: 41\ndata: x\n\n");
    }, { onMessage: () => {}, onState: () => {} }, abort.signal);
    expect(asked).toEqual([null, "41"]);
  });
});

describe("topology", () => {
  const ex = { agent_name: "bot", server_name: "db", tool_name: "run", source: "rest", policy_decision: "allow", risk_score: 10, risk_level: "low", duration_ms: 2, status: "success" } as Execution;
  const path = (...types: (string | [string, object])[]) =>
    stagesOf(ex, types.map((t, i) => ({ event_type: typeof t === "string" ? t : t[0], detail: typeof t === "string" ? {} : t[1], timestamp: `${i}`, seq: i }) as unknown as AuditEvent)).map((s) => `${s.id}:${s.state}`);

  it("shows approval between risk and the server", () => {
    expect(path("tool.requested", ["approval.requested", { required_approvals: 2 }], "approval.approved")).toEqual(
      ["agent:done", "policy:done", "risk:done", "approval:waiting", "server:idle", "tool:idle", "result:idle"]);
  });
  it("ends where the call was stopped", () => {
    expect(path("tool.requested", "policy.denied")).toEqual(["agent:done", "policy:blocked", "risk:done"]);
    expect(path("tool.requested", "approval.requested", "approval.denied").at(-1)).toBe("approval:blocked");
    expect(path("tool.requested", "approval.requested", "approval.approved", ["policy.denied", { stage: "revalidation" }]).at(-1)).toBe("revalidate:blocked");
  });
  it("counts only the votes of the latest round", () => {
    expect(path("tool.requested", "approval.requested", "approval.approved", ["approval.requested", { required_approvals: 2 }], "approval.approved")).toContain("approval:waiting");
  });
  it("shows failures upstream", () => {
    expect(path("tool.requested", "policy.allowed", "tool.started", "tool.failed").slice(-2)).toEqual(["tool:blocked", "result:blocked"]);
  });
});

it("formats durations", () => {
  const now = Date.parse("2026-01-01T12:00:00Z");
  expect([ago(null), ago("2026-01-01T11:59:59Z", now), ago("2026-01-01T10:00:00Z", now), ago("2026-01-01T13:00:00Z", now)]).toEqual(["never", "just now", "2h ago", "in 1h"]);
  expect([ms(null), ms(3.21), ms(120.6)]).toEqual(["—", "3.2 ms", "121 ms"]);
});

it("fills quiet hours with zeros", () => {
  const rows = fill([{ h: "2026-01-01T11:00:00Z", n: 5 }], (r) => r.h, "hour", 3, (h) => ({ h, n: 0 }), Date.parse("2026-01-01T12:20:00Z"));
  expect(rows).toEqual([{ h: "2026-01-01T10:00:00Z", n: 0 }, { h: "2026-01-01T11:00:00Z", n: 5 }, { h: "2026-01-01T12:00:00Z", n: 0 }]);
});
