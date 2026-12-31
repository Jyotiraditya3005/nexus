import { describe as explain, emptyDraft, toConditions } from "@/lib/conditions";
import { challenge, finishSso } from "@/lib/sso";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

describe("condition builder", () => {
  it("produces what the API expects, and explains it in words", () => {
    const conditions = toConditions({
      ...emptyDraft, environment: "production", operations: ["read"], agents: "a, b", maxRisk: "0", hours: true, days: [4, 0],
      args: [{ path: "max_rows", op: "lte", value: "1000" }, { path: "id", op: "in", value: '1, "2", x' }, { path: "force", op: "missing", value: "" }],
    });
    expect(conditions).toEqual({
      environment: ["production"], operation: ["read"], agents: ["a", "b"], max_risk_score: 0,
      time_window: { start: "09:00", end: "18:00", timezone: "UTC", days: [0, 4] },
      arguments: [{ path: "max_rows", op: "lte", value: 1000 }, { path: "id", op: "in", value: [1, "2", "x"] }, { path: "force", op: "exists", value: false }],
    });
    expect(explain(conditions)).toEqual([
      "only in production", "only for read", "only for a, b", "risk score up to 0", "Mon Fri, 09:00–18:00 UTC",
      "max_rows is at most 1000", "id is one of 1, 2, x", "force is not given",
    ]);
  });
  it("is empty by default", () => expect(toConditions(emptyDraft)).toEqual({}));
  it.each([[{ path: "", op: "equals", value: "x" }, "Name the argument"], [{ path: "a", op: "equals", value: " " }, "Give a value"], [{ path: "a", op: "lte", value: "x" }, "a number"]] as const)(
    "refuses an incomplete row %j", (row, message) => expect(() => toConditions({ ...emptyDraft, args: [row] })).toThrow(message));
});

describe("single sign-on", () => {
  const start = (at = Date.now()) => sessionStorage.setItem("nexus.sso", JSON.stringify({ state: "s", nonce: "n", verifier: "v", at }));
  const fetcher = vi.fn(async () => new Response('{"token":"tok"}'));
  beforeEach(() => { sessionStorage.clear(); fetcher.mockClear(); vi.stubGlobal("fetch", fetcher); });
  afterEach(() => vi.unstubAllGlobals());

  it("matches the example in the PKCE standard", async () => {
    expect(await challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")).toBe("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
  });
  it("finishes a sign-in once", async () => {
    start();
    expect(await finishSso(new URLSearchParams("code=c&state=s"))).toBe("tok");
    await expect(finishSso(new URLSearchParams("code=c&state=s"))).rejects.toThrow("expired");
  });
  it.each(["code=c&state=other", "code=c", "error=access_denied&state=s"])("refuses %s without contacting the server", async (query) => {
    start();
    await expect(finishSso(new URLSearchParams(query))).rejects.toThrow();
    expect(fetcher).not.toHaveBeenCalled();
  });
  it("refuses an old sign-in", async () => {
    start(Date.now() - 11 * 60 * 1000);
    await expect(finishSso(new URLSearchParams("code=c&state=s"))).rejects.toThrow("expired");
  });
});
