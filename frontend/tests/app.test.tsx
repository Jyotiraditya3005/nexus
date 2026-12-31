import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import ApprovalsPage from "@/app/approvals/page";
import { Shell } from "@/components/Shell";
import { SessionProvider } from "@/lib/session";

vi.mock("next/navigation", () => ({ usePathname: () => "/approvals/", useRouter: () => ({ replace: vi.fn() }), useSearchParams: () => new URLSearchParams() }));

const approval = {
  id: "a1", execution_id: "e1", agent_name: "devops-agent", server_name: "postgres", tool_name: "execute", arguments: { sql: "<img src=x onerror=alert(1)>" },
  justification: null, submitted_by: null, risk_level: "critical", risk_score: 90, risk_factors: [], status: "pending", required_approvals: 2, votes: [],
  created_at: new Date().toISOString(), expires_at: new Date(Date.now() + 3.6e6).toISOString(), resolved_at: null,
};
let sent: { path: string; body: unknown; auth?: string }[];
let approvals: Response | (() => Response);

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });

beforeEach(() => {
  sessionStorage.clear();
  sent = [];
  approvals = () => json([approval]);
  vi.stubGlobal("fetch", vi.fn(async (url: string, init: RequestInit = {}) => {
    const path = String(url);
    if (init.method === "POST") sent.push({ path, body: JSON.parse(String(init.body ?? "null")), auth: (init.headers as Record<string, string>).Authorization });
    if (path.endsWith("/auth/login")) return json({ token: "tok" });
    if (path.endsWith("/auth/me")) return json({ kind: "user", name: "ann@x.test", role: "approver", permissions: ["approvals:read", "approvals:decide"], organization: { slug: "default", name: "Default" } });
    if (path.includes("/decide")) return json(approval);
    if (path.includes("/approvals")) return (approvals as () => Response)();
    return json({ detail: "not found" }, 404);
  }));
});
afterEach(() => vi.unstubAllGlobals());

const open = () => render(<SessionProvider><Shell><ApprovalsPage /></Shell></SessionProvider>);

describe("sign-in and approval", () => {
  it("signs in, requires a reason for a critical action, and sends no reviewer name", async () => {
    const user = userEvent.setup();
    open();
    await user.type(await screen.findByLabelText("Email"), "ann@x.test");
    await user.type(screen.getByLabelText("Password"), "a-long-password");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    const approve = await screen.findByRole("button", { name: "Approve" });
    expect(approve).toBeDisabled();
    await user.type(screen.getByLabelText("Reason (required)"), "checked with the team");
    await user.click(approve);
    await waitFor(() => expect(sent.at(-1)).toEqual({ path: "/api/approvals/a1/decide", body: { approve: true, reason: "checked with the team" }, auth: "Bearer tok" }));
  });

  it("shows only the pages the role allows, and renders tool data as text", async () => {
    sessionStorage.setItem("nexus.token", "tok");
    const { container } = open();
    await screen.findByText(/onerror=alert/);
    expect(container.querySelector("img")).toBeNull();
    expect(screen.queryByRole("link", { name: "Audit log" })).toBeNull();
  });

  it("reports a failed request instead of showing an empty list", async () => {
    sessionStorage.setItem("nexus.token", "tok");
    approvals = () => json({ detail: "database unavailable" }, 503);
    open();
    expect(await screen.findByRole("alert")).toHaveTextContent("database unavailable");
    expect(screen.queryByText("Nothing is waiting for a decision.")).toBeNull();
  });

  it("returns to sign-in when the session ends", async () => {
    sessionStorage.setItem("nexus.token", "tok");
    open();
    await screen.findByRole("button", { name: "Approve" });
    act(() => void window.dispatchEvent(new Event("nexus:signed-out")));
    expect(await screen.findByLabelText("Password")).toBeInTheDocument();
    expect(sessionStorage.getItem("nexus.token")).toBeNull();
  });
});
