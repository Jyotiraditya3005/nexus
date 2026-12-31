import { expect, test, type Page } from "@playwright/test";

const run = Date.now().toString(36);

async function signIn(page: Page, email: string) {
  await page.goto("/");
  await page.getByRole("button", { name: new RegExp(`^${email}`) }).click();
  await expect(page.getByRole("button", { name: "Sign out" })).toBeVisible();
}

async function call(page: Page, agent: string, server: string, tool: string, fields: Record<string, string>) {
  await page.goto("/gateway/");
  await page.getByRole("combobox", { name: "Agent" }).selectOption({ label: agent });
  await page.getByRole("combobox", { name: "Server" }).selectOption({ label: server });
  await page.getByRole("combobox", { name: "Tool" }).selectOption({ label: tool });
  for (const [label, value] of Object.entries(fields)) await page.getByLabel(label).fill(value);
  const done = page.waitForResponse((r) => r.url().endsWith("/api/playground/execute"));
  await page.getByRole("button", { name: "Call tool" }).click();
  return (await (await done).json()) as { status: string; policy_reason: string };
}

test("a policy built without writing JSON is simulated, saved and enforced", async ({ page }) => {
  await signIn(page, "admin@demo.local");
  for (const max of ["100", "5000"]) {
    expect((await call(page, "analytics-agent (data_analyst)", "postgres", "query", { "sql *": "SELECT 1", max_rows: max })).status).toBe("success");
  }
  await page.goto("/policies/");
  const name = `cap-rows-${run}`;
  await page.getByLabel("Name").fill(name);
  await page.getByLabel("Agent role").fill("data_analyst");
  await page.getByLabel("Server").fill("postgres");
  await page.getByLabel("Tool").fill("query");
  await page.getByRole("combobox", { name: "Effect" }).selectOption("deny");
  await page.getByLabel("Order (lowest first)").fill("1");
  await page.getByRole("button", { name: "Add an argument condition" }).click();
  await page.getByLabel("Argument", { exact: true }).fill("max_rows");
  await page.getByRole("combobox", { name: "Test" }).selectOption("gte");
  await page.getByLabel("Value").fill("1001");
  await page.getByRole("button", { name: "Simulate" }).click();
  await expect(page.getByText(/would be decided differently: [1-9]\d* more strictly, 0 less/)).toBeVisible();
  await page.getByRole("button", { name: "Save policy" }).click();
  const row = page.getByRole("row", { name: new RegExp(name) }).first();
  await expect(row.getByText("max_rows is at least 1001")).toBeVisible();

  const refused = await call(page, "analytics-agent (data_analyst)", "postgres", "query", { "sql *": "SELECT 1", max_rows: "5000" });
  expect(refused).toMatchObject({ status: "denied", policy_reason: `matched policy '${name}'` });
  page.on("dialog", (d) => void d.accept());
  await page.goto("/policies/");
  await row.getByRole("button", { name: "Remove" }).click();
  await expect(page.getByText(`removed '${name}'`)).toBeVisible();
});

test("a misbehaving agent becomes an incident and can be stopped from there", async ({ page }) => {
  await signIn(page, "admin@demo.local");
  const agent = `prober-${run}`;
  await page.goto("/agents/");
  await page.getByLabel("Name").fill(agent);
  await page.getByLabel("Role").fill("nobody");
  await page.getByRole("button", { name: "Create agent" }).click();
  await expect(page.getByText("Copy this API key now")).toBeVisible();
  for (let i = 0; i < 3; i++) {
    expect((await call(page, `${agent} (nobody)`, "github", "delete_repository", { "repository *": "payments-prod" })).status).toBe("denied");
  }
  await page.goto("/incidents/");
  const incident = page.locator("section").filter({ hasText: agent });
  await expect(incident.getByText("destructive attempt × 3")).toBeVisible();
  await incident.getByRole("button", { name: "Investigate" }).click();
  await expect(incident.getByRole("link", { name: "github.delete_repository" })).toHaveCount(3);
  page.on("dialog", (d) => void d.accept());
  await incident.getByRole("button", { name: "Stop this agent" }).click();
  await expect(incident.getByText("agent stopped")).toBeVisible();
});
