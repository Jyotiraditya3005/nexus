import { expect, test, type Page } from "@playwright/test";

async function signIn(page: Page, email: string) {
  await page.goto("/");
  await page.getByRole("button", { name: new RegExp(`^${email}`) }).click();
  await expect(page.getByRole("button", { name: "Sign out" })).toBeVisible();
}

test("a critical call needs two people, and its whole path can be replayed", async ({ browser }) => {
  const as = async (email: string) => {
    const page = await (await browser.newContext()).newPage();
    await signIn(page, email);
    return page;
  };
  const admin = await as("admin@demo.local");
  await admin.getByRole("navigation").getByRole("link", { name: "Gateway" }).click();
  await admin.getByRole("combobox", { name: "Agent" }).selectOption({ label: "devops-agent (devops)" });
  await admin.getByRole("combobox", { name: "Server" }).selectOption({ label: "postgres" });
  await admin.getByRole("combobox", { name: "Tool" }).selectOption({ label: "execute" });
  await admin.getByLabel("sql *").fill("UPDATE transactions SET status = 'reviewed' WHERE id = 4");
  await admin.getByRole("button", { name: "Call tool" }).click();
  await expect(admin.getByText("Waiting for a decision")).toBeVisible();

  for (const email of ["approver@demo.local", "approver2@demo.local"]) {
    const page = await as(email);
    await page.getByRole("link", { name: /Approvals/ }).click();
    const request = page.locator("section").filter({ hasText: "devops-agent → postgres.execute" }).first();
    await request.getByLabel("Reason (required)").fill("verified");
    await request.getByRole("button", { name: "Approve", exact: true }).click();
    await expect(request.getByRole("button", { name: "Approve", exact: true })).toHaveCount(0);
  }

  // The first page updates by itself, over the live stream.
  await expect(admin.getByText('"rows_affected": 1')).toBeVisible();
  await expect(admin.getByText("approval.approved by approver2@demo.local")).toBeVisible();
});

test("deep links survive a refresh, and the audit log verifies", async ({ page }) => {
  await signIn(page, "analyst@demo.local");
  await page.goto("/audit/");
  await page.reload();
  await page.getByRole("button", { name: "Verify integrity" }).click();
  await expect(page.getByText(/Intact\./)).toBeVisible();
  await expect(page.getByRole("link", { name: "Team" })).toHaveCount(0);
});

test("fits a phone screen", async ({ page }) => {
  await page.setViewportSize({ width: 380, height: 760 });
  await signIn(page, "admin@demo.local");
  for (const path of ["/", "/registry/", "/gateway/", "/agents/", "/policies/", "/approvals/", "/audit/", "/incidents/", "/security/", "/team/"]) {
    await page.goto(path);
    await expect(page.getByRole("main").getByRole("heading", { level: 1 })).toBeVisible();
    await expect(page.getByText("Loading…")).toHaveCount(0);
    expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth), path).toBeLessThanOrEqual(0);
  }
});
