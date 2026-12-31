import { defineConfig } from "@playwright/test";

// Expects NEXUS in demo mode: start it first with `./run.sh --demo`.
export default defineConfig({
  testDir: "e2e",
  timeout: 60_000,
  workers: 1,
  use: {
    baseURL: process.env.NEXUS_E2E_URL ?? "http://127.0.0.1:3000",
    trace: "retain-on-failure",
    launchOptions: { executablePath: process.env.NEXUS_E2E_CHROMIUM || undefined },
  },
});
