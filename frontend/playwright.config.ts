import { defineConfig } from "@playwright/test"

const pendingPhase3 = process.env.DWMON_PHASE3_PENDING === "1"
const pendingSpecs = "**/phase3-pending-*.spec.ts"

export default defineConfig({
  testDir: "./tests/e2e",
  testMatch: pendingPhase3 ? pendingSpecs : undefined,
  testIgnore: pendingPhase3 ? [] : pendingSpecs,
  outputDir: "test-results",
  use: {
    baseURL: process.env.DWMON_UI_TEST_URL ?? "http://127.0.0.1:5173",
    launchOptions: { executablePath: process.env.DWMON_TEST_CHROMIUM },
  },
})
