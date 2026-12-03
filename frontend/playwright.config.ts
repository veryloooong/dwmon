import { defineConfig } from "@playwright/test"

export default defineConfig({
  testDir: "./tests/e2e",
  outputDir: "test-results",
  use: {
    baseURL: process.env.DWMON_UI_TEST_URL ?? "http://127.0.0.1:5173",
    launchOptions: { executablePath: process.env.DWMON_TEST_CHROMIUM },
  },
})
