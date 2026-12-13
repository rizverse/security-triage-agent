import { defineConfig, devices } from "@playwright/test";
import { resolve } from "node:path";

const browser = process.env.BROWSER_EXECUTABLE;
const backend = process.env.ASTTA_TEST_BACKEND ?? resolve("../backend");

export default defineConfig({
  testDir: "./tests/e2e",
  workers: 1,
  timeout: 75_000,
  use: {
    ...devices["Desktop Chrome"],
    baseURL: "http://127.0.0.1:3188",
    launchOptions: { executablePath: browser },
  },
  webServer: [
    {
      command: "uv run --locked python -m scripts.dashboard_test_server",
      cwd: backend,
      url: "http://127.0.0.1:8188/api/v1/health",
      env: { LANGSMITH_TRACING: "false", LANGCHAIN_TRACING_V2: "false", DATABASE_URL: "", DATABASE_URL_DIRECT: "" },
      timeout: 75_000,
    },
    {
      command: "npm run start -- --hostname 127.0.0.1 --port 3188",
      url: "http://127.0.0.1:3188",
      timeout: 75_000,
      env: {
        ASTTA_API_URL: "http://127.0.0.1:8188",
        DASHBOARD_API_KEY: "playwright-backend-fixture",
        DASHBOARD_PASSWORD: "playwright-operator-fixture",
        NEXT_TELEMETRY_DISABLED: "1",
      },
    },
  ],
});
