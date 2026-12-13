import { expect, test } from "@playwright/test";
import { execFile } from "node:child_process";
import { promisify } from "node:util";

test("a bundled sample streams live steps, renders a report, and opens its demo trace", async ({ page, request }) => {
  await page.goto("/");
  await page.getByLabel("Sample alert").selectOption("ssh-brute-force");
  await expect(page.getByLabel("Raw alert or log")).toHaveValue(/Failed password/i);
  await page.getByRole("button", { name: "Run triage" }).click();
  await expect(page.getByRole("list", { name: "Recorded steps" }).getByText("Sanitize alert")).toBeVisible();
  await expect(page.getByRole("link", { name: "Open trace" })).toHaveCount(0);
  await expect(page.getByText("No report yet")).toBeVisible();
  expect((await request.post("http://127.0.0.1:8188/__test/release")).status()).toBe(204);
  await expect(page.getByText("Suspicious", { exact: true }).first()).toBeVisible();
  await expect(page.getByRole("link", { name: /T1110/ })).toBeVisible();
  await page.getByRole("button", { name: "Raw JSON" }).click();
  await expect(page.getByLabel("Raw report JSON")).toContainText('"verdict": "suspicious"');
  await page.getByRole("link", { name: "Open trace" }).click();
  await expect(page.getByRole("heading", { name: "Demo trace" })).toBeVisible();
  await expect(page.getByRole("list", { name: "Recorded steps" }).getByText("Parse logs")).toBeVisible();
  const id = new URL(page.url()).pathname.split("/").at(-1);
  const trace = await request.get("/api/dashboard/api/v1/traces/" + id);
  expect(trace.status()).toBe(401);
  expect((await request.get("/api/dashboard/api/v1/traces")).status()).toBe(401);
});

test("operator credentials unlock custom alerts, stored traces, and metrics", async ({ page, request }) => {
  await page.goto("/");
  await page.getByRole("button", { name: "Operator", exact: true }).click();
  await page.getByLabel("Dashboard password").fill("playwright-operator-fixture");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByText("Operator mode")).toBeVisible();
  await page.getByLabel("Raw alert or log").fill("sshd[42]: Failed password for invalid user root from 203.0.113.40 port 41111 ssh2");
  await page.getByRole("button", { name: "Run triage" }).click();
  await page.getByRole("link", { name: "Open trace" }).click();
  await expect(page.getByRole("heading", { name: "Stored trace" })).toBeVisible();
  const id = new URL(page.url()).pathname.split("/").at(-1);
  expect((await request.get("/api/dashboard/api/v1/traces/" + id)).status()).toBe(401);
  await expect(page.getByRole("list", { name: "Recorded steps", exact: true })).toBeVisible();
  await page.getByRole("link", { name: "Metrics" }).click();
  await expect(page.getByText("p95 latency")).toBeVisible();
  await expect(page.getByText("Validation repair rate")).toBeVisible();
});

test("an interrupted stream leaves received steps visible and allows retry", async ({ page }) => {
  await page.route("**/api/dashboard/api/v1/demo/triage?*", (route) => route.fulfill({
    contentType: "text/event-stream",
    body: 'event: step\ndata: {"step_id":"s1","type":"tool","name":"parse_logs","status":"success","duration_ms":9}\n\n',
  }));
  await page.goto("/");
  await page.getByLabel("Sample alert").selectOption("ssh-brute-force");
  await page.getByRole("button", { name: "Run triage" }).click();
  await expect(page.getByRole("alert").filter({ hasText: "The connection ended" })).toContainText("The connection ended before a report arrived.");
  await expect(page.getByText("Parse logs")).toBeVisible();
  await expect(page.getByRole("button", { name: "Run triage" })).toBeEnabled();
});

test("mobile navigation works and Lighthouse accessibility is at least 90", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/");
  await expect(page.getByRole("link", { name: "Traces" })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  await page.getByRole("button", { name: "Use light theme" }).click();
  await expect(page.getByRole("button", { name: "Use dark theme" })).toBeVisible();

  const { stdout } = await promisify(execFile)(process.execPath, ["scripts/accessibility.mjs"]);
  console.log(stdout.trim());
  expect(stdout).toMatch(/Lighthouse accessibility: (?:9\d|100)\/100/);
});


test("release smoke verifies dashboard and API without operator credentials", async () => {
  const { stdout } = await promisify(execFile)(process.execPath, ["scripts/smoke.mjs"], {
    env: {
      ...process.env,
      ASTTA_SMOKE_API_ORIGIN: "http://127.0.0.1:8188",
      ASTTA_SMOKE_DASHBOARD_ORIGIN: "http://127.0.0.1:3188",
    },
  });
  expect(stdout).toContain("Release smoke passed");
});
