import assert from "node:assert/strict";
import { chromium } from "@playwright/test";

function configuredOrigin(name) {
  const url = new URL(process.env[name] ?? "");
  const local = url.protocol === "http:" && url.hostname === "127.0.0.1";
  if ((!local && url.protocol !== "https:") || url.username || url.password ||
      url.pathname !== "/" || url.search || url.hash) throw new Error("Supply a safe origin for " + name);
  return url.origin;
}
const api = configuredOrigin("ASTTA_SMOKE_API_ORIGIN");
const web = configuredOrigin("ASTTA_SMOKE_DASHBOARD_ORIGIN");
const protection = new Map([
  [api, process.env.ASTTA_SMOKE_API_BYPASS],
  [web, process.env.ASTTA_SMOKE_WEB_BYPASS],
]);

function headers(origin) {
  const bypass = protection.get(origin);
  return bypass ? { "x-vercel-protection-bypass": bypass } : {};
}

async function get(origin, path) {
  return fetch(origin + path, { headers: headers(origin), redirect: "manual", signal: AbortSignal.timeout(10000) });
}

try {
  for (const [path, state] of [["/api/v1/health", "ok"], ["/api/v1/ready", "ready"]]) {
    const response = await get(api, path);
    assert.equal(response.status, 200, path + " status");
    assert.ok((await response.json()).status === state, "Unexpected service state");
  }
  for (const [origin, prefix] of [[api, ""], [web, "/api/dashboard"]]) {
    for (const path of ["/api/v1/traces", "/api/v1/metrics/summary"]) {
      const response = await get(origin, prefix + path);
      assert.ok([401, 503].includes(response.status), "Private endpoint must refuse anonymous access");
      assert.match(response.headers.get("content-type") ?? "", /^application\/problem\+json/);
    }
  }
  const browser = await chromium.launch({ executablePath: process.env.BROWSER_EXECUTABLE });
  try {
    const page = await browser.newPage();
    await page.route("**/*", (route) => route.continue({
      headers: { ...route.request().headers(), ...headers(new URL(route.request().url()).origin) },
    }));
    const response = await page.goto(web, { timeout: 20000 });
    assert.equal(response?.status(), 200, "Dashboard status");
    assert.equal(response?.headers()["x-content-type-options"], "nosniff");
    await page.getByLabel("Sample alert").selectOption("ssh-brute-force", { timeout: 10000 });
    await page.getByRole("button", { name: "Run triage" }).click();
    await page.getByRole("list", { name: "Recorded steps", exact: true }).waitFor({ timeout: 25000 });
    await page.getByRole("link", { name: "Open trace" }).click({ timeout: 30000 });
    await page.getByRole("heading", { name: "Demo trace", exact: true }).waitFor({ timeout: 10000 });
    await page.getByRole("list", { name: "Recorded steps", exact: true }).waitFor({ timeout: 10000 });
  } finally {
    await browser.close();
  }
  console.log("Release smoke passed: health, readiness, anonymous denial, sample stream, report and trace.");
} catch (error) {
  const safe = error instanceof assert.AssertionError ? error.message : error?.name;
  console.error("Release smoke failed:", safe);
  process.exitCode = 1;
}
