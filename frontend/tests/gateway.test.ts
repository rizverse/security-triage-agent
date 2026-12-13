import assert from "node:assert/strict";
import { test } from "node:test";
import { dashboardRoute, operatorKey, readJsonBody } from "../lib/gateway";

test("public demo routes cannot read arbitrary traces or submit custom alerts", () => {
  assert.equal(dashboardRoute("GET", "api/v1/samples"), "public");
  assert.equal(dashboardRoute("POST", "api/v1/demo/triage"), "public");
  assert.equal(dashboardRoute("GET", "api/v1/traces/b6b8aab2-5c97-4bd2-8179-0ea8b70d20f4"), "operator");
  assert.equal(dashboardRoute("POST", "api/v1/triage"), "operator");
  assert.equal(dashboardRoute("GET", "api/v1/../v1/traces"), null);
  assert.equal(operatorKey(null, "backend-fixture", "operator-fixture"), null);
  assert.equal(operatorKey("Bearer backend-fixture", "backend-fixture", "operator-fixture"), null);
  assert.equal(operatorKey("Bearer operator-fixture", "backend-fixture", "operator-fixture"), "backend-fixture");
});

test("relay limits request bodies before forwarding", async () => {
  assert.equal(await readJsonBody(new Request("http://local", { method: "POST", body: "x".repeat(131073) })), null);
  assert.equal(new TextDecoder().decode((await readJsonBody(new Request("http://local", { method: "POST", body: "{}" })))!), "{}");
});
