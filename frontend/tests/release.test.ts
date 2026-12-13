import assert from "node:assert/strict";
import { test } from "node:test";
import { allowsPostOrigin, upstreamOrigin, validOperatorConfig } from "../lib/gateway";

test("only HTTPS origins or local HTTP endpoints can receive server credentials", () => {
  assert.equal(upstreamOrigin("https://api.example.test/").origin, "https://api.example.test");
  assert.equal(upstreamOrigin("http://127.0.0.1:8080").origin, "http://127.0.0.1:8080");
  for (const origin of ["http://api.example.test", "https://user:password@api.example.test",
    "https://api.example.test/other", "https://api.example.test/?q=x", "file:///etc"]) {
    assert.throws(() => upstreamOrigin(origin));
  }
});

test("dashboard refuses cross-origin POSTs and weak operator configuration", () => {
  const url = "https://dashboard.test/api/dashboard/api/v1/demo/triage";
  assert.equal(allowsPostOrigin(new Request(url, { method: "POST", headers: {
    Origin: "https://dashboard.test",
  } })), true);
  assert.equal(allowsPostOrigin(new Request(url, { method: "POST", headers: {
    Origin: "https://elsewhere.test",
  } })), false);
  assert.equal(allowsPostOrigin(new Request(url, { method: "POST", headers: {
    "Sec-Fetch-Site": "cross-site",
  } })), false);
  assert.equal(allowsPostOrigin(new Request("http://localhost:3000/api/dashboard", { method: "POST", headers: {
    Origin: "http://127.0.0.1:3000", "Sec-Fetch-Site": "same-origin",
  } })), true);
  assert.equal(validOperatorConfig("backend-fixture", "short"), false);
  assert.equal(validOperatorConfig("abcdef".repeat(4), "abcdef".repeat(4)), false);
  assert.equal(validOperatorConfig("backend-fixture", "operator-release-fixture-value"), true);
});
