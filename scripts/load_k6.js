// Local-only, fixed-size workload for the isolated Phase 10 fixture.
import http from "k6/http";
import execution from "k6/execution";
import { Counter, Rate, Trend } from "k6/metrics";

const origin = __ENV.ASTTA_LOAD_ORIGIN || "http://127.0.0.1:8010";
if (!/^http:\/\/127\.0\.0\.1:[0-9]{1,5}$/.test(origin)) {
  throw new Error("Use the loopback-only mock fixture.");
}
const params = {
  headers: { "Content-Type": "application/json", "X-API-Key": "local-phase-ten-fixture" },
  redirects: 0,
  timeout: "10s",
};
const hit = new Trend("triage_hit_ms", true);
const miss = new Trend("triage_miss_ms", true);
const hitCount = new Counter("triage_hit_count");
const missCount = new Counter("triage_miss_count");
const errors = new Rate("triage_errors");
const denied = new Counter("demo_rate_limited");
const quotaChecks = new Rate("demo_quota_checks");
const warm = JSON.stringify({ source: "ids", format_hint: "json", raw_text: JSON.stringify({
  event_type: "authorized_scan", src_ip: "10.10.0.2", dst_ip: "10.10.0.4",
  message: "Approved local test inventory",
}) });

export const options = {
  scenarios: { cache: { executor: "shared-iterations", vus: 4, iterations: 24, maxDuration: "45s" } },
  setupTimeout: "12s",
  teardownTimeout: "25s",
  summaryTrendStats: ["count", "p(50)", "p(95)"],
  thresholds: {
    triage_errors: ["rate==0"],
    triage_hit_count: ["count==12"],
    triage_hit_ms: ["p(95)<500"],
    triage_miss_count: ["count==12"],
    triage_miss_ms: ["p(95)<30000"],
    demo_rate_limited: ["count==1"],
    demo_quota_checks: ["rate==1"],
  },
};

function reportMatches(response, cache) {
  if (response.status !== 200) return false;
  const report = response.json();
  return report.status === "complete" && report.meta?.model === "mock" && report.meta?.cache === cache;
}

export function setup() {
  const response = http.get(origin + "/api/v1/health", params);
  if (response.status !== 200) throw new Error("Local fixture liveness check failed.");
  if (!reportMatches(http.post(origin + "/api/v1/triage", warm, params), "miss")) {
    throw new Error("Expected an empty cache in the local mock fixture. Restart the fixture.");
  }
}

export default function run() {
  const index = execution.scenario.iterationInTest;
  const cached = index % 2 === 0;
  const raw = JSON.stringify({ source: "ids", format_hint: "json", raw_text: JSON.stringify({
    event_type: "observation", src_ip: "192.0.2." + (100 + index),
    message: "Synthetic local capacity check",
  }) });
  const response = http.post(origin + "/api/v1/triage", cached ? warm : raw, params);
  const correct = reportMatches(response, cached ? "hit" : "miss");
  errors.add(!correct);
  if (correct) {
    (cached ? hit : miss).add(response.timings.duration);
    (cached ? hitCount : missCount).add(1);
  }
}

export function teardown() {
  const body = JSON.stringify({ sample_id: "ssh-brute-force" });
  for (let i = 0; i < 4; i += 1) {
    const response = http.post(origin + "/api/v1/demo/triage", body, {
      ...params, headers: { "Content-Type": "application/json" },
    });
    if (response.status === 429) denied.add(1);
    quotaChecks.add(i < 3 ? response.status === 200 && response.json("meta.model") === "mock" :
      response.status === 429 && Number(response.headers["Retry-After"]) > 0);
  }
}

export function handleSummary(data) {
  const metrics = {};
  for (const metric of ["triage_hit_ms", "triage_miss_ms", "triage_errors", "demo_rate_limited", "demo_quota_checks"]) {
    metrics[metric] = data.metrics[metric]?.values;
  }
  return { stdout: JSON.stringify({ concurrency: 4, measured_requests: 24, metrics }, null, 2) + "\n" };
}
