import createClient from "openapi-fetch";
import type { components, paths } from "./openapi.generated";
import { readSse } from "./sse";

export type Alert = components["schemas"]["Alert"];
export type Report = components["schemas"]["TriageReport"];
export type Step = components["schemas"]["StreamStep"];
export type StepNode = components["schemas"]["StepNode"];
export type Trace = components["schemas"]["TraceDetail"];
export type TracePage = components["schemas"]["TracePage"];
export type Metrics = components["schemas"]["MetricsSummary"];

function client(secret?: string) {
  return createClient<paths>({
    baseUrl: new URL("/api/dashboard", window.location.origin).href,
    headers: secret ? { Authorization: "Bearer " + secret } : undefined,
    cache: "no-store",
  });
}

function failure(response: Response, error?: unknown): Error {
  if (response.status === 429) {
    const retry = response.headers.get("Retry-After");
    return new Error(retry ? "Rate limit reached. Try again in " + retry + " seconds." : "Rate limit reached.");
  }
  const message = error && typeof error === "object" && "detail" in error && typeof error.detail === "string"
    ? error.detail : "Request failed (" + response.status + ").";
  return new Error(message);
}

export async function samples(signal: AbortSignal) {
  const { data, error, response } = await client().GET("/api/v1/samples", { signal });
  if (!data) throw failure(response, error);
  return data;
}

export async function traces(secret: string, offset: number, signal: AbortSignal) {
  const { data, error, response } = await client(secret).GET("/api/v1/traces", {
    params: { query: { limit: 20, offset } },
    signal,
  });
  if (!data) throw failure(response, error);
  return data;
}

export async function trace(secret: string, id: string, signal: AbortSignal) {
  const { data, error, response } = await client(secret).GET("/api/v1/traces/{trace_id}", {
    params: { path: { trace_id: id } },
    signal,
  });
  if (!data) throw failure(response, error);
  return data;
}

export async function metrics(secret: string, signal: AbortSignal) {
  const { data, error, response } = await client(secret).GET("/api/v1/metrics/summary", { signal });
  if (!data) throw failure(response, error);
  return data;
}

export async function operatorAccess(secret: string) {
  const response = await fetch("/api/dashboard/access", {
    headers: { Authorization: "Bearer " + secret },
    cache: "no-store",
  });
  if (!response.ok) throw failure(response, await response.json());
}

export async function runTriage(
  input: { sampleId: string } | { alert: Alert; secret: string },
  onStep: (step: Step) => void,
  signal: AbortSignal,
): Promise<Report> {
  const options = { params: { query: { stream: true } }, signal, parseAs: "stream" as const };
  const { data, error, response } = "sampleId" in input
    ? await client().POST("/api/v1/demo/triage", { ...options, body: { sample_id: input.sampleId } })
    : await client(input.secret).POST("/api/v1/triage", { ...options, body: input.alert });

  if (!data) throw failure(response, error);
  if (!response.headers.get("content-type")?.startsWith("text/event-stream")) {
    await data.cancel();
    throw new Error("The server returned an unexpected triage response.");
  }
  for await (const frame of readSse(data)) {
    const payload: unknown = JSON.parse(frame.data);
    if (frame.event === "step") onStep(payload as Step);
    if (frame.event === "report") return payload as Report;
    if (frame.event === "error") throw failure(response, payload);
  }
  throw new Error("The connection ended before a report arrived. Run triage again to retry.");
}
