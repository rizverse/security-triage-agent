import "server-only";
import { allowsPostOrigin, dashboardRoute, operatorKey, readJsonBody, upstreamOrigin, validOperatorConfig } from "@/lib/gateway";

type Context = { params: Promise<{ path: string[] }> };

function problem(status: number, detail: string) {
  return Response.json({ status, detail }, {
    status,
    headers: { "Content-Type": "application/problem+json", "Cache-Control": "no-store" },
  });
}

async function handle(request: Request, context: Context) {
  const path = (await context.params).path.join("/");
  const route = dashboardRoute(request.method, path);
  if (!route) return problem(404, "Dashboard route not found.");
  if (request.method === "POST" && !allowsPostOrigin(request)) {
    return problem(403, "Cross-origin dashboard writes are disabled.");
  }

  let key: string | null = null;
  if (route !== "public") {
    const configuredKey = process.env.DASHBOARD_API_KEY;
    const password = process.env.DASHBOARD_PASSWORD;
    if (!validOperatorConfig(configuredKey, password)) {
      return problem(503, "Operator access is unavailable. You can still run bundled samples.");
    }
    key = operatorKey(request.headers.get("authorization"), configuredKey, password);
    if (!key) return problem(401, "Enter the dashboard operator password to continue.");
    if (route === "access") return new Response(null, { status: 204, headers: { "Cache-Control": "no-store" } });
  }

  try {
    const inbound = new URL(request.url);
    const upstream = new URL("/" + path + inbound.search, upstreamOrigin(process.env.ASTTA_API_URL ?? "http://127.0.0.1:8000"));
    const headers = new Headers();
    if (key) headers.set("X-API-Key", key);
    const bypass = process.env.ASTTA_PREVIEW_API_BYPASS;
    if (process.env.VERCEL_ENV === "preview" && bypass) {
      headers.set("x-vercel-protection-bypass", bypass);
    }
    let body: Uint8Array<ArrayBuffer> | undefined;
    if (request.method === "POST") {
      const media = request.headers.get("content-type")?.split(";")[0].trim().toLowerCase();
      if (media !== "application/json") return problem(415, "Send an application/json body.");
      const payload = await readJsonBody(request);
      if (!payload) return problem(413, "The request exceeds the size limit.");
      body = payload;
      headers.set("Content-Type", "application/json");
    }

    const response = await fetch(upstream, {
      method: request.method, body, headers, cache: "no-store", redirect: "error", signal: request.signal,
    });
    const outgoing = new Headers({ "Cache-Control": "no-store, no-transform" });
    for (const name of ["Content-Type", "Retry-After", "X-Accel-Buffering"]) {
      const value = response.headers.get(name);
      if (value) outgoing.set(name, value);
    }
    return new Response(response.body, { status: response.status, headers: outgoing });
  } catch {
    return problem(502, "The triage service is unavailable. Check the backend and try again.");
  }
}

export const GET = handle;
export const POST = handle;
