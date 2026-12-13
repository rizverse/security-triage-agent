import { createHash, timingSafeEqual } from "node:crypto";

const uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
const MAX_BODY = 128 * 1024;

export function dashboardRoute(method: string, path: string) {
  if (method === "GET" && path === "access") return "access";
  if (method === "GET" && path === "api/v1/samples") return "public";
  if (method === "POST" && path === "api/v1/demo/triage") return "public";
  if (
    (method === "POST" && path === "api/v1/triage") ||
    (method === "GET" && (path === "api/v1/traces" || path === "api/v1/metrics/summary" ||
      (path.startsWith("api/v1/traces/") && uuid.test(path.slice("api/v1/traces/".length)))))
  ) return "operator";
  return null;
}

const digest = (input: string) => createHash("sha256").update(input).digest();

export function operatorKey(header: string | null, key?: string, password?: string) {
  if (!key || !password || key === password || !header || header.length > 1024) return null;
  const candidate = header.startsWith("Bearer ") ? header.slice(7) : "";
  return timingSafeEqual(digest(candidate), digest(password)) ? key : null;
}

export async function readJsonBody(request: Request) {
  const reader = request.body?.getReader();
  if (!reader) return new Uint8Array();
  const bytes = new Uint8Array(MAX_BODY);
  let used = 0;
  try {
    for (;;) {
      const result = await reader.read();
      if (result.done) return bytes.slice(0, used);
      if (used + result.value.length > MAX_BODY) {
        await reader.cancel();
        return null;
      }
      bytes.set(result.value, used);
      used += result.value.length;
    }
  } finally {
    reader.releaseLock();
  }
}


/** Trust a configured origin, never a destination selected by the request. */
export function upstreamOrigin(value: string) {
  const url = new URL(value);
  const loopback = ["127.0.0.1", "localhost", "[::1]"].includes(url.hostname);
  if ((url.protocol !== "https:" && !(url.protocol === "http:" && loopback)) ||
      url.username || url.password || url.pathname !== "/" || url.search || url.hash) {
    throw new Error("Invalid backend origin");
  }
  return url;
}

export function validOperatorConfig(key?: string, password?: string) {
  return Boolean(key && password && password.length >= 24 && key !== password);
}

export function allowsPostOrigin(request: Request) {
  // Browser-generated fetch metadata reflects the public origin even when
  // Next.js normalizes the internal route URL to a different hostname.
  const site = request.headers.get("Sec-Fetch-Site");
  if (site === "same-origin") return true;
  if (site === "cross-site" || site === "same-site") return false;
  const origin = request.headers.get("Origin");
  return origin === null || origin === new URL(request.url).origin;
}
