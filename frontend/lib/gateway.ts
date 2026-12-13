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
