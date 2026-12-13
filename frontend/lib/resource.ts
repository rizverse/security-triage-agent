"use client";

import { useEffect, useMemo, useState } from "react";

type State<T> = { data?: T; error?: string; loading: boolean };

/** Ignore stale results as credentials, routes, or filters change. */
export function useResource<T>(load: ((signal: AbortSignal) => Promise<T>) | null) {
  const [retry, setRetry] = useState(0);
  const request = useMemo(() => ({ load, retry }), [load, retry]);
  const [result, setResult] = useState<{ request: typeof request; state: State<T> }>();
  useEffect(() => {
    if (!request.load) return;
    const controller = new AbortController();
    request.load(controller.signal).then((data) => {
      if (!controller.signal.aborted) setResult({ request, state: { data, loading: false } });
    }).catch((cause: Error) => {
      if (!controller.signal.aborted) setResult({ request, state: { error: cause.message, loading: false } });
    });
    return () => controller.abort();
  }, [request]);
  return { ...(result?.request === request ? result.state : { loading: !!load }), retry: () => setRetry(retry + 1) };
}
