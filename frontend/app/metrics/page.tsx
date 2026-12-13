"use client";

import { ChartNoAxesCombined } from "lucide-react";
import { useMemo } from "react";
import { useSession } from "@/components/session";
import { Button, duration, Empty, ErrorMessage } from "@/components/ui";
import { metrics } from "@/lib/api";
import { useResource } from "@/lib/resource";

const rate = (value: number) => new Intl.NumberFormat("en", { style: "percent", maximumFractionDigits: 1 }).format(value);

export default function MetricsPage() {
  const { secret } = useSession();
  const loader = useMemo(() => secret ? (signal: AbortSignal) => metrics(secret, signal) : null, [secret]);
  const result = useResource(loader);
  const data = result.data;
  const cards = data ? [
    ["Cache hit rate", rate(data.cache_hit_rate)], ["Tokens saved", data.tokens_saved.toLocaleString()],
    ["USD saved", new Intl.NumberFormat("en-US", { style: "currency", currency: "USD", maximumFractionDigits: 6 }).format(data.usd_saved)],
    ["Average latency", data.counters.triage_runs ? duration(data.avg_latency_ms) : "—"],
    ["p50 latency", data.p50_latency_ms == null ? "—" : duration(data.p50_latency_ms)],
    ["p95 latency", data.p95_latency_ms == null ? "—" : duration(data.p95_latency_ms)],
    ["Fallbacks", (data.counters.llm_fallbacks ?? 0).toLocaleString()],
    ["Fallback rate", rate(data.fallback_rate)], ["Validation repair rate", rate(data.validation_repair_rate)],
  ] : [];
  return <>
    <header className="page-heading">
      <div><h1>Metrics</h1><p>Cache savings, latency, and reliability for the current API process.</p></div>
      {secret && <Button onClick={result.retry} disabled={result.loading}>Refresh</Button>}
    </header>
    {!secret && <section className="panel"><Empty icon={<ChartNoAxesCombined size={26} />} title="Operator access required">
      Use Operator in the navigation to read API metrics.
    </Empty></section>}
    {result.loading && <p role="status">Loading metrics…</p>}
    {result.error && <ErrorMessage message={result.error} />}
    {data && <>
      {!data.counters.triage_runs && <p className="muted">No completed triage runs have been recorded yet.</p>}
      <dl className="metric-grid">{cards.map(([name, value]) => <div key={name} className="panel metric">
        <dt>{name}</dt><dd>{value}</dd>
      </div>)}</dl>
      <p className="metric-note muted">Latency percentiles use the {data.latency_sample_size.toLocaleString()} most recent runs in this process.</p>
    </>}
  </>;
}
