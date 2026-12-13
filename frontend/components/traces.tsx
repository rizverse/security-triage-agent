"use client";

import { Activity, ArrowLeft, ArrowRight, History } from "lucide-react";
import Link from "next/link";
import { useMemo, useState } from "react";
import { trace, traces } from "@/lib/api";
import { useResource } from "@/lib/resource";
import { ReportPanel } from "./report";
import { useSession } from "./session";
import { Timeline, TraceTree } from "./timeline";
import { Badge, Button, duration, Empty, ErrorMessage, label } from "./ui";

export function TraceHistory() {
  const { demos, secret } = useSession();
  const [offset, setOffset] = useState(0);
  const loader = useMemo(() => secret ? (signal: AbortSignal) => traces(secret, offset, signal) : null, [secret, offset]);
  const history = useResource(loader);
  return <>
    <header className="page-heading"><div><h1>Trace explorer</h1><p>Inspect the steps behind each triage report.</p></div></header>
    <section className="panel" aria-labelledby="demo-history">
      <div className="panel-head"><h2 id="demo-history">Demo traces</h2><Badge>Current tab</Badge></div>
      {demos.length ? <ul className="trace-list">{demos.map(({ report }) => <li key={report.meta.trace_id}>
        <Link href={`/traces/${report.meta.trace_id}?demo=1`}>
          <div><strong>{label(report.alert_id.replaceAll("-", " "))}</strong><small>{report.meta.trace_id}</small></div>
          <Badge>{label(report.verdict)}</Badge><ArrowRight size={17} aria-hidden="true" />
        </Link>
      </li>)}</ul> : <Empty icon={<History size={26} />} title="No demo traces yet">Run a bundled sample in this tab to see its trace here.</Empty>}
    </section>
    <section className="panel report-panel" aria-labelledby="stored-history">
      <div className="panel-head"><h2 id="stored-history">Stored traces</h2></div>
      {!secret && <Empty icon={<History size={26} />} title="Operator access required">Use Operator in the navigation to view stored traces.</Empty>}
      {history.loading && <p className="panel-message" role="status">Loading stored traces…</p>}
      {history.error && <div className="panel-message"><ErrorMessage message={history.error} /><Button onClick={history.retry}>Retry</Button></div>}
      {history.data && (history.data.items.length ? <ul className="trace-list">
        {history.data.items.map((row) => <li key={row.trace_id}><Link href={`/traces/${row.trace_id}`}>
          <div><strong>{row.trace_id}</strong><small>{new Date(row.created_at).toLocaleString()} · {duration(row.duration_ms)}</small></div>
          <Badge>{label(row.verdict)}</Badge><ArrowRight size={17} aria-hidden="true" />
        </Link></li>)}
      </ul> : <Empty icon={<History size={26} />} title="No stored traces">There are no results on this page.</Empty>)}
      {history.data && (offset > 0 || history.data.next_offset != null) && <div className="panel-message pagination">
        <Button disabled={!offset} onClick={() => setOffset(Math.max(0, offset - 20))}>Previous</Button>
        <Button disabled={history.data.next_offset == null} onClick={() => setOffset(history.data?.next_offset ?? offset)}>Next</Button>
      </div>}
    </section>
  </>;
}

export function TraceView({ id, demo }: { id: string; demo: boolean }) {
  const { demos, secret } = useSession();
  const sample = demo ? demos.find((run) => run.report.meta.trace_id === id) : undefined;
  const loader = useMemo(() => !demo && secret ? (signal: AbortSignal) => trace(secret, id, signal) : null, [demo, secret, id]);
  const detail = useResource(loader);

  return <>
    <Link href="/traces" className="back-link"><ArrowLeft size={16} aria-hidden="true" /> All traces</Link>
    <header className="page-heading"><div><h1>{demo ? "Demo trace" : "Stored trace"}</h1><p className="trace-id">{id}</p></div></header>
    <section className="panel" aria-labelledby="trace-steps"><div className="panel-head">
      <div className="title-with-icon"><span className="section-icon"><Activity size={19} aria-hidden="true" /></span>
        <h2 id="trace-steps">Execution steps</h2></div>
      {demo && <Badge>Current tab</Badge>}
    </div>
      {sample && <Timeline steps={sample.steps} complete />}
      {demo && !sample && <Empty icon={<History size={26} />} title="Demo trace unavailable">
        Demo traces are kept in the tab that ran the sample. Run it again to open a new trace.
      </Empty>}
      {!demo && !secret && <Empty icon={<History size={26} />} title="Operator access required">Sign in to view this stored trace.</Empty>}
      {detail.loading && <p role="status" className="panel-message">Loading trace…</p>}
      {detail.error && <div className="panel-message"><ErrorMessage message={detail.error} /><Button onClick={detail.retry}>Retry</Button></div>}
      {detail.data && <TraceTree steps={detail.data.steps} />}
    </section>
    {(sample || detail.data) && <ReportPanel report={sample?.report ?? detail.data?.report ?? null} withTraceLink={false} />}
  </>;
}
