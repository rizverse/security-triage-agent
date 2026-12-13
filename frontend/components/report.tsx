"use client";

import { Braces, Clipboard, ExternalLink, FileText, History } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import type { Report } from "@/lib/api";
import { Badge, Button, duration, Empty, label } from "./ui";

function tone(value: string) {
  if (["malicious", "critical", "high"].includes(value)) return "danger";
  if (["suspicious", "medium", "partial"].includes(value)) return "warning";
  if (["benign", "low", "complete", "clean"].includes(value)) return "success";
  return "neutral";
}

function defang(value: string, type: string) {
  if (type === "ip" && value.includes(":")) return value.replace(/(?<!\[):(?!\])/g, "[:]");
  if (["ip", "url", "domain"].includes(type)) {
    return value.replace(/^https?:\/\//i, (prefix) => "hxxp" + prefix.slice(4))
      .replace(/(?<!\[)\.(?!\])/g, "[.]");
  }
  return value;
}

function attackLink(id: string) {
  return /^T\d{4}(\.\d{3})?$/.test(id) ? "https://attack.mitre.org/techniques/" + id.replace(".", "/") + "/" : null;
}

export function ReportPanel({ report, demo = false, withTraceLink = true }: {
  report: Report | null;
  demo?: boolean;
  withTraceLink?: boolean;
}) {
  const [raw, setRaw] = useState(false);
  const [copyStatus, setCopyStatus] = useState("");
  async function copy() {
    try {
      await navigator.clipboard.writeText(JSON.stringify(report, null, 2));
      setCopyStatus("Report JSON copied.");
    } catch {
      setRaw(true);
      setCopyStatus("Clipboard unavailable. Select the JSON to copy it.");
    }
  }

  return <section className="panel report-panel" aria-labelledby="report-heading">
    <div className="panel-head">
      <div className="title-with-icon"><span className="section-icon"><FileText size={19} aria-hidden="true" /></span>
        <h2 id="report-heading">Triage report</h2></div>
      {report && <Button onClick={() => setRaw(!raw)} aria-pressed={raw}>
        <Braces size={16} aria-hidden="true" />{raw ? "Hide JSON" : "Raw JSON"}
      </Button>}
    </div>
    {!report ? <Empty icon={<FileText size={26} />} title="No report yet">A structured report appears here when triage finishes.</Empty> :
      <div className="report-body">
        <div className="report-tags">
          <Badge tone={tone(report.verdict)}>{label(report.verdict)}</Badge>
          <Badge tone={tone(report.severity)}>{label(report.severity)} severity</Badge>
          <Badge tone={tone(report.status)}>{label(report.status)}</Badge>
          <Badge tone={report.meta.cache === "hit" ? "blue" : "neutral"}>Cache {report.meta.cache}</Badge>
        </div>
        <p className="report-summary">{report.summary}</p>
        <dl className="report-facts">
          <div><dt>Confidence</dt><dd>{Math.round(report.confidence * 100)}%</dd></div>
          <div><dt>Duration</dt><dd>{duration(report.meta.duration_ms)}</dd></div>
          <div><dt>Tokens</dt><dd>{report.meta.total_tokens.toLocaleString()}</dd></div>
          <div><dt>Model</dt><dd>{report.meta.model}</dd></div>
        </dl>
        {report.root_cause_hypothesis && <div className="report-section"><h3>Root-cause hypothesis</h3><p>{report.root_cause_hypothesis}</p></div>}
        <div className="report-section">
          <h3>Indicators of compromise</h3>
          {report.iocs.length ? <div className="table-wrap"><table>
            <thead><tr><th scope="col">Type</th><th scope="col">Indicator</th><th scope="col">Reputation</th><th scope="col">Evidence</th></tr></thead>
            <tbody>{report.iocs.map((ioc) => <tr key={ioc.type + ioc.value + ioc.evidence_ref}>
              <td>{label(ioc.type)}</td><td><code>{defang(ioc.value, ioc.type)}</code></td>
              <td><Badge tone={tone(ioc.reputation)}>{label(ioc.reputation)}</Badge></td><td>{ioc.evidence_ref}</td>
            </tr>)}</tbody>
          </table></div> : <p className="muted">No indicators reported.</p>}
        </div>
        <div className="report-section"><h3>MITRE ATT&amp;CK</h3>
          {report.mitre.length ? <ul className="techniques">{report.mitre.map((item) => {
            const href = attackLink(item.technique_id);
            return <li key={item.technique_id + item.evidence_ref}>
              {href ? <a href={href} target="_blank" rel="noreferrer">{item.technique_id} · {item.name}
                <ExternalLink size={13} aria-hidden="true" /></a> : <span>{item.technique_id} · {item.name}</span>}
            </li>;
          })}</ul> : <p className="muted">No techniques mapped.</p>}
        </div>
        <div className="report-section"><h3>Recommended actions</h3>
          {report.recommended_actions.length ? <ol className="actions">{report.recommended_actions.map((item) => <li key={item.priority}>
            <span className="priority" aria-label={"Priority " + item.priority}>{item.priority}</span>
            <div><strong>{item.action}</strong><p className="muted">{item.rationale}</p></div>
          </li>)}</ol> : <p className="muted">No actions recommended.</p>}
        </div>
        {report.limitations.length > 0 && <div className="report-section"><h3>Limitations</h3>
          <ul className="bullet-list">{report.limitations.map((note, index) => <li key={index}>{note}</li>)}</ul></div>}
        {raw && <div className="report-section raw">
          <Button onClick={copy}><Clipboard size={16} aria-hidden="true" /> Copy JSON</Button>
          <pre tabIndex={0} aria-label="Raw report JSON">{JSON.stringify(report, null, 2)}</pre>
        </div>}
        <p role="status" className="muted">{copyStatus}</p>
        <div className="report-footer">
          <p className="muted">Advisory only. Review the evidence before acting.</p>
          {withTraceLink && <Link className="button button-outline" href={`/traces/${report.meta.trace_id}${demo ? "?demo=1" : ""}`}>
            <History size={16} aria-hidden="true" /> Open trace
          </Link>}
        </div>
      </div>}
  </section>;
}
