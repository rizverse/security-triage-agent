"use client";

import { Activity, ArrowRight, Clock3, FileInput, FlaskConical, Square } from "lucide-react";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { runTriage, samples, type Alert, type Report, type Step } from "@/lib/api";
import { ReportPanel } from "./report";
import { useSession } from "./session";
import { Timeline } from "./timeline";
import { Badge, Button, ErrorMessage, label } from "./ui";

const LIMIT = 20 * 1024;

export function TriageWorkspace() {
  const { secret, saveDemo } = useSession();
  const [items, setItems] = useState<Alert[]>([]);
  const [sampleError, setSampleError] = useState("");
  const [sampleStatus, setSampleStatus] = useState("loading");
  const [sampleRequest, setSampleRequest] = useState(0);
  const [sampleId, setSampleId] = useState("");
  const [raw, setRaw] = useState("");
  const [format, setFormat] = useState<NonNullable<Alert["format_hint"]>>("auto");
  const [steps, setSteps] = useState<Step[]>([]);
  const [report, setReport] = useState<Report | null>(null);
  const [demoResult, setDemoResult] = useState(true);
  const [running, setRunning] = useState(false);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const run = useRef<AbortController | null>(null);
  const visibleRaw = secret || sampleId ? raw : "";
  const size = new TextEncoder().encode(visibleRaw).length;
  const visibleSteps = demoResult || secret ? steps : [];
  const visibleReport = demoResult || secret ? report : null;
  const permitted = sampleId || (secret && raw.trim() && size <= LIMIT);

  useEffect(() => {
    const controller = new AbortController();
    samples(controller.signal).then((data) => {
      setItems(data);
      setSampleStatus("ready");
    }).catch((cause: Error) => {
      if (!controller.signal.aborted) {
        setSampleError(cause.message);
        setSampleStatus("error");
      }
    });
    return () => controller.abort();
  }, [sampleRequest]);

  useEffect(() => () => run.current?.abort(), []);
  useEffect(() => {
    if (!secret && !demoResult) run.current?.abort();
  }, [demoResult, secret]);

  function selectSample(id: string) {
    const item = items.find((sample) => sample.id === id);
    setSampleId(id);
    setRaw(item?.raw_text ?? "");
    setFormat(item?.format_hint ?? "auto");
    setError("");
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!permitted || run.current) return;
    const controller = new AbortController();
    run.current = controller;
    const isDemo = sampleId !== "";
    const recorded: Step[] = [];
    setDemoResult(isDemo);
    setSteps([]);
    setReport(null);
    setNotice("");
    setError("");
    setRunning(true);

    try {
      const result = await runTriage(
        isDemo ? { sampleId } : { alert: { raw_text: raw, format_hint: format, source: "manual" }, secret },
        (step) => {
          recorded.push(step);
          setSteps([...recorded]);
        },
        controller.signal,
      );
      setReport(result);
      if (isDemo) saveDemo({ report: result, steps: recorded });
    } catch (cause) {
      if (controller.signal.aborted) setNotice("Triage stopped. Steps received before cancellation are still visible.");
      else setError(cause instanceof Error ? cause.message : "Triage could not finish.");
    } finally {
      run.current = null;
      setRunning(false);
    }
  }

  return <>
    <header className="page-heading">
      <div><h1>Alert triage</h1><p>Investigate an alert and follow the analysis as it runs.</p></div>
      <Badge tone={secret ? "success" : "blue"}>
        {secret ? <><LockMark />Operator mode</> : <><FlaskConical size={14} aria-hidden="true" /> Demo mode</>}
      </Badge>
    </header>
    <div className="triage-grid">
      <section className="panel" aria-labelledby="alert-heading">
        <div className="panel-head">
          <div className="title-with-icon"><span className="section-icon"><FileInput size={19} aria-hidden="true" /></span>
            <h2 id="alert-heading">Alert input</h2></div>
        </div>
        <form className="alert-form" onSubmit={submit}>
          <div>
            <label htmlFor="sample-picker">Sample alert</label>
            <select id="sample-picker" value={sampleId} onChange={(e) => selectSample(e.target.value)}
              disabled={running || sampleStatus !== "ready" || !items.length}>
              <option value="">{sampleStatus === "loading" ? "Loading samples…" : "Choose a sample alert"}</option>
              {items.map((item) => item.id && <option key={item.id} value={item.id}>{label(item.id.replaceAll("-", " "))}</option>)}
            </select>
            {sampleStatus === "ready" && !items.length && <p className="muted">No bundled samples are available.</p>}
            {sampleError && <><ErrorMessage message={sampleError} />
              <Button onClick={() => { setSampleError(""); setSampleStatus("loading"); setSampleRequest((value) => value + 1); }}>Retry samples</Button></>}
          </div>
          <div>
            <div className="field-heading"><label htmlFor="alert-text">Raw alert or log</label>
              <span className={size > LIMIT ? "danger-text" : "muted"} id="alert-size">{size.toLocaleString()} / 20,480 bytes</span>
            </div>
            <textarea id="alert-text" value={visibleRaw} readOnly={!secret || running} spellCheck={false}
              aria-describedby="alert-size alert-help" aria-invalid={size > LIMIT}
              placeholder={secret ? "Paste an alert or log lines here…" : "Choose a sample to preview its raw log here…"}
              onChange={(event) => { setRaw(event.target.value); setSampleId(""); }} />
            <p className="field-help" id="alert-help">{!secret
              ? "Use a bundled sample, or sign in as an operator to submit your own alert."
              : "Editing a sample submits it as a custom alert."}</p>
          </div>
          {secret && !sampleId && <div>
            <label htmlFor="format-hint">Log format</label>
            <select id="format-hint" value={format} disabled={running}
              onChange={(event) => setFormat(event.target.value as typeof format)}>
              <option value="auto">Auto-detect</option><option value="syslog">Syslog</option>
              <option value="apache/nginx">Apache / Nginx</option><option value="windows_event">Windows Event</option>
              <option value="json">JSON</option><option value="cef">CEF</option>
            </select>
          </div>}
          {error && <ErrorMessage message={error} />}
          <div className="form-actions">
            <Button variant="primary" type="submit" disabled={!permitted || running}>Run triage <ArrowRight size={16} aria-hidden="true" /></Button>
            {running && <Button onClick={() => run.current?.abort()}><Square size={14} aria-hidden="true" /> Stop</Button>}
          </div>
        </form>
      </section>
      <section className="panel timeline-panel" aria-labelledby="timeline-heading">
        <div className="panel-head">
          <div className="title-with-icon">
            <span className="section-icon"><Activity size={19} aria-hidden="true" /></span>
            <h2 id="timeline-heading">Live timeline</h2>
          </div>
          <Badge tone={running ? "blue" : "neutral"}><Clock3 size={14} aria-hidden="true" />
            {running ? "Running" : visibleSteps.length ? `${visibleSteps.length} steps` : "Ready"}
          </Badge>
        </div>
        <p role="status" className={notice ? "timeline-notice" : "sr-only"}>
          {notice || (running ? `Triage running. ${visibleSteps.length} steps received.` : visibleReport ? "Triage report received." : "")}
        </p>
        <Timeline steps={visibleSteps} running={running} complete={!!visibleReport} />
      </section>
    </div>
    <ReportPanel key={visibleReport?.meta.trace_id ?? "empty"} report={visibleReport} demo={demoResult} />
  </>;
}

function LockMark() {
  return <span className="status-dot" aria-hidden="true" />;
}
