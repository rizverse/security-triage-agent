import { Activity, Bot, Check, Clock3, Database, GitBranch, ShieldCheck, Terminal, Wrench } from "lucide-react";
import type { Step, StepNode } from "@/lib/api";
import { Badge, duration, Empty, label } from "./ui";

const icons = {
  llm: Bot, tool: Wrench, validation: ShieldCheck, cache: Database,
  router: GitBranch, repair: Wrench, sanitizer: Terminal,
};

function StepRow({ step }: { step: Step | StepNode }) {
  const Icon = icons[step.type] ?? Activity;
  const tokens = (step.tokens_in ?? 0) + (step.tokens_out ?? 0);
  return <div className="step">
    <span className="step-icon" aria-hidden="true"><Icon size={16} /></span>
    <div className="step-info">
      <strong>{label(step.name)}</strong>
      <span className="step-meta"><span>{step.step_id.toUpperCase()}</span>
        <span>{step.type === "llm" ? "LLM" : label(step.type)}</span>
        {tokens > 0 && <span>{tokens.toLocaleString()} tokens</span>}
      </span>
      {step.fallback_reason && <p className="step-note">Fallback: {step.fallback_reason}</p>}
    </div>
    <div className="step-outcome">
      <Badge tone={step.status === "success" ? "success" : step.status === "skipped" ? "neutral" : "warning"}>
        {label(step.status)}
      </Badge>
      {step.cache && <Badge tone={step.cache === "hit" ? "blue" : "neutral"}>Cache {step.cache}</Badge>}
      <span className="step-duration"><Clock3 size={13} aria-hidden="true" />{duration(step.duration_ms)}</span>
    </div>
  </div>;
}

export function Timeline({ steps, running = false, complete = false }: {
  steps: Step[];
  running?: boolean;
  complete?: boolean;
}) {
  return <div>
    {steps.length ? <ol className="steps" aria-label="Recorded steps">
      {steps.map((step) => <li key={step.step_id}><StepRow step={step} /></li>)}
    </ol> : <Empty icon={<Activity size={26} />} title={running ? "Waiting for the first step" : "No steps yet"}>
      {running ? "Steps will appear here as the backend records them." : "Run triage to follow each step as it happens."}
    </Empty>}
    {complete && <p className="timeline-end"><Check size={15} aria-hidden="true" /> Report received</p>}
  </div>;
}

function TraceNode({ node }: { node: StepNode }) {
  const children = node.children ?? [];
  return <li><StepRow step={node} />
    {(node.error || node.inputs != null || node.outputs != null) && <details className="step-payload">
      <summary>Step details</summary>
      <pre>{JSON.stringify({ error: node.error, inputs: node.inputs, outputs: node.outputs }, null, 2)}</pre>
    </details>}
    {children.length > 0 && <ol className="steps nested">
      {children.map((child) => <TraceNode node={child} key={child.step_id} />)}
    </ol>}
  </li>;
}

export function TraceTree({ steps }: { steps: StepNode[] }) {
  return steps.length ? <ol className="steps" aria-label="Recorded steps">
    {steps.map((node) => <TraceNode key={node.step_id} node={node} />)}
  </ol> : <Empty icon={<Activity size={26} />} title="No steps recorded">This trace has no stored steps.</Empty>;
}
