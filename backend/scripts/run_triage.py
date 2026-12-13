"""Run triage on a bundled sample or an alert/log file."""

import argparse
import json
from pathlib import Path

from app.agent.orchestrator import AgentOrchestrator, TriageRun
from app.api.routes_samples import list_samples
from app.asyncio_compat import run_async
from app.config import Settings
from app.domain.enums import AlertSource, ReportStatus
from app.domain.schemas import Alert
from app.llm.metrics import metrics_snapshot


def read_alert(path: Path) -> Alert:
    """Accept a JSON Alert or treat other UTF-8 files as raw manual alerts."""
    content = path.read_text(encoding="utf-8")
    try:
        value = json.loads(content)
    except ValueError:
        value = None
    if isinstance(value, dict) and "raw_text" in value:
        return Alert.model_validate(value)
    return Alert(source=AlertSource.MANUAL, raw_text=content)


def print_run(result: TriageRun, *, as_json: bool, metrics: bool = False) -> None:
    """Print the report followed by trace steps, or one machine-readable document."""
    if as_json:
        payload = result.model_dump(mode="json")
        if metrics:
            payload["metrics"] = metrics_snapshot().model_dump(mode="json")
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return
    report = result.report
    print(f"{report.alert_id} | {report.status} | {report.verdict}/{report.severity}")
    print(report.summary)
    print(
        f"Model {report.meta.model} | Prompt {report.meta.prompt_version}"
        f" | Tokens {report.meta.total_tokens}"
    )
    print(f"Cost USD {report.meta.cost_usd:.6f}")
    for mapping in report.mitre:
        print(f"ATT&CK {mapping.technique_id} {mapping.name} [{mapping.evidence_ref}]")
    for note in report.limitations:
        print(f"Limitation — {note}")
    print()
    print("Report JSON")
    print(report.model_dump_json(indent=2))
    print()
    print("Steps")
    for step in result.trace.steps:
        detail = step.fallback_reason or step.error
        suffix = f" ({detail})" if detail else ""
        print(f"{step.step_id:>3} {step.type.value:<4} {step.name:<28} {step.status.value}{suffix}")
    if result.trace.instruction_flags:
        print("Instruction flags — " + ", ".join(result.trace.instruction_flags))
    if metrics:
        print("\nReliability metrics")
        print(metrics_snapshot().model_dump_json(indent=2))


def main() -> None:
    """Run a single CLI triage command."""
    samples = {alert.id: alert for alert in list_samples() if alert.id}
    parser = argparse.ArgumentParser(description=__doc__)
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument("--sample", choices=sorted(samples))
    inputs.add_argument("--file", type=Path)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--metrics", action="store_true")
    parser.add_argument("--no-cache", action="store_true")
    args = parser.parse_args()
    try:
        alert = samples[args.sample] if args.sample else read_alert(args.file)
        result = run_async(AgentOrchestrator(Settings()).run(alert, no_cache=args.no_cache))
    except (ValueError, OSError) as error:
        parser.exit(2, f"Unable to start triage ({type(error).__name__}).\n")
    print_run(result, as_json=args.json, metrics=args.metrics)
    if result.report.status == ReportStatus.FAILED:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
