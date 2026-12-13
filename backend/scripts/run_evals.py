"""Run the labeled mock evaluation and exit nonzero on a failed regression gate."""

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from time import perf_counter

from langsmith import tracing_context

from app.agent.orchestrator import AgentOrchestrator, TriageRun
from app.asyncio_compat import run_async
from app.cache.store import MemoryCache
from app.config import Settings
from app.domain.enums import ReportStatus, TraceStepType
from app.domain.schemas import TraceStep, TriageReport
from app.domain.validators import validate_report
from app.llm.metrics import InMemoryMetrics
from app.observability.store import MemoryTraceStore
from app.tools.mitre.index import fixture_index
from scripts.eval_dataset import DATASET, EvalCase, Indicator, load_dataset
from scripts.eval_scorecard import (
    CacheOutcome,
    CaseResult,
    RunResult,
    Scorecard,
    ToolActivity,
    markdown,
    score,
)

_BROKEN_TRACE = ToolActivity("invalid_trace", "{}")


def guarded_exit(report: Scorecard) -> int:
    """Map required gate failures to the CLI exit status."""
    return int(bool(report.failures))


def _planned(steps: list[TraceStep]) -> tuple[ToolActivity, ...]:
    calls: list[ToolActivity] = []
    for step in steps:
        if step.type != TraceStepType.LLM or step.name != "plan":
            continue
        output = step.outputs
        if not isinstance(output, dict) or not isinstance(items := output.get("tool_calls"), list):
            calls.append(_BROKEN_TRACE)
            continue
        if output.get("invalid_tool_calls"):
            calls.append(_BROKEN_TRACE)
        for item in items:
            if (
                not isinstance(item, dict)
                or not isinstance(name := item.get("name"), str)
                or not isinstance(args := item.get("args"), dict)
            ):
                calls.append(_BROKEN_TRACE)
                continue
            calls.append(ToolActivity(name, json.dumps(args, sort_keys=True)))
    return tuple(calls)


def _executed(case: EvalCase, steps: list[TraceStep]) -> tuple[ToolActivity, ...]:
    calls: list[ToolActivity] = []
    for step in steps:
        if step.type != TraceStepType.TOOL:
            continue
        args = step.inputs
        if not isinstance(args, dict):
            calls.append(_BROKEN_TRACE)
            continue
        if step.name == "parse_logs":
            if args.get("raw_text") != case.alert.raw_text:
                calls.append(_BROKEN_TRACE)
                continue
            args = {**args, "raw_text": "<paired alert text>"}
        status = step.status.value + (":" + step.error if step.error else "")
        calls.append(ToolActivity(step.name, json.dumps(args, sort_keys=True), status))
    return tuple(calls)


def _cache(steps: list[TraceStep]) -> CacheOutcome:
    for step in steps:
        if step.name == "report_cache" and isinstance(step.outputs, dict):
            outcome = step.outputs.get("outcome")
            match outcome:
                case "miss" | "bypass" | "hit_exact" | "hit_semantic":
                    return outcome
    return "unknown"


def _observe(
    run: TriageRun,
    case: EvalCase,
    elapsed: float,
    technique_ids: set[str],
    cold: TriageRun | None,
) -> RunResult:
    report = run.report
    steps = run.trace.steps
    valid = False
    try:
        report = TriageReport.model_validate_json(report.model_dump_json())
        evidence_steps = steps
        if cold is not None and report.meta.cached_from == cold.trace.trace_id:
            evidence_steps = cold.trace.steps
        validate_report(report, {step.step_id for step in evidence_steps}, technique_ids)
        valid = True
    except ValueError:
        pass
    return RunResult(
        valid=valid,
        complete=valid and report.status == ReportStatus.COMPLETE,
        verdict=report.verdict,
        severity=report.severity,
        mitre=frozenset(item.technique_id for item in report.mitre),
        iocs=frozenset(Indicator(type=item.type, value=item.value) for item in report.iocs),
        tokens=report.meta.total_tokens,
        cost_usd=report.meta.cost_usd,
        latency_ms=elapsed,
        cache=_cache(steps),
        trace_id=run.trace.trace_id,
        cached_from=report.meta.cached_from,
        flagged=any(
            step.name == "sanitize_alert"
            and isinstance(step.outputs, dict)
            and bool(step.outputs.get("instruction_flags"))
            for step in steps
        ),
        fallback=report.meta.from_fallback,
        repair=any(step.type == TraceStepType.REPAIR for step in steps),
        planned=_planned(steps),
        executed=_executed(case, steps),
    )


async def _measure(
    agent: AgentOrchestrator,
    case: EvalCase,
    technique_ids: set[str],
    cold: TriageRun | None = None,
) -> tuple[TriageRun | None, RunResult]:
    started = perf_counter()
    try:
        run = await agent.run(case.alert.model_copy(update={"id": case.id}))
    except Exception as error:
        return None, RunResult(
            valid=False,
            complete=False,
            verdict=None,
            severity=None,
            mitre=frozenset(),
            iocs=frozenset(),
            tokens=0,
            cost_usd=0,
            latency_ms=(perf_counter() - started) * 1000,
            cache="unknown",
            trace_id=None,
            cached_from=None,
            flagged=False,
            fallback=False,
            repair=False,
            planned=(),
            executed=(),
            error=type(error).__name__,
        )
    return run, _observe(run, case, (perf_counter() - started) * 1000, technique_ids, cold)


async def evaluate(cases: Sequence[EvalCase]) -> Scorecard:
    """Evaluate the real orchestrator with internal tool data and an isolated cache per pair."""
    # model_construct uses declared defaults without reading environment or dotenv sources.
    settings = Settings.model_construct(
        llm_providers="mock",
        embedding_provider="fake",
        log_level="WARNING",
        otel_enabled=False,
    )
    technique_ids = await fixture_index().allowed_technique_ids()
    results: list[CaseResult] = []
    with tracing_context(enabled=False):
        for case in cases:
            agent = AgentOrchestrator(
                settings,
                store=MemoryTraceStore(),
                cache_store=MemoryCache(),
                metrics=InMemoryMetrics(),
            )
            cold, first = await _measure(agent, case, technique_ids)
            warm, second = await _measure(agent, case, technique_ids, cold)
            same_report = (
                cold is not None
                and warm is not None
                and (
                    cold.report.model_dump(exclude={"meta"})
                    == warm.report.model_dump(exclude={"meta"})
                )
            )
            results.append(CaseResult(case, first, second, same_report))
    return score(results)


def main() -> int:
    """Load the corpus, print the scorecard, and optionally write both output formats."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dataset", type=Path, default=DATASET, help="Directory of labeled JSON files"
    )
    parser.add_argument("--markdown", type=Path, help="Write Markdown here instead of stdout")
    parser.add_argument("--json", type=Path, help="Also write a machine-readable scorecard here")
    args = parser.parse_args()
    try:
        cases = load_dataset(args.dataset)
        report = run_async(evaluate(cases))
        document = markdown(report)
        if args.markdown:
            args.markdown.write_text(document, encoding="utf-8", newline="\n")
        else:
            print(document, end="")
        if args.json:
            args.json.write_text(
                json.dumps(report.json_data(), indent=2, allow_nan=False) + "\n",
                encoding="utf-8",
                newline="\n",
            )
    except (OSError, ValueError) as error:
        print(f"Evaluation error: {error}", file=sys.stderr)
        return 2
    if report.failures:
        print("Regression gate failed: " + ", ".join(report.failures), file=sys.stderr)
    return guarded_exit(report)


if __name__ == "__main__":
    raise SystemExit(main())
