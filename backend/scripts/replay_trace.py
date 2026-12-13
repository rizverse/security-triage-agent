"""Export or replay a redacted trace with recorded model and tool responses."""

import argparse
import json
import re
from collections import deque
from pathlib import Path
from typing import Any, override
from uuid import UUID

import httpx
from langchain_core.callbacks import CallbackManagerForLLMRun
from langchain_core.messages import AIMessage, BaseMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from langsmith import tracing_context
from pydantic import ValidationError

from app.agent.orchestrator import REPLAY_SETTINGS, AgentOrchestrator
from app.asyncio_compat import run_async
from app.config import Settings
from app.domain.enums import TraceStepStatus, TraceStepType
from app.domain.schemas import Alert, TraceStep, TriageReport
from app.llm.factory import Candidate
from app.llm.mock_llm import MockLLM
from app.observability.store import MemoryTraceStore, StoredTrace, build_trace_store
from app.observability.tracer import TraceCallbackHandler


class ReplayError(AssertionError):
    """A trace is incomplete or could not reproduce its report."""


def _model_error(step: TraceStep) -> Exception:
    code = step.error or ""
    http = re.fullmatch(r"http_(\d{3})", code)
    if http:
        request = httpx.Request("POST", "https://replay.invalid")
        return httpx.HTTPStatusError(
            "Recorded provider HTTP error",
            request=request,
            response=httpx.Response(int(http[1]), request=request),
        )
    if code == "timeout":
        return httpx.ReadTimeout("Recorded provider timeout")
    if code == "connection_error":
        return httpx.ConnectError("Recorded connection error")
    return RuntimeError("Recorded provider error")


class ReplayLLM(MockLLM):
    """Feed captured AI messages into LangChain's normal execution path."""

    responses: deque[TraceStep]

    @override
    def _generate(
        self,
        messages: list[BaseMessage],
        stop: list[str] | None = None,
        run_manager: CallbackManagerForLLMRun | None = None,
        **kwargs: Any,
    ) -> ChatResult:
        if not self.responses:
            raise ReplayError("No recorded model response for this call.")
        step = self.responses.popleft()
        if isinstance(step.outputs, dict) and "content" in step.outputs:
            fields = dict(step.outputs)
            parsed = fields.pop("structured_report", None)
            if isinstance(parsed, dict):
                fields["tool_calls"] = [
                    {"name": "TriageReport", "args": parsed, "id": "replay-report"}
                ]
            message = AIMessage.model_validate(fields)
            return ChatResult(generations=[ChatGeneration(message=message)])
        if step.error and step.error not in {"time_budget", "structured_output_invalid"}:
            raise _model_error(step)
        raise ReplayError("A model response is missing, truncated, or interrupted.")


class RecordedTools:
    """Supply the recorded result envelopes in the original invocation order."""

    def __init__(self, steps: list[TraceStep]) -> None:
        self.steps = deque(
            step
            for step in steps
            if step.type == TraceStepType.TOOL and step.status != TraceStepStatus.SKIPPED
        )
        self.mismatch = False

    async def invoke(self, name: str, args: dict[str, Any], callback: TraceCallbackHandler) -> str:
        """Return a recorded envelope without executing a tool."""
        if not self.steps:
            self.mismatch = True
            raise ReplayError("No recorded tool output for this call.")
        step = self.steps.popleft()
        if step.name != name or not isinstance(step.outputs, dict) or "ok" not in step.outputs:
            self.mismatch = True
            raise ReplayError("A tool response is incomplete or out of order.")
        return json.dumps(step.outputs)


def _techniques(steps: list[TraceStep]) -> set[str]:
    ids = set()
    for step in steps:
        if step.name != "retrieve_mitre_techniques" or not isinstance(step.outputs, dict):
            continue
        data = step.outputs.get("data")
        if isinstance(data, dict) and isinstance(matches := data.get("matches"), list):
            ids.update(
                match["technique_id"]
                for match in matches
                if isinstance(match, dict) and isinstance(match.get("technique_id"), str)
            )
    return ids


def _candidates(trace: StoredTrace) -> list[Candidate]:
    grouped: dict[tuple[str, str], deque[TraceStep]] = {}
    for step in trace.steps:
        if step.type == TraceStepType.LLM and step.provider and step.model:
            grouped.setdefault((step.provider, step.model), deque()).append(step)
    return [
        Candidate(
            provider,
            model,
            ReplayLLM(responses=responses, cache=False),
            demo=provider == "mock"
            or (
                trace.report.meta.demo_mode and trace.report.meta.model in {model, f"mock:{model}"}
            ),
        )
        for (provider, model), responses in grouped.items()
    ]


async def replay(trace: StoredTrace) -> TriageReport:
    """Rerun the orchestrator offline and verify the recorded report."""
    if trace.report.meta.cached_from is not None:
        raise ReplayError(f"Replay the source trace {trace.report.meta.cached_from}.")
    data = trace.input_redacted
    if not isinstance(data, dict) or not isinstance(data.get("alert"), dict):
        raise ReplayError("The trace has no complete alert input.")
    alert = Alert.model_validate(data["alert"])
    if not alert.id:
        alert = alert.model_copy(update={"id": trace.alert_hash[:24]})
    captured = data.get("settings")
    overrides = (
        {key: value for key, value in captured.items() if key in REPLAY_SETTINGS}
        if isinstance(captured, dict)
        else {}
    )
    settings = Settings(
        _env_file=None,
        database_url=None,
        llm_providers="mock",
        otel_enabled=False,
        log_level="WARNING",
        **overrides,
    )
    tools = RecordedTools(trace.steps)
    model_candidates = _candidates(trace)
    agent = AgentOrchestrator(
        settings,
        candidates=model_candidates,
        store=MemoryTraceStore(),
        clock=lambda: 0.0,
        invoke_tool=tools.invoke,
        technique_ids=_techniques(trace.steps),
    )
    with tracing_context(enabled=False):
        regenerated = (
            await agent.run(
                alert,
                no_cache=True,
                record_cache_step=any(step.name == "report_cache" for step in trace.steps),
            )
        ).report
    exclude = {"meta": {"trace_id", "duration_ms", "cache", "cached_from"}}
    if regenerated.model_dump(exclude=exclude) != trace.report.model_dump(exclude=exclude):
        raise ReplayError("Regenerated report differs from the stored report.")
    if (
        tools.mismatch
        or tools.steps
        or any(
            isinstance(candidate.model, ReplayLLM) and candidate.model.responses
            for candidate in model_candidates
        )
    ):
        raise ReplayError("Replay did not consume all recorded model and tool responses.")
    return regenerated


async def _load(trace_id: UUID | None, path: Path | None) -> StoredTrace:
    if path is not None:
        return StoredTrace.model_validate_json(path.read_text(encoding="utf-8"))
    assert trace_id is not None
    trace = await build_trace_store(Settings()).get(trace_id)
    if trace is None:
        raise ReplayError("Trace not found.")
    return trace


async def _run(trace_id: UUID | None, path: Path | None, *, export: bool) -> None:
    trace = await _load(trace_id, path)
    if export:
        print(trace.model_dump_json(indent=2))
    else:
        await replay(trace)
        print(f"Replay matched {trace.trace_id}")


def main() -> None:
    """Load one trace by UUID or file and replay or export it."""
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("trace_id", nargs="?", type=UUID)
    source.add_argument("--file", type=Path)
    parser.add_argument("--export", action="store_true", help="Write the trace JSON to stdout.")
    args = parser.parse_args()
    try:
        run_async(_run(args.trace_id, args.file, export=args.export))
    except ReplayError as error:
        parser.exit(1, f"{error}\n")
    except (ValidationError, OSError):
        parser.exit(1, "Could not read a valid trace.\n")
    except Exception as error:
        parser.exit(1, f"Unable to load or replay trace ({type(error).__name__}).\n")


if __name__ == "__main__":
    main()
