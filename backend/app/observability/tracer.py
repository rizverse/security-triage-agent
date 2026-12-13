"""Record redacted triage steps and capture LangChain callback events."""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any
from uuid import UUID

from langchain_core.callbacks import BaseCallbackHandler
from langchain_core.messages import AIMessage, BaseMessage
from langchain_core.outputs import ChatGeneration, LLMResult
from langsmith import trace
from pydantic import JsonValue, SecretStr

from app.agent.recorder import Recorder, Step, StepRecorder
from app.config import Settings
from app.domain.enums import ReportStatus, TraceStepStatus, TraceStepType
from app.domain.schemas import TraceStep
from app.llm.metrics import MetricsRegistry
from app.observability.logging import correlate, emit
from app.observability.otel import export_step, get_tracer
from app.observability.redaction import Redactor
from app.observability.store import StoredTrace

if TYPE_CHECKING:
    from opentelemetry.trace import Span, Tracer


def export_langsmith(stored: StoredTrace, log_level: str) -> None:
    """Publish a redacted run summary using LangSmith's environment settings."""
    try:
        with trace("triage", run_id=stored.trace_id, parent="ignore") as run:
            if run is not None:
                report = stored.report
                run.end(
                    outputs={
                        "status": report.status.value,
                        "verdict": report.verdict.value,
                        "model": report.meta.model,
                        "total_tokens": report.meta.total_tokens,
                        "cost_usd": report.meta.cost_usd,
                        "duration_ms": report.meta.duration_ms,
                        "step_count": len(stored.steps),
                    }
                )
    except Exception:
        emit(log_level, "langsmith_export_failed", level=logging.ERROR)


class TraceRecorder:
    """Keep a per-run snapshot and emit telemetry from redacted step records."""

    def __init__(
        self,
        trace_id: UUID,
        settings: Settings,
        metrics: MetricsRegistry,
        *,
        recorder: Recorder | None = None,
        tracer: Tracer | None = None,
        on_step: Callable[[TraceStep], None] | None = None,
    ) -> None:
        self._recorder = recorder if recorder is not None else StepRecorder()
        self.trace_id = trace_id
        self._on_step = on_step
        self.settings = settings
        self.metrics = metrics
        self.redactor = Redactor(
            (
                *settings.api_key_values,
                *(
                    value.get_secret_value()
                    for value in vars(settings).values()
                    if isinstance(value, SecretStr)
                ),
            ),
            emails=settings.trace_redact_emails,
        )
        self._spans: dict[str, Span] = {}
        self._root: Span | None = None
        try:
            self._tracer = tracer or get_tracer(settings.otel_enabled)
            if self._tracer is not None:
                self._root = self._tracer.start_span(
                    "triage", attributes={"triage.trace_id": str(trace_id)}
                )
        except Exception:
            self._tracer = None
            with correlate(trace_id):
                emit(settings.log_level, "trace_export_init_failed", level=logging.ERROR)

    def record(self, step: Step) -> str:
        """Redact a logical step and emit its log, metric, and optional span."""
        safe = replace(
            step,
            name=self.redactor.text(step.name) or "step",
            inputs=self.redactor.json(step.inputs, self.settings.trace_max_input_chars),
            outputs=self.redactor.json(step.outputs, self.settings.trace_max_output_chars),
            error=self.redactor.text(step.error),
            provider=self.redactor.text(step.provider),
            model=self.redactor.text(step.model),
            fallback_reason=self.redactor.text(step.fallback_reason),
        )
        step_id = self._recorder.record(safe)
        self.metrics.trace_step(step.kind)
        with correlate(self.trace_id, step_id):
            emit(
                self.settings.log_level,
                "trace_step",
                type=safe.kind.value,
                name=safe.name,
                status=safe.status.value,
                duration_ms=safe.duration_ms,
                error=safe.error,
                tokens_in=safe.tokens_in,
                tokens_out=safe.tokens_out,
                cost_usd=safe.cost_usd,
                provider=safe.provider,
                model=safe.model,
                parent_id=safe.parent_id,
                fallback_reason=safe.fallback_reason,
                cache=safe.cache.value if safe.cache else None,
            )
            if self._tracer is not None:
                try:
                    self._spans[step_id] = export_step(
                        self._tracer,
                        self.trace_id,
                        self.snapshot()[-1],
                        self._spans.get(step.parent_id or "", self._root),
                    )
                except Exception:
                    emit(self.settings.log_level, "trace_export_failed", level=logging.ERROR)
        if self._on_step is not None:
            self._on_step(self.snapshot()[-1])
        return step_id

    def snapshot(self) -> list[TraceStep]:
        """Read the recorded steps in order."""
        return self._recorder.snapshot()

    def finish(self, status: ReportStatus) -> None:
        """Close the run span after the terminal trace snapshot."""
        if self._root is None:
            return
        try:
            self._root.set_attribute("triage.status", status.value)
            self._root.end()
        except Exception:
            emit(self.settings.log_level, "trace_export_failed", level=logging.ERROR)


def model_output(message: AIMessage) -> dict[str, JsonValue]:
    """Record the provider-neutral response needed for replay."""
    return message.model_dump(
        mode="json", include={"content", "tool_calls", "invalid_tool_calls", "usage_metadata"}
    )


@dataclass
class _Event:
    kind: TraceStepType
    name: str
    inputs: JsonValue
    started_at: datetime
    tick: float
    parent: UUID | None
    model: str | None


class TraceCallbackHandler(BaseCallbackHandler):
    """Capture chat and tool callbacks, optionally merging with a manual step."""

    run_inline = True

    def __init__(self, recorder: TraceRecorder | None = None) -> None:
        self._recorder = recorder
        self._pending: dict[UUID, _Event] = {}
        self._ids: dict[UUID, str] = {}
        self.inputs: JsonValue = None
        self.outputs: JsonValue = None

    def _start(
        self,
        kind: TraceStepType,
        serialized: dict[str, Any] | None,
        value: JsonValue,
        run_id: UUID,
        parent_run_id: UUID | None,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        name = str((serialized or {}).get("name") or kind.value)
        model = (metadata or {}).get("ls_model_name")
        self.inputs = value
        self._pending[run_id] = _Event(
            kind,
            name,
            value,
            datetime.now(UTC),
            time.monotonic(),
            parent_run_id,
            model if isinstance(model, str) else None,
        )

    def on_chat_model_start(
        self,
        serialized: dict[str, Any],
        messages: list[list[BaseMessage]],
        *,
        run_id: UUID,
        parent_run_id: UUID | None = None,
        **kwargs: Any,
    ) -> None:
        """Capture the framework message inputs."""
        self._start(
            TraceStepType.LLM,
            serialized,
            [
                [
                    message.model_dump(mode="json", include={"type", "content", "name"})
                    for message in batch
                ]
                for batch in messages
            ],
            run_id,
            parent_run_id,
            kwargs.get("metadata"),
        )

    def on_tool_start(
        self,
        serialized: dict[str, Any] | None,
        input_str: str,
        *,
        run_id: UUID,
        parent_run_id: UUID | None = None,
        **kwargs: Any,
    ) -> None:
        """Capture the framework tool arguments."""
        self._start(
            TraceStepType.TOOL,
            serialized,
            kwargs.get("inputs") or input_str,
            run_id,
            parent_run_id,
        )

    def on_llm_end(self, response: LLMResult, *, run_id: UUID, **kwargs: Any) -> None:
        """Capture the first chat generation and its reported usage."""
        generation = next(iter(response.generations[0]), None) if response.generations else None
        if isinstance(generation, ChatGeneration) and isinstance(generation.message, AIMessage):
            self._finish(run_id, model_output(generation.message), generation.message)
        else:
            self._finish(run_id, generation.text if generation else None)

    def on_tool_end(self, output: Any, *, run_id: UUID, **kwargs: Any) -> None:
        """Capture the returned tool content."""
        self._finish(run_id, output)

    def on_llm_error(self, error: BaseException, *, run_id: UUID, **kwargs: Any) -> None:
        """Capture the failure without logging a raw exception."""
        self._finish(run_id, {"message": str(error)}, error=type(error).__name__)

    def on_tool_error(self, error: BaseException, *, run_id: UUID, **kwargs: Any) -> None:
        """Capture the failure without logging a raw exception."""
        self._finish(run_id, {"message": str(error)}, error=type(error).__name__)

    def _finish(
        self,
        run_id: UUID,
        value: JsonValue,
        message: AIMessage | None = None,
        *,
        error: str | None = None,
    ) -> None:
        event = self._pending.pop(run_id, None)
        self.outputs = value
        if event is None or self._recorder is None:
            return
        usage = message.usage_metadata if message else None
        self._ids[run_id] = self._recorder.record(
            Step(
                event.kind,
                event.name,
                event.started_at,
                (time.monotonic() - event.tick) * 1000,
                TraceStepStatus.ERROR if error else TraceStepStatus.SUCCESS,
                inputs=event.inputs,
                outputs=value,
                error=error,
                model=event.model,
                parent_id=self._ids.get(event.parent) if event.parent else None,
                tokens_in=usage["input_tokens"] if usage else None,
                tokens_out=usage["output_tokens"] if usage else None,
            )
        )
