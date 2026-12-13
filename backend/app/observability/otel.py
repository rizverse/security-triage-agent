"""Optional OpenTelemetry step spans."""

from __future__ import annotations

import os
from functools import lru_cache
from typing import TYPE_CHECKING
from uuid import UUID

from app.domain.enums import TraceStepStatus
from app.domain.schemas import TraceStep

if TYPE_CHECKING:
    from opentelemetry.trace import Span, Tracer


@lru_cache(maxsize=1)
def _provider_tracer() -> Tracer:
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor, SpanExporter

    protocol = os.getenv(
        "OTEL_EXPORTER_OTLP_TRACES_PROTOCOL",
        os.getenv("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf"),
    )
    exporter: SpanExporter
    if protocol == "grpc":
        from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import (
            OTLPSpanExporter as GRPCExporter,
        )

        exporter = GRPCExporter()
    else:
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import (
            OTLPSpanExporter as HTTPExporter,
        )

        exporter = HTTPExporter()

    provider = TracerProvider(resource=Resource.create({}))
    provider.add_span_processor(BatchSpanProcessor(exporter))
    return provider.get_tracer("astta")


def get_tracer(enabled: bool) -> Tracer | None:
    """Initialize an OTLP tracer only when enabled."""
    if not enabled or os.getenv("OTEL_SDK_DISABLED", "").lower() == "true":
        return None
    return _provider_tracer()


def export_step(tracer: Tracer, trace_id: UUID, step: TraceStep, parent: Span | None) -> Span:
    """Emit a span correlated to its logical triage step and parent."""
    from opentelemetry.trace import StatusCode, set_span_in_context

    start = int(step.started_at.timestamp() * 1_000_000_000)
    span = tracer.start_span(
        step.name,
        context=set_span_in_context(parent) if parent else None,
        start_time=start,
        attributes={
            "triage.trace_id": str(trace_id),
            "triage.step_id": step.step_id,
            "triage.step_type": step.type.value,
            "triage.step_status": step.status.value,
        },
    )
    if step.status in {TraceStepStatus.ERROR, TraceStepStatus.TIMEOUT}:
        span.set_status(StatusCode.ERROR, step.error)
    span.end(end_time=start + int(step.duration_ms * 1_000_000))
    return span
