"""Send ordered, redacted step updates as they are recorded."""

import asyncio
from collections.abc import AsyncGenerator
from contextlib import aclosing, suppress
from datetime import datetime
from typing import Literal

from pydantic import BaseModel
from starlette.responses import StreamingResponse
from starlette.types import Send

from app.agent.orchestrator import AgentOrchestrator
from app.api.problems import problem
from app.domain.enums import CacheStatus, TraceStepStatus, TraceStepType
from app.domain.schemas import Alert, DomainModel, TraceStep


class StreamStep(DomainModel):
    """Presentation metadata for one recorded step."""

    step_id: str
    parent_id: str | None
    type: TraceStepType
    name: str
    started_at: datetime
    duration_ms: float
    status: TraceStepStatus
    tokens_in: int | None
    tokens_out: int | None
    cost_usd: float | None
    cache: CacheStatus | None
    fallback_reason: str | None


type EventName = Literal["step", "report", "error"]


async def _events(
    agent: AgentOrchestrator,
    alert: Alert,
    *,
    no_cache: bool,
) -> AsyncGenerator[str]:
    queue: asyncio.Queue[tuple[EventName, BaseModel]] = asyncio.Queue()

    def observe(step: TraceStep) -> None:
        payload = step.model_dump(include=set(StreamStep.model_fields))
        queue.put_nowait(("step", StreamStep.model_validate(payload)))

    async def run() -> None:
        try:
            result = await agent.run(alert, no_cache=no_cache, on_step=observe)
            queue.put_nowait(("report", result.report))
        except Exception:
            queue.put_nowait(("error", problem(500, "The triage stream could not be completed.")))

    task = asyncio.create_task(run())
    try:
        while True:
            try:
                async with asyncio.timeout(10):
                    event, payload = await queue.get()
            except TimeoutError:
                yield ": keep-alive\n\n"
                continue
            yield f"event: {event}\ndata: {payload.model_dump_json()}\n\n"
            if event != "step":
                break
    finally:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task


class _TriageStream(StreamingResponse):
    def __init__(self, events: AsyncGenerator[str]) -> None:
        self._events = events
        super().__init__(
            events,
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store, no-transform", "X-Accel-Buffering": "no"},
        )

    async def stream_response(self, send: Send) -> None:
        async with aclosing(self._events):
            await super().stream_response(send)


def stream_triage(agent: AgentOrchestrator, alert: Alert, *, no_cache: bool) -> StreamingResponse:
    """Return an SSE response that stops work when the client disconnects."""
    return _TriageStream(_events(agent, alert, no_cache=no_cache))
