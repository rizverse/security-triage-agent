"""Emit one JSON log record per step and run, with async-local correlation."""

import json
import logging
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import UTC, datetime
from uuid import UUID

from pydantic import JsonValue

trace_id: ContextVar[str | None] = ContextVar("trace_id", default=None)
step_id: ContextVar[str | None] = ContextVar("step_id", default=None)
logger = logging.getLogger("app.observability")
logger.setLevel(logging.DEBUG)
logger.addHandler(logging.StreamHandler())
logger.propagate = False


@contextmanager
def correlate(run: UUID | None = None, step: str | None = None) -> Iterator[None]:
    """Bind correlation IDs for the duration of an operation."""
    run_token = trace_id.set(str(run) if run else trace_id.get())
    step_token = step_id.set(step)
    try:
        yield
    finally:
        step_id.reset(step_token)
        trace_id.reset(run_token)


def emit(threshold: str, event: str, *, level: int = logging.INFO, **fields: JsonValue) -> None:
    """Log a structured event from already redacted data."""
    if level < logging.getLevelNamesMapping()[threshold]:
        return
    logger.log(
        level,
        json.dumps(
            {
                "timestamp": datetime.now(UTC).isoformat(),
                "level": logging.getLevelName(level),
                "event": event,
                "trace_id": trace_id.get(),
                "step_id": step_id.get(),
                **fields,
            },
            ensure_ascii=True,
        ),
    )
