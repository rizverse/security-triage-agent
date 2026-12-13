"""Read stored trace reports and step trees."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, HTTPException, Query
from pydantic import Field

from app.api.problems import problem_responses
from app.domain.enums import ReportStatus, Verdict
from app.domain.schemas import DomainModel, TraceStep, TriageReport
from app.observability.store import TraceStore, TraceSummary


class StepNode(TraceStep):
    """One step with its chronologically ordered children."""

    children: list["StepNode"] = Field(default_factory=list)


class TraceDetail(DomainModel):
    """Read one trace and its validated report."""

    trace_id: UUID
    report: TriageReport
    steps: list[StepNode]


class TracePage(DomainModel):
    """Newest-first offset page with a continuation offset when available."""

    items: list[TraceSummary]
    limit: int
    offset: int
    next_offset: int | None


def traces_router(store: TraceStore) -> APIRouter:
    """Expose list and detail routes for the selected trace store."""
    router = APIRouter(prefix="/api/v1/traces")

    @router.get("", responses=problem_responses(401, 422, 429, 503))
    async def list_traces(
        limit: Annotated[int, Query(ge=1, le=100)] = 20,
        offset: Annotated[int, Query(ge=0, le=2_147_483_647)] = 0,
        status: ReportStatus | None = None,
        verdict: Verdict | None = None,
    ) -> TracePage:
        try:
            items = await store.list(limit=limit + 1, offset=offset, status=status, verdict=verdict)
        except Exception:
            raise HTTPException(503, "Trace storage unavailable") from None
        return TracePage(
            items=items[:limit],
            limit=limit,
            offset=offset,
            next_offset=offset + limit if len(items) > limit else None,
        )

    @router.get("/{trace_id}", responses=problem_responses(401, 404, 422, 429, 503))
    async def read_trace(trace_id: UUID) -> TraceDetail:
        try:
            record = await store.get(trace_id)
        except Exception:
            raise HTTPException(503, "Trace storage unavailable") from None
        if record is None:
            raise HTTPException(404, "Trace not found")
        nodes = {step.step_id: StepNode.model_validate(step.model_dump()) for step in record.steps}
        roots = []
        for node in nodes.values():
            parent = nodes.get(node.parent_id) if node.parent_id else None
            if parent is None:
                roots.append(node)
            else:
                parent.children.append(node)
        return TraceDetail(trace_id=trace_id, report=record.report, steps=roots)

    return router
