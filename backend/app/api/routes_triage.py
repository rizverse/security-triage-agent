"""Synchronous and streamed triage for API users and bundled demo samples."""

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import Field
from starlette.responses import StreamingResponse

from app.agent.orchestrator import AgentOrchestrator
from app.api.access import Access
from app.api.problems import problem_responses
from app.api.routes_samples import list_samples
from app.api.streaming import stream_triage
from app.domain.schemas import Alert, DomainModel, TriageReport

_SSE_RESPONSE = {
    "description": "JSON report, or step events followed by a report or error when stream=true.",
    "content": {
        "text/event-stream": {
            "schema": {"type": "string"},
            "x-sse-events": {
                "step": {"$ref": "#/components/schemas/StreamStep"},
                "report": {"$ref": "#/components/schemas/TriageReport"},
                "error": {"$ref": "#/components/schemas/Problem"},
            },
            "example": 'event: step\ndata: {"step_id":"s1","name":"sanitize_alert"}\n\n',
        },
    },
}


class DemoRequest(DomainModel):
    """Select a bundled sample by its identifier."""

    sample_id: str = Field(min_length=1, max_length=100)


def _responses(*statuses: int) -> dict[int | str, dict[str, Any]]:
    return {200: _SSE_RESPONSE, **problem_responses(400, 413, 415, 422, 429, 500, 503, *statuses)}


async def _triage(
    agent: AgentOrchestrator,
    alert: Alert,
    *,
    stream: bool,
    no_cache: bool,
) -> TriageReport | StreamingResponse:
    if stream:
        return stream_triage(agent, alert, no_cache=no_cache)
    try:
        return (await agent.run(alert, no_cache=no_cache)).report
    except Exception:
        raise HTTPException(500, "The triage request could not be completed.") from None


def triage_router(
    agent: AgentOrchestrator,
    demo_agent: AgentOrchestrator,
    access: Access,
) -> APIRouter:
    """Expose authenticated triage and an independently rate-limited public demo."""
    router = APIRouter(prefix="/api/v1", tags=["Triage"])
    samples = {sample.id: sample for sample in list_samples()}

    @router.post(
        "/triage",
        dependencies=[Depends(access.authorize)],
        response_model=TriageReport,
        responses=_responses(401),
    )
    async def triage(
        alert: Alert,
        stream: bool = False,
        no_cache: bool = False,
    ) -> TriageReport | StreamingResponse:
        """Run triage or stream live steps over SSE."""
        return await _triage(agent, alert, stream=stream, no_cache=no_cache)

    @router.post(
        "/demo/triage",
        dependencies=[Depends(access.demo)],
        response_model=TriageReport,
        responses=_responses(404),
    )
    async def demo(data: DemoRequest, stream: bool = False) -> TriageReport | StreamingResponse:
        """Run the offline mock on a known synthetic sample."""
        alert = samples.get(data.sample_id)
        if alert is None:
            raise HTTPException(404, "Sample alert was not found.")
        return await _triage(demo_agent, alert, stream=stream, no_cache=False)

    return router
