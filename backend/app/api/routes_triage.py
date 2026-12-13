"""Minimal Phase 5 synchronous triage endpoint."""

from fastapi import APIRouter, HTTPException

from app.agent.orchestrator import AgentOrchestrator
from app.domain.schemas import Alert, TriageReport


def triage_router(agent: AgentOrchestrator) -> APIRouter:
    """Expose the Phase 5 triage endpoint."""
    router = APIRouter(prefix="/api/v1")

    @router.post("/triage")
    async def triage(alert: Alert) -> TriageReport:
        try:
            return (await agent.run(alert)).report
        except Exception:
            raise HTTPException(500, "Unexpected triage error") from None

    return router
