"""FastAPI entry point for the triage service."""

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.agent.orchestrator import AgentOrchestrator
from app.api.routes_samples import router as samples_router
from app.api.routes_traces import traces_router
from app.api.routes_triage import triage_router
from app.config import Settings
from app.observability.store import TraceStore


def create_app(
    settings: Settings | None = None, *, trace_store: TraceStore | None = None
) -> FastAPI:
    """Create the API using the supplied settings or the current environment."""
    config = settings if settings is not None else Settings()
    api = FastAPI(title=config.app_name)
    agent = AgentOrchestrator(config, store=trace_store)

    @api.exception_handler(RequestValidationError)
    async def invalid_request(_request: object, error: RequestValidationError) -> JSONResponse:
        return JSONResponse(
            {
                "detail": [
                    {"loc": list(issue["loc"]), "type": issue["type"]} for issue in error.errors()
                ]
            },
            status_code=422,
        )

    @api.get("/health", include_in_schema=False)
    @api.get("/api/v1/health")
    async def health() -> dict[str, str]:
        """Report that the API process is responding."""
        return {"status": "ok"}

    api.include_router(samples_router)
    api.include_router(triage_router(agent))
    api.include_router(traces_router(agent.store))
    return api


app = create_app()
