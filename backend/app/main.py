"""FastAPI entry point for the triage service."""

from fastapi import FastAPI

from app.api.routes_samples import router as samples_router
from app.config import Settings


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create the API using the supplied settings or the current environment."""
    config = settings if settings is not None else Settings()
    api = FastAPI(title=config.app_name)

    @api.get("/health", include_in_schema=False)
    @api.get("/api/v1/health")
    async def health() -> dict[str, str]:
        """Report that the API process is responding."""
        return {"status": "ok"}

    api.include_router(samples_router)
    return api


app = create_app()
