"""Public liveness and dependency readiness checks."""

import asyncio

from fastapi import APIRouter, HTTPException

from app.api.problems import problem_responses
from app.api.rate_limit import RateLimiter


def health_router(limiter: RateLimiter) -> APIRouter:
    """Expose liveness independently of the runtime database."""
    router = APIRouter(tags=["Service"])

    @router.get("/health", include_in_schema=False)
    @router.get("/api/v1/health")
    async def health() -> dict[str, str]:
        """Report that the API process is responding."""
        return {"status": "ok"}

    @router.get("/api/v1/ready", responses=problem_responses(503))
    async def ready() -> dict[str, str]:
        """Check access to the configured distributed rate-limit table."""
        try:
            async with asyncio.timeout(3):
                await limiter.ready()
        except Exception:
            raise HTTPException(503, "A required service dependency is unavailable.") from None
        return {"status": "ready"}

    return router
