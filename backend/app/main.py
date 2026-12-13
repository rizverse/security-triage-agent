"""FastAPI entry point for the triage service."""

from fastapi import Depends, FastAPI
from starlette.middleware.cors import CORSMiddleware

from app.agent.orchestrator import AgentOrchestrator
from app.api.access import Access
from app.api.middleware import HTTPGuards, SecurityHeaders
from app.api.problems import install_problems
from app.api.rate_limit import RateLimiter, build_rate_limiter
from app.api.routes_health import health_router
from app.api.routes_metrics import metrics_router
from app.api.routes_samples import router as samples_router
from app.api.routes_traces import traces_router
from app.api.routes_triage import triage_router
from app.api.streaming import StreamStep
from app.config import Settings
from app.llm.metrics import InMemoryMetrics, MetricsRegistry
from app.observability.store import TraceStore


def create_app(
    settings: Settings | None = None,
    *,
    trace_store: TraceStore | None = None,
    limiter: RateLimiter | None = None,
    metrics: MetricsRegistry | None = None,
) -> FastAPI:
    """Create an independently configured application instance."""
    config = settings if settings is not None else Settings()
    url = config.database_url
    if config.database_required and (url is None or not url.get_secret_value().strip()):
        raise RuntimeError("A runtime database connection must be configured.")
    api = FastAPI(title=config.app_name, version="1.0.0", redoc_url=None)
    registry = metrics if metrics is not None else InMemoryMetrics()
    limiter = limiter if limiter is not None else build_rate_limiter(config)
    access = Access(config, limiter)
    agent = AgentOrchestrator(config, store=trace_store, metrics=registry)
    demo_config = config.model_copy(
        update={
            "llm_providers": "mock",
            "database_url": None,
            "embedding_provider": "fake",
            "agent_token_budget": min(config.agent_token_budget, config.demo_token_budget),
            "otel_enabled": False,
        }
    )
    demo_agent = AgentOrchestrator(demo_config, metrics=registry, allow_trace_export=False)

    install_problems(api, StreamStep)
    # Install CORS outside the request guard so allowed origins can read body-limit errors.
    api.add_middleware(HTTPGuards, maximum=config.api_max_body_bytes)
    api.add_middleware(
        CORSMiddleware,
        allow_origins=config.cors_origins,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type", "X-API-Key"],
        expose_headers=["Retry-After"],
    )
    api.add_middleware(SecurityHeaders)
    api.include_router(health_router(limiter))
    api.include_router(samples_router)
    api.include_router(triage_router(agent, demo_agent, access))
    api.include_router(traces_router(agent.store), dependencies=[Depends(access.authorize)])
    api.include_router(metrics_router(registry), dependencies=[Depends(access.authorize)])
    return api


app = create_app()
