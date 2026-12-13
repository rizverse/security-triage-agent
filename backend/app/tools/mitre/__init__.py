"""Retrieve ATT&CK techniques using a versioned local or pgvector index."""

import asyncio

import httpx
from langchain_core.tools import tool
from psycopg import OperationalError

from app.config import Settings
from app.tools.context import current_tool_settings
from app.tools.executor import ToolExecutor, ToolFailure, ToolPolicy, tool_executor
from app.tools.mitre.embeddings import Embedder, FakeEmbedder, configured_embedder
from app.tools.mitre.index import MitreIndex, PostgresMitreIndex, fixture_index
from app.tools.mitre.models import RetrievalEnvelope, RetrievalInput, RetrievalResult


class MitreRetriever:
    """Run a semantic lookup through the shared tool executor."""

    def __init__(
        self,
        index: MitreIndex,
        embedder: Embedder,
        executor: ToolExecutor,
        *,
        provider: str = "fixture",
        policy: ToolPolicy | None = None,
    ) -> None:
        self.index = index
        self.embedder = embedder
        self.executor = executor
        self.provider = provider
        self.policy = policy

    async def retrieve(self, query: str, top_k: int = 5) -> RetrievalEnvelope:
        """Return ranked technique matches without exposing upstream failures."""

        async def search(data: RetrievalInput) -> RetrievalResult:
            (vector,) = await self.embedder.embed([data.query])
            try:
                return RetrievalResult(matches=await self.index.search(vector, data.top_k))
            except OperationalError as error:
                raise ToolFailure("connection_error", retryable=True) from error

        response = await self.executor.execute(
            {"query": query, "top_k": top_k},
            RetrievalInput,
            RetrievalResult,
            search,
            provider=self.provider,
            policy=self.policy,
            use_breaker=self.provider != "fixture",
        )
        return RetrievalEnvelope.model_validate(response.model_dump())


def _backend(
    settings: Settings,
    client: httpx.AsyncClient,
) -> tuple[MitreIndex, Embedder, str]:
    url = settings.database_url
    if url and url.get_secret_value().strip():
        embedder = configured_embedder(settings, client)
        return (
            PostgresMitreIndex(url, settings.mitre_version, embedder.model_id),
            embedder,
            "pgvector",
        )
    return fixture_index(), FakeEmbedder(), "fixture"


async def allowed_technique_ids(settings: Settings | None = None) -> set[str]:
    """Return IDs usable by the report validator, or an empty set if unavailable."""
    try:
        settings = settings if settings is not None else Settings()
        async with httpx.AsyncClient(timeout=settings.tool_timeout_s, trust_env=False) as client:
            index, _, _ = _backend(settings, client)
            async with asyncio.timeout(settings.tool_timeout_s):
                return await index.allowed_technique_ids()
    except Exception:
        return set()


@tool(args_schema=RetrievalInput, response_format="content_and_artifact")
async def retrieve_mitre_techniques(query: str, top_k: int = 5) -> tuple[str, RetrievalEnvelope]:
    """Retrieve the closest ATT&CK techniques by semantic similarity."""
    try:
        settings = current_tool_settings()
        async with httpx.AsyncClient(timeout=settings.tool_timeout_s, trust_env=False) as client:
            index, embedder, provider = _backend(settings, client)
            retriever = MitreRetriever(
                index,
                embedder,
                tool_executor,
                provider=provider,
                policy=ToolPolicy(timeout_s=settings.tool_timeout_s),
            )
            request = RetrievalInput(query=query, top_k=top_k)
            response = await tool_executor.cached(
                "retrieve_mitre_techniques",
                (provider, settings.mitre_version, embedder.model_id),
                request.model_dump(mode="json"),
                RetrievalEnvelope,
                lambda: retriever.retrieve(request.query, request.top_k),
            )
    except ValueError:
        response = RetrievalEnvelope(ok=False, error="invalid_input")
    except Exception:
        response = RetrievalEnvelope(ok=False, error="tool_error")
    return response.model_dump_json(), response


retrieve_mitre_techniques.handle_validation_error = RetrievalEnvelope(
    ok=False,
    error="invalid_input",
).model_dump_json()
