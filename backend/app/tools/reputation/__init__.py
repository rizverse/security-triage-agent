"""Route passive reputation lookups and expose LangChain tools."""

from collections.abc import Awaitable, Callable

import httpx
from langchain_core.tools import tool

from app.domain.schemas import DomainModel
from app.tools.context import current_tool_settings
from app.tools.executor import ToolExecutor, ToolPolicy, tool_executor
from app.tools.reputation.models import IPInput, ReputationEnvelope, ReputationResult, URLInput
from app.tools.reputation.providers import AbuseIPDB, ReputationProvider, URLhaus, VirusTotal
from app.tools.reputation.validation import is_public


class ProviderRouter:
    """Try supported configured providers in priority order."""

    def __init__(
        self,
        executor: ToolExecutor,
        ip_providers: tuple[ReputationProvider, ...],
        url_providers: tuple[ReputationProvider, ...],
        policy: ToolPolicy | None = None,
    ) -> None:
        self._executor = executor
        self._ip_providers = ip_providers
        self._url_providers = url_providers
        self._policy = policy

    async def lookup_ip(self, ip: str) -> ReputationEnvelope:
        """Return internal, passive public reputation, or a sanitized failure."""
        try:
            request = IPInput(ip=ip)
            if not is_public(request.ip):
                response = await self._executor.execute(
                    request,
                    IPInput,
                    ReputationResult,
                    _internal_ip,
                    provider="internal",
                    use_breaker=False,
                )
                return ReputationEnvelope.model_validate(response.model_dump())
            return await self._route(
                request,
                IPInput,
                self._ip_providers,
                lambda provider, data: provider.lookup_ip(data.ip),
            )
        except ValueError:
            return ReputationEnvelope(ok=False, error="invalid_input")
        except Exception:
            return ReputationEnvelope(ok=False, error="tool_error")

    async def lookup_url(self, url: str) -> ReputationEnvelope:
        """Validate a URL/domain and perform passive reputation lookups."""
        try:
            return await self._route(
                URLInput(url=url),
                URLInput,
                self._url_providers,
                lambda provider, data: provider.lookup_url(data.url),
            )
        except ValueError:
            return ReputationEnvelope(ok=False, error="invalid_input")
        except Exception:
            return ReputationEnvelope(ok=False, error="tool_error")

    async def _route[Input: DomainModel](
        self,
        request: Input,
        schema: type[Input],
        providers: tuple[ReputationProvider, ...],
        lookup: Callable[[ReputationProvider, Input], Awaitable[ReputationResult]],
    ) -> ReputationEnvelope:
        started = self._executor.clock()
        failures: list[str] = []
        attempted_fallback = False
        for provider in providers:
            if not provider.available:
                failures.append(f"{provider.name}:not_configured")
                continue

            async def call(
                data: Input, upstream: ReputationProvider = provider
            ) -> ReputationResult:
                return await lookup(upstream, data)

            attempted_fallback = attempted_fallback or bool(failures)
            result = await self._executor.execute(
                request,
                schema,
                ReputationResult,
                call,
                provider=provider.name,
                policy=self._policy,
            )
            if result.ok and result.data is not None:
                result.data.fallback_reason = ", ".join(failures) or None
                return ReputationEnvelope(
                    ok=True,
                    data=result.data,
                    provider=provider.name,
                    from_fallback=bool(failures),
                    latency_ms=self._executor.elapsed_ms(started),
                )
            failures.append(f"{provider.name}:{result.error}")

        return ReputationEnvelope(
            ok=False,
            error="unavailable",
            from_fallback=attempted_fallback,
            data=ReputationResult(verdict="unknown", fallback_reason=", ".join(failures) or None),
            latency_ms=self._executor.elapsed_ms(started),
        )


async def _internal_ip(_: IPInput) -> ReputationResult:
    return ReputationResult(verdict="internal")


async def _lookup(value: str, *, is_ip: bool) -> tuple[str, ReputationEnvelope]:
    try:
        settings = current_tool_settings()
        timeout = settings.tool_timeout_s
        async with httpx.AsyncClient(timeout=timeout, trust_env=False) as client:
            abuseipdb = AbuseIPDB(client, settings.abuseipdb_api_key, timeout)
            virustotal = VirusTotal(client, settings.virustotal_api_key, timeout)
            urlhaus = URLhaus(client, settings.urlhaus_auth_key, timeout)
            router = ProviderRouter(
                tool_executor,
                (abuseipdb, virustotal),
                (virustotal, urlhaus),
                ToolPolicy(timeout_s=timeout),
            )
            schema = IPInput(ip=value) if is_ip else URLInput(url=value)
            providers = (abuseipdb, virustotal) if is_ip else (virustotal, urlhaus)
            chain = tuple(
                provider.name if provider.available else f"{provider.name}:disabled"
                for provider in providers
            )

            async def invoke() -> ReputationEnvelope:
                return await (
                    router.lookup_ip(schema.ip)
                    if isinstance(schema, IPInput)
                    else router.lookup_url(schema.url)
                )

            result = await tool_executor.cached(
                "lookup_ip_reputation" if is_ip else "lookup_url_reputation",
                chain,
                schema.model_dump(mode="json"),
                ReputationEnvelope,
                invoke,
            )
    except ValueError:
        result = ReputationEnvelope(ok=False, error="invalid_input")
    except Exception:
        result = ReputationEnvelope(ok=False, error="tool_error")
    return result.model_dump_json(), result


@tool(args_schema=IPInput, response_format="content_and_artifact")
async def lookup_ip_reputation(ip: str) -> tuple[str, ReputationEnvelope]:
    """Check IP reputation using passive provider records."""
    return await _lookup(ip, is_ip=True)


@tool(args_schema=URLInput, response_format="content_and_artifact")
async def lookup_url_reputation(url: str) -> tuple[str, ReputationEnvelope]:
    """Check URL or domain reputation without contacting the target."""
    return await _lookup(url, is_ip=False)


_invalid = ReputationEnvelope(ok=False, error="invalid_input").model_dump_json()
lookup_ip_reputation.handle_validation_error = _invalid
lookup_url_reputation.handle_validation_error = _invalid
