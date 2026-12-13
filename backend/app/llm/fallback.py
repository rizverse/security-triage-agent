"""Ordered LLM fallback with a shared per-provider circuit breaker."""

from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from typing import Literal

from app.llm.factory import Candidate
from app.llm.failures import ModelFailure
from app.llm.metrics import MetricsRegistry
from app.tools.circuit_breaker import ProviderCircuitBreaker


@dataclass(frozen=True)
class RouterEvent:
    """A skipped candidate or a transition between candidates."""

    kind: Literal["circuit_skip", "fallback"]
    source: Candidate
    reason: str
    target: Candidate | None = None


class RoutingFailure(Exception):
    """No candidate could finish the run, or a fatal provider error ended it."""


class FallbackRouter:
    """Run available live models in order, with any configured demo candidates last."""

    def __init__(
        self,
        candidates: Sequence[Candidate],
        breaker: ProviderCircuitBreaker,
        metrics: MetricsRegistry,
    ) -> None:
        self._candidates = tuple(sorted(candidates, key=lambda candidate: candidate.demo))
        self._breaker = breaker
        self._metrics = metrics

    @property
    def first(self) -> Candidate:
        """The first configured candidate after moving demo models to the end."""
        return self._candidates[0]

    async def run[T](
        self,
        invoke: Callable[[Candidate], Awaitable[T]],
        record: Callable[[RouterEvent], None],
        check_budget: Callable[[], None],
    ) -> T:
        """Use each eligible candidate once, preserving caller-owned run state."""
        previous: Candidate | None = None
        reason = "no_available_candidate"
        for candidate in self._candidates:
            check_budget()
            permit = self._breaker.acquire(candidate.provider)
            if permit is None:
                record(RouterEvent("circuit_skip", candidate, "circuit_open"))
                if previous is None:
                    previous, reason = candidate, "circuit_open"
                continue
            try:
                if previous is not None:
                    self._metrics.increment("llm_fallbacks")
                    record(RouterEvent("fallback", previous, reason, candidate))
                result = await invoke(candidate)
                self._breaker.finish(permit, failed=False)
                return result
            except ModelFailure as error:
                reason = error.failure.code
                self._metrics.provider_error(candidate.provider, reason)
                if not error.failure.can_fallback:
                    self._breaker.finish(permit, failed=False)
                    raise RoutingFailure(f"Model call failed ({reason}).") from None
                if self._breaker.finish(permit, failed=True):
                    self._metrics.increment("circuit_opens")
                previous = candidate
            finally:
                self._breaker.release(permit)
        raise RoutingFailure(f"No eligible model finished the run ({reason}).")
