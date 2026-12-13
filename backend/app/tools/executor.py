"""Shared validation and fault handling for triage tool calls."""

import asyncio
import random
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

import httpx
from pydantic import BaseModel, Field

from app.domain.schemas import DomainModel, ToolResult

type Clock = Callable[[], float]
type Sleep = Callable[[float], Awaitable[None]]


class ToolPolicy(DomainModel):
    """Per-attempt timeout, bounded attempts, and initial backoff."""

    timeout_s: float = Field(default=3, gt=0, allow_inf_nan=False)
    attempts: int = Field(default=2, ge=1, le=6)
    backoff_s: float = Field(default=0.15, ge=0, allow_inf_nan=False)


class ToolFailure(Exception):
    """A sanitized failure from a tool or upstream provider."""

    def __init__(self, code: str, *, retryable: bool = False) -> None:
        super().__init__(code)
        self.code = code
        self.retryable = retryable


@dataclass
class _Circuit:
    failures: int = 0
    open_until: float | None = None
    probing: bool = False
    generation: int = 0


def _classify(error: Exception) -> ToolFailure:
    if isinstance(error, ToolFailure):
        return error
    if isinstance(error, TimeoutError | httpx.TimeoutException):
        return ToolFailure("timeout", retryable=True)
    if isinstance(error, httpx.HTTPStatusError):
        status = error.response.status_code
        code = "not_found" if status == 404 else f"http_{status}"
        return ToolFailure(code, retryable=status == 429 or 500 <= status < 600)
    if isinstance(error, httpx.NetworkError | ConnectionError):
        return ToolFailure("connection_error", retryable=True)
    if isinstance(error, ValueError):
        return ToolFailure("invalid_response")
    return ToolFailure("tool_error")


class ToolExecutor:
    """Validate and execute bounded operations on one asyncio event loop."""

    def __init__(
        self,
        *,
        concurrency: int = 8,
        failure_threshold: int = 3,
        cooldown_s: float = 30,
        clock: Clock = time.monotonic,
        sleep: Sleep = asyncio.sleep,
        jitter: Callable[[], float] = lambda: random.uniform(0, 0.05),
    ) -> None:
        if concurrency < 1 or failure_threshold < 1 or cooldown_s < 0:
            raise ValueError("Invalid executor limits")
        self._slots = asyncio.Semaphore(concurrency)
        self._threshold = failure_threshold
        self._cooldown = cooldown_s
        self.clock = clock
        self._sleep = sleep
        self._jitter = jitter
        self._circuits: dict[str, _Circuit] = {}

    def elapsed_ms(self, started: float) -> float:
        """Return elapsed milliseconds using the injected clock."""
        return max(0, (self.clock() - started) * 1_000)

    def _permit(self, provider: str) -> tuple[_Circuit, int] | None:
        circuit = self._circuits.setdefault(provider, _Circuit())
        if circuit.open_until is not None:
            if self.clock() < circuit.open_until or circuit.probing:
                return None
            circuit.probing = True
        return circuit, circuit.generation

    def _finish(self, circuit: _Circuit, generation: int, failure: ToolFailure | None) -> None:
        if circuit.generation != generation:
            return
        circuit.probing = False
        if failure is None or not (
            failure.retryable or failure.code in {"invalid_response", "tool_error"}
        ):
            circuit.failures = 0
            circuit.open_until = None
        else:
            circuit.failures += 1
            if circuit.open_until is not None or circuit.failures >= self._threshold:
                circuit.open_until = self.clock() + self._cooldown
                circuit.generation += 1

    async def _attempt[Input: BaseModel, Output: BaseModel](
        self,
        operation: Callable[[Input], Awaitable[object]],
        inputs: Input,
        schema: type[Output],
        timeout: float,
    ) -> Output:
        async with asyncio.timeout(timeout), self._slots:
            data = await operation(inputs)
            return schema.model_validate(data.model_dump() if isinstance(data, BaseModel) else data)

    async def execute[Input: BaseModel, Output: BaseModel](
        self,
        args: object,
        input_schema: type[Input],
        output_schema: type[Output],
        operation: Callable[[Input], Awaitable[object]],
        *,
        provider: str,
        policy: ToolPolicy | None = None,
        use_breaker: bool = True,
    ) -> ToolResult[Output]:
        """Return validated data or a sanitized error. Task cancellation propagates."""
        try:
            inputs = input_schema.model_validate(args)
        except Exception:
            return ToolResult(ok=False, provider=provider, error="invalid_input")

        policy = policy if policy is not None else ToolPolicy()
        ticket = None
        try:
            started = self.clock()
            if use_breaker:
                ticket = self._permit(provider)
                if ticket is None:
                    return ToolResult(ok=False, provider=provider, error="circuit_open")

            output, failure = await self._run(operation, inputs, output_schema, policy)
            if ticket is not None:
                self._finish(*ticket, failure)
            return ToolResult(
                ok=failure is None,
                data=output,
                error=failure.code if failure else None,
                provider=provider,
                latency_ms=self.elapsed_ms(started),
            )
        except Exception:
            return ToolResult(ok=False, provider=provider, error="tool_error")
        finally:
            if ticket is not None and ticket[0].generation == ticket[1]:
                ticket[0].probing = False

    async def _run[Input: BaseModel, Output: BaseModel](
        self,
        operation: Callable[[Input], Awaitable[object]],
        inputs: Input,
        schema: type[Output],
        policy: ToolPolicy,
    ) -> tuple[Output | None, ToolFailure | None]:
        for attempt in range(policy.attempts):
            try:
                return await self._attempt(operation, inputs, schema, policy.timeout_s), None
            except Exception as error:
                failure = _classify(error)
                if not failure.retryable or attempt + 1 == policy.attempts:
                    return None, failure
                await self._sleep(policy.backoff_s * 2**attempt + max(0, self._jitter()))
        raise AssertionError("ToolPolicy guarantees at least one attempt")

    def execute_local[Input: BaseModel, Envelope: BaseModel](
        self,
        args: object,
        input_schema: type[Input],
        envelope_schema: type[Envelope],
        operation: Callable[[Input], BaseModel],
    ) -> Envelope:
        """Validate an existing synchronous bounded local tool and its envelope."""
        try:
            inputs = input_schema.model_validate(args)
        except Exception:
            return envelope_schema.model_validate(
                {"ok": False, "provider": "local", "error": "Invalid log parser input"}
            )
        try:
            return envelope_schema.model_validate(operation(inputs).model_dump())
        except Exception:
            return envelope_schema.model_validate(
                {"ok": False, "provider": "local", "error": "invalid_response"}
            )


tool_executor = ToolExecutor()
