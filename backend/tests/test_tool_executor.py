import asyncio
from collections.abc import Awaitable, Callable

import httpx
import pytest
from pydantic import BaseModel

from app.domain.schemas import ToolResult
from app.tools.executor import ToolExecutor, ToolFailure, ToolPolicy


class Payload(BaseModel):
    value: int


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["timeout", "http_429", "http_500", "connection_error"])
async def test_bounded_retries_and_injected_timing(failure: str) -> None:
    delays = []
    calls = 0

    async def sleep(delay: float) -> None:
        delays.append(delay)

    async def run(payload: Payload) -> object:
        nonlocal calls
        calls += 1
        raise ToolFailure(failure, retryable=True)

    executor = ToolExecutor(sleep=sleep, jitter=lambda: 0.05, clock=lambda: 1.0)
    result = await executor.execute(
        {"value": 1},
        Payload,
        Payload,
        run,
        provider="provider",
        policy=ToolPolicy(attempts=3, backoff_s=0.1),
    )
    assert not result.ok and result.error == failure
    assert calls == 3
    assert delays == pytest.approx([0.15, 0.25])
    assert result.latency_ms == 0


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("error", "code"),
    [
        (
            httpx.HTTPStatusError(
                "auth",
                request=httpx.Request("GET", "https://example.test"),
                response=httpx.Response(401),
            ),
            "http_401",
        ),
        (
            httpx.HTTPStatusError(
                "bad request",
                request=httpx.Request("GET", "https://example.test"),
                response=httpx.Response(422),
            ),
            "http_422",
        ),
        (ValueError("secret-like upstream details"), "invalid_response"),
        (RuntimeError("unexpected details"), "tool_error"),
    ],
)
async def test_nonretryable_failures_are_sanitized(error: Exception, code: str) -> None:
    calls = 0

    async def run(payload: Payload) -> object:
        nonlocal calls
        calls += 1
        raise error

    executor = ToolExecutor()
    result = await executor.execute({"value": 1}, Payload, Payload, run, provider="service")
    assert result.error == code
    assert calls == 1


@pytest.mark.asyncio
async def test_validation_and_timeout() -> None:
    async def slow(payload: Payload) -> object:
        await asyncio.Event().wait()
        return payload

    async def invalid(payload: Payload) -> object:
        return {"unexpected": True}

    executor = ToolExecutor()
    policy = ToolPolicy(timeout_s=0.01, attempts=1)
    assert (await executor.execute({}, Payload, Payload, slow, provider="service")).error == (
        "invalid_input"
    )
    assert (
        await executor.execute(
            {"value": 1}, Payload, Payload, slow, provider="service", policy=policy
        )
    ).error == "timeout"
    assert (
        await executor.execute(
            {"value": 1}, Payload, Payload, invalid, provider="service", policy=policy
        )
    ).error == "invalid_response"


@pytest.mark.asyncio
async def test_breaker_cooldown_allows_only_one_half_open_probe() -> None:
    now = 10.0
    probe_started = asyncio.Event()
    release = asyncio.Event()
    executor = ToolExecutor(clock=lambda: now, failure_threshold=1, cooldown_s=5)
    policy = ToolPolicy(attempts=1)

    async def failure(payload: Payload) -> object:
        raise ToolFailure("http_500", retryable=True)

    async def probe(payload: Payload) -> object:
        probe_started.set()
        await release.wait()
        return payload

    async def call(
        operation: Callable[[Payload], Awaitable[object]], provider: str = "one"
    ) -> ToolResult[Payload]:
        return await executor.execute(
            {"value": 1}, Payload, Payload, operation, provider=provider, policy=policy
        )

    assert (await call(failure)).error == "http_500"
    assert (await call(failure)).error == "circuit_open"
    assert (await call(failure, "two")).error == "http_500"
    now += 5
    task = asyncio.create_task(call(probe))
    await probe_started.wait()
    assert (await call(failure)).error == "circuit_open"
    release.set()
    assert (await task).ok
    assert (await call(probe)).ok


@pytest.mark.asyncio
async def test_executor_concurrency_limit() -> None:
    active = 0
    peak = 0

    async def operation(payload: Payload) -> object:
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        await asyncio.sleep(0)
        active -= 1
        return payload

    executor = ToolExecutor(concurrency=2)
    results = await asyncio.gather(
        *(
            executor.execute({"value": n}, Payload, Payload, operation, provider="service")
            for n in range(8)
        )
    )
    assert all(result.ok for result in results)
    assert peak == 2


@pytest.mark.asyncio
async def test_failed_half_open_probe_reopens_the_breaker() -> None:
    now = 0.0
    calls = 0
    executor = ToolExecutor(clock=lambda: now, failure_threshold=1, cooldown_s=5)

    async def call(_: Payload) -> object:
        nonlocal calls
        calls += 1
        raise httpx.ConnectError("mocked connection failure")

    for time, expected in (
        (0.0, "connection_error"),
        (5.0, "connection_error"),
        (9.0, "circuit_open"),
    ):
        now = time
        result = await executor.execute(
            {"value": 1},
            Payload,
            Payload,
            call,
            provider="upstream",
            policy=ToolPolicy(attempts=1),
        )
        assert result.error == expected
    assert calls == 2
