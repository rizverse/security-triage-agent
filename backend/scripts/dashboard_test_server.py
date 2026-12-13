"""Serve an isolated mock dashboard fixture for browser tests only."""

import asyncio

import uvicorn
from pydantic import SecretStr
from starlette.datastructures import Headers
from starlette.responses import Response
from starlette.types import Message, Receive, Scope, Send

from app.asyncio_compat import configure_event_loop
from app.config import Settings


def fixture_app() -> uvicorn.Config:
    """Build an isolated ASGI application and hold the first demo report until released."""
    Settings.model_config["env_file"] = None
    from app.main import create_app

    api = create_app(
        Settings(
            database_url=None,
            llm_providers="mock",
            embedding_provider="fake",
            demo_mode=True,
            api_keys=SecretStr("playwright-backend-fixture"),
            api_rate_limit=1000,
            demo_rate_limit=1000,
            trace_otel_enabled=False,
        )
    )
    release = asyncio.Event()

    async def gated(scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and scope["path"] == "/__test/release":
            release.set()
            await Response(status_code=204)(scope, receive, send)
            return

        async def forward(message: Message) -> None:
            body = message.get("body", b"")
            if (
                scope["type"] == "http"
                and scope["path"] == "/api/v1/demo/triage"
                and Headers(scope=scope).get("x-api-key") is not None
            ):
                raise AssertionError("Public demo forwarded a private backend key")
            if message["type"] == "http.response.body" and body.startswith(b"event: report"):
                async with asyncio.timeout(20):
                    await release.wait()
            await send(message)

        await api(scope, receive, forward)

    return uvicorn.Config(gated, host="127.0.0.1", port=8188, log_level="warning", lifespan="off")


async def main() -> None:
    """Run the fixture on loopback."""
    await uvicorn.Server(fixture_app()).serve()


if __name__ == "__main__":
    configure_event_loop()
    asyncio.run(main())
