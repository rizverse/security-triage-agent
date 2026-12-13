"""Bound request bodies and attach security headers at the HTTP boundary."""

from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.api.problems import SECURITY_HEADERS, problem, problem_response

_DOCS_POLICY = (
    "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; "
    "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
    "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
    "img-src 'self' data: https://fastapi.tiangolo.com; connect-src 'self'"
)
_BODY_PATHS = {"/api/v1/triage", "/api/v1/demo/triage"}


class SecurityHeaders:
    """Apply response headers even when CORS answers before the router."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def secured(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for key, value in SECURITY_HEADERS.items():
                    headers.setdefault(key, value)
                if scope["path"] in {"/docs", "/docs/oauth2-redirect"}:
                    headers["Content-Security-Policy"] = _DOCS_POLICY
                if scope.get("scheme") == "https":
                    headers.setdefault("Strict-Transport-Security", "max-age=31536000")
            await send(message)

        await self.app(scope, receive, secured)


class HTTPGuards:
    """Enforce the body limit even when a client omits Content-Length."""

    def __init__(self, app: ASGIApp, *, maximum: int) -> None:
        self.app = app
        self.maximum = maximum

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        if scope["method"] != "POST" or scope["path"].rstrip("/") not in _BODY_PATHS:
            await self.app(scope, receive, send)
            return

        headers = Headers(scope=scope)
        lengths = headers.getlist("content-length")
        if lengths and (
            len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdecimal()
        ):
            await problem_response(problem(400, "Invalid Content-Length."))(scope, receive, send)
            return
        if lengths and (
            len(lengths[0].lstrip("0")) > 10 or int(lengths[0].lstrip("0") or "0") > self.maximum
        ):
            await self._too_large(scope, receive, send)
            return

        media = headers.get("content-type", "").split(";", 1)[0].strip().lower()
        encoding = headers.get("content-encoding", "identity").lower()
        if media != "application/json" or encoding != "identity":
            response = problem_response(problem(415, "Send an uncompressed application/json body."))
            await response(scope, receive, send)
            return

        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            if len(body) + len(chunk) > self.maximum:
                await self._too_large(scope, receive, send)
                return
            body.extend(chunk)
            if not message.get("more_body", False):
                break
        sent = False

        async def replay() -> Message:
            nonlocal sent
            if sent:
                return await receive()
            sent = True
            return {"type": "http.request", "body": bytes(body), "more_body": False}

        await self.app(scope, replay, send)

    async def _too_large(self, scope: Scope, receive: Receive, send: Send) -> None:
        response = problem_response(problem(413, "The request body exceeds the configured limit."))
        await response(scope, receive, send)
