"""API key authentication and independent public demo rate limits."""

import asyncio
import hashlib
import hmac
import os
from ipaddress import IPv6Address, ip_address
from typing import Annotated

from fastapi import HTTPException, Request, Security
from fastapi.security import APIKeyHeader

from app.api.rate_limit import RateLimiter
from app.config import Settings

_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


def _digest(value: str) -> bytes:
    return hashlib.sha256(value.encode()).digest()


class Access:
    """Check API keys and apply configured request budgets."""

    def __init__(self, settings: Settings, limiter: RateLimiter) -> None:
        self._settings = settings
        self._limiter = limiter
        self._keys = tuple(_digest(key) for key in settings.api_key_values)
        self._vercel = os.environ.get("VERCEL") == "1"

    async def authorize(
        self,
        request: Request,
        key: Annotated[str | None, Security(_key_header)],
    ) -> None:
        """Authenticate a single header and charge the key's shared limit."""
        if not self._keys:
            raise HTTPException(503, "API key authentication is not configured.")
        if key is None or len(key) > 512 or len(request.headers.getlist("x-api-key")) != 1:
            raise HTTPException(
                401, "A valid X-API-Key is required.", headers={"WWW-Authenticate": "ApiKey"}
            )
        candidate = _digest(key)
        valid = False
        for expected in self._keys:
            valid |= hmac.compare_digest(candidate, expected)
        if not valid:
            raise HTTPException(
                401, "A valid X-API-Key is required.", headers={"WWW-Authenticate": "ApiKey"}
            )
        await self._charge("api", candidate.hex(), self._settings.api_rate_limit)

    async def demo(self, request: Request) -> None:
        """Charge the public demo limit using only a trusted client address."""
        if not self._settings.demo_mode:
            raise HTTPException(404, "The public demo is not enabled.")
        peer = request.client.host if request.client is not None else ""
        forwarded = request.headers.getlist("x-vercel-forwarded-for")
        if self._vercel and len(forwarded) == 1:
            peer = forwarded[0]
        try:
            address = ip_address(peer)
            if isinstance(address, IPv6Address) and address.ipv4_mapped is not None:
                address = address.ipv4_mapped
            client = str(address)
        except ValueError:
            client = "unknown"
        await self._charge("demo", _digest(client).hex(), self._settings.demo_rate_limit)
        await self._charge("demo-global", "all", self._settings.demo_global_rate_limit)

    async def _charge(self, scope: str, subject: str, maximum: int) -> None:
        try:
            async with asyncio.timeout(3):
                retry = await self._limiter.consume(
                    scope,
                    subject,
                    maximum,
                    self._settings.api_rate_window_s,
                )
        except Exception:
            raise HTTPException(503, "Request limiting is temporarily unavailable.") from None
        if retry is not None:
            raise HTTPException(
                429, "The request rate limit was exceeded.", headers={"Retry-After": str(retry)}
            )
