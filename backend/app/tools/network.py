"""HTTP JSON helper for calls to configured provider APIs."""

from collections.abc import Mapping

import httpx


async def request_json(
    client: httpx.AsyncClient,
    method: str,
    endpoint: str,
    *,
    timeout: float,
    headers: Mapping[str, str] | None = None,
    params: Mapping[str, str] | None = None,
    form: Mapping[str, str] | None = None,
    json_body: object = None,
) -> object:
    """Request a fixed endpoint without redirects and surface HTTP or decoding failures."""
    response = await client.request(
        method,
        endpoint,
        timeout=timeout,
        follow_redirects=False,
        headers=headers,
        params=params,
        data=form,
        json=json_body,
    )
    response.raise_for_status()
    return response.json()
