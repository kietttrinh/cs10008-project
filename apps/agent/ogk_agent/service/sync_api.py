"""Send authenticated requests and limit the data returned by the server.

Owner: SV-Client · Task: T-014
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Mapping

import httpx
from ogk_core.protocol.messages import TokenPair
from pydantic import ValidationError

from ogk_agent.service.sync_tls import PinMismatch
from ogk_agent.store.tokens import AccessToken, RefreshUncertain, TokenStore, Unauthorized

_TOKEN_RESPONSE_LIMIT = 16 * 1024
_RESPONSE_TIMEOUT = 30


class InvalidResponse(Exception):
    """A response could not safely be used.

    Owner: SV-Client · Task: T-014
    """


class SyncApi:
    """Share bounded HTTP requests and token rotation with the command channel.

    Owner: SV-Client · Task: T-014
    """

    def __init__(self, client: httpx.AsyncClient, tokens: TokenStore) -> None:
        self._client = client
        self._tokens = tokens

    async def access(self, *, rejected: AccessToken | None = None) -> AccessToken:
        """Get the current access credential, or replace one rejected by the server."""
        return await self._tokens.access(self._refresh, rejected=rejected)

    async def wait_for_refresh(self) -> None:
        """Wait for any in-flight token rotation so shutdown does not lose a new secret."""
        await self._tokens.wait_for_refresh()

    async def request(
        self,
        method: str,
        path: str,
        *,
        limit: int,
        content: bytes | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> tuple[int, bytes]:
        """Send one authenticated request, with at most one retry after a 401."""
        access = await self.access()
        fields = httpx.Headers(headers)
        for attempt in range(2):
            fields["Authorization"] = f"Bearer {access.value}"
            result = await self._send(method, path, limit=limit, content=content, headers=fields)
            if result[0] != 401:
                return result
            if attempt == 0:
                access = await self.access(rejected=access)
        raise Unauthorized("sync_unauthorized")

    async def _refresh(self, secret: str) -> TokenPair:
        content = json.dumps({"refresh_token": secret}).encode("utf-8")
        try:
            status, body = await self._send("POST", "/token/refresh", limit=_TOKEN_RESPONSE_LIMIT, content=content)
            if status == 401:
                raise Unauthorized("sync_unauthorized")
            if status != 200:
                raise InvalidResponse("refresh_status")
            return TokenPair.model_validate_json(body)
        except httpx.HTTPStatusError as exc:
            # 4xx (other than 401) and 503 mean the server did not rotate the token, so retry is safe.
            if _is_retryable_refresh_status(exc.response.status_code):
                raise
            raise RefreshUncertain("refresh_outcome_unknown") from None
        except (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout, PinMismatch):
            raise  # The request did not reach the server, so it is safe to retry.
        except (httpx.HTTPError, InvalidResponse, TimeoutError, ValidationError):
            raise RefreshUncertain("refresh_outcome_unknown") from None

    async def _send(
        self,
        method: str,
        path: str,
        *,
        limit: int,
        content: bytes | None = None,
        headers: httpx.Headers | None = None,
    ) -> tuple[int, bytes]:
        fields = httpx.Headers(headers)
        fields["Accept-Encoding"] = "identity"
        if content is not None:
            fields["Content-Type"] = "application/json"
        request = self._client.build_request(method, path, content=content, headers=fields)
        base = self._client.base_url
        if not str(request.url).startswith(str(base)) or not request.url.path.startswith("/api/v1/"):
            raise ValueError("sync_api_path")

        async with asyncio.timeout(_RESPONSE_TIMEOUT):
            response = await self._client.send(request, stream=True, follow_redirects=False, auth=None)
            try:
                if response.status_code in {304, 401}:
                    return response.status_code, b""
                response.raise_for_status()
                return response.status_code, await _read_bounded(response, limit)
            finally:
                await response.aclose()


async def _read_bounded(response: httpx.Response, limit: int) -> bytes:
    # Reject compressed responses before decoding so expansion cannot bypass the limit.
    if response.headers.get("Content-Encoding", "identity").lower() != "identity":
        raise InvalidResponse("response_encoding")
    length = response.headers.get("Content-Length")
    if length is not None and (not length.isdecimal() or len(length) > 12 or int(length) > limit):
        raise InvalidResponse("response_size")
    if response.is_stream_consumed:
        # A test transport can supply a body that is already buffered.
        if len(response.content) > limit:
            raise InvalidResponse("response_size")
        return response.content
    body = bytearray()
    async for chunk in response.aiter_raw():
        if len(body) + len(chunk) > limit:
            raise InvalidResponse("response_size")
        body.extend(chunk)
    return bytes(body)


def _is_retryable_refresh_status(status: int) -> bool:
    """Return True when the server rejected or deferred refresh without rotating the token."""
    return (400 <= status < 500 and status != 401) or status == 503
