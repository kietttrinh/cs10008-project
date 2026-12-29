"""Send authenticated requests and limit the data returned by the server.

Owner: SV-Client · Task: T-014
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from functools import partial

import httpx
from ogk_core.protocol.messages import TokenPair
from pydantic import ValidationError

from ogk_agent.service.sync_tls import PinMismatch
from ogk_agent.store.tokens import AccessToken, RefreshUncertain, TokenStore, Unauthorized

_TOKEN_RESPONSE_LIMIT = 16 * 1024
_BATCH_REPLY_BYTES = 64 * 1024
_RESPONSE_TIMEOUT = 30
# A refresh token works once. If its answer is lost, the agent cannot know whether the old token was used up, stops,
# and the PC must be paired again. So wait much longer here than for a request that can simply be sent again.
_REFRESH_READ_TIMEOUT = 60
_REFRESH_TIMEOUT = 75


class InvalidResponse(Exception):
    """A response could not safely be used.

    Owner: SV-Client · Task: T-014
    """


@dataclass(frozen=True, slots=True)
class EventsAnswer:
    """Keep the HTTP status, bounded body and retry hint for a batch.

    Owner: SV-Client · Task: T-102
    """

    status: int
    body: bytes
    retry_after: str | None


@dataclass(frozen=True, slots=True)
class Reply:
    """An answer whose refusal the caller reads itself: status, problem body and retry hint.

    Owner: SV-Client · Task: T-109
    """

    status: int
    body: bytes
    content_type: str
    retry_after: str | None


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
        result = await self._request(method, path, limit=limit, content=content, headers=headers)
        return result.status, result.body

    async def post_once(self, path: str, content: bytes, *, access: AccessToken, limit: int) -> Reply:
        """Send one POST that must not be repeated and return 4xx/5xx answers as they are.

        The only second attempt follows a 401: the server refuses the token before it reads
        the body, so nothing was done. The caller gets `access` first, so that a failure to
        sign in is known to have sent nothing.

        Owner: SV-Client · Task: T-109
        """
        for attempt in range(2):
            headers = httpx.Headers({"Authorization": f"Bearer {access.value}"})
            read = partial(_read_reply, limit=limit)
            answer = await self._send("POST", path, content=content, headers=headers, read=read)
            if answer.status != 401:
                break
            if attempt == 0:
                access = await self.access(rejected=access)
        else:
            raise Unauthorized("sync_unauthorized")
        return answer

    async def post_events(
        self, content: bytes, *, gzip: bool, before_post: Callable[[], None] | None = None
    ) -> EventsAnswer:
        """Send an event batch and let the sync client handle its 4xx responses.

        Call `before_post` before each attempt so a 401 retry also counts toward the round limit.

        Owner: SV-Client · Task: T-102
        """
        headers = {"Content-Encoding": "gzip"} if gzip else None
        return await self._request(
            "POST",
            "/events:batch",
            limit=_BATCH_REPLY_BYTES,
            content=content,
            headers=headers,
            events=True,
            before_send=before_post,
        )

    async def _request(
        self,
        method: str,
        path: str,
        *,
        limit: int,
        content: bytes | None,
        headers: Mapping[str, str] | None,
        events: bool = False,
        before_send: Callable[[], None] | None = None,
    ) -> EventsAnswer:
        access = await self.access()
        fields = httpx.Headers(headers)
        for attempt in range(2):
            if before_send is not None:
                before_send()
            fields["Authorization"] = f"Bearer {access.value}"
            read = partial(_read_answer, limit=limit, events=events)
            result = await self._send(method, path, content=content, headers=fields, read=read)
            if result.status != 401:
                return result
            if attempt == 0:
                access = await self.access(rejected=access)
        raise Unauthorized("sync_unauthorized")

    async def _refresh(self, secret: str) -> TokenPair:
        content = json.dumps({"refresh_token": secret}).encode("utf-8")
        try:
            read = partial(_read_answer, limit=_TOKEN_RESPONSE_LIMIT, events=False)
            result = await self._send("POST", "/token/refresh", content=content, read=read, patient=True)
            if result.status == 401:
                raise Unauthorized("sync_unauthorized")
            if result.status != 200:
                raise InvalidResponse("refresh_status")
            return TokenPair.model_validate_json(result.body)
        except httpx.HTTPStatusError as exc:
            # 4xx (other than 401) and 503 mean the server did not rotate the token, so retry is safe.
            if _is_retryable_refresh_status(exc.response.status_code):
                raise
            raise RefreshUncertain("refresh_outcome_unknown") from None
        except (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout, PinMismatch):
            raise  # The request did not reach the server, so it is safe to retry.
        except (httpx.HTTPError, InvalidResponse, TimeoutError, ValidationError):
            raise RefreshUncertain("refresh_outcome_unknown") from None

    async def _send[T](
        self,
        method: str,
        path: str,
        *,
        read: Callable[[httpx.Response], Awaitable[T]],
        content: bytes | None = None,
        headers: httpx.Headers | None = None,
        patient: bool = False,
    ) -> T:
        fields = httpx.Headers(headers)
        fields["Accept-Encoding"] = "identity"
        if content is not None:
            fields["Content-Type"] = "application/json"
        waits = self._client.timeout
        if patient:
            waits = httpx.Timeout(connect=waits.connect, read=_REFRESH_READ_TIMEOUT, write=waits.write, pool=waits.pool)
        request = self._client.build_request(method, path, content=content, headers=fields, timeout=waits)
        base = self._client.base_url
        if not str(request.url).startswith(str(base)) or not request.url.path.startswith("/api/v1/"):
            raise ValueError("sync_api_path")

        async with asyncio.timeout(_REFRESH_TIMEOUT if patient else _RESPONSE_TIMEOUT):
            response = await self._client.send(request, stream=True, follow_redirects=False, auth=None)
            try:
                return await read(response)
            finally:
                await response.aclose()


async def _read_answer(response: httpx.Response, *, limit: int, events: bool) -> EventsAnswer:
    status = response.status_code
    if status == 401 or (status == 304 and not events):
        return EventsAnswer(status, b"", None)
    if events and 200 < status < 400:
        raise InvalidResponse("events_status")
    if not (events and 400 <= status < 500):
        response.raise_for_status()
    if status in {413, 429}:
        # Only the status and Retry-After matter. A proxy's HTML page can be larger than the reply
        # limit; reading it would turn "split the batch" or "wait" into a false "offline".
        return EventsAnswer(status, b"", response.headers.get("Retry-After"))
    return EventsAnswer(status, await _read_bounded(response, limit), response.headers.get("Retry-After"))


async def _read_reply(response: httpx.Response, *, limit: int) -> Reply:
    try:
        body = await _read_bounded(response, limit)
    except InvalidResponse:
        if response.status_code < 300:
            raise
        body = b""  # the status of a refusal still counts when its page cannot be read
    content_type = response.headers.get("Content-Type", "").partition(";")[0].strip().lower()
    return Reply(response.status_code, body, content_type, response.headers.get("Retry-After"))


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
