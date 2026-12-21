"""Send one child request to the server and decide what the outcome means (T-100, F4.6).

This file only talks to the server and classifies the answer. It keeps no request state: the
`ChildRequestService` owns the store and the lifecycle and asks `RequestSender` to try once.

Why classify here: the real `SyncApi` raises `HTTPStatusError` for every 4xx and 5xx and never
shows the body, so "the server refused this on purpose" has to be read from the response
headers (RFC 9457 `application/problem+json`). A server that simply does not have the route yet
answers 404 without that header, and must NOT make the child's request fail for good.

Owner: SV-Client · Task: T-100
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Literal, Protocol

import httpx
from ogk_core.domain.clock import Clock
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from ogk_agent.platform.ports import SecretStoreError
from ogk_agent.service.sync_api import InvalidResponse
from ogk_agent.service.sync_tls import PinMismatch
from ogk_agent.store.request_store import StoredRequest
from ogk_agent.store.tokens import RefreshUncertain, Unauthorized

REQUESTS_PATH = "/requests"
_REPLY_LIMIT = 4096
_RETRY_STATUSES = frozenset({408, 425, 429})
_MAX_RETRY_AFTER_SEC = 300.0
_MAX_BACKOFF_SEC = 60.0
_MAX_EXPONENT = 6
# Errors that mean "the answer did not arrive", so the same request is safe to send again.
_TRANSIENT = (
    httpx.HTTPError,
    TimeoutError,
    InvalidResponse,
    ValidationError,
    OSError,
    Unauthorized,
    RefreshUncertain,
    SecretStoreError,
    PinMismatch,
)
# A pooled connection the server already closed shows up as one of these. It is not a sign that the
# server is down, so one immediate second try is right.
_STALE = (httpx.ReadError, httpx.RemoteProtocolError)

Outcome = Literal["sent", "retry", "retry_slow", "refused"]


class RequestApi(Protocol):
    """The part of `SyncApi` this module uses, so tests can pass a `SyncApi` over a fake transport."""

    async def request(
        self,
        method: str,
        path: str,
        *,
        limit: int,
        content: bytes | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> tuple[int, bytes]: ...


@dataclass(frozen=True, slots=True)
class DeliveryResult:
    """What one delivery attempt meant. `decision` is set when a repeat answer already carries it."""

    outcome: Outcome
    decision: Literal["approved", "rejected"] | None = None
    minutes: int | None = None
    reason_code: str = ""
    retry_after_sec: float = 0.0


class _Reply(BaseModel):
    """The server's answer to `POST /requests`. The shape is a proposal for T-048 (spec 3.4)."""

    model_config = ConfigDict(extra="ignore")

    status: Literal["pending", "approved", "rejected"] = "pending"
    minutes: int | None = Field(default=None, ge=0, le=1440)  # out of range: the reply is read as plain 'sent'
    reason_code: str = ""


def request_body(entry: StoredRequest) -> bytes:
    """The JSON body: fields that do not apply to this kind are left out, not sent as null."""
    fields: dict[str, object] = {"eid": entry.eid, "child_id": entry.child_id, "kind": entry.kind}
    if entry.kind == "more_time":
        fields["minutes"] = entry.minutes
        fields["reason"] = entry.reason
    else:
        fields["subject"] = entry.subject
    return json.dumps(fields, separators=(",", ":")).encode("utf-8")


class RequestSender:
    """Try to deliver one stored request and report what happened.

    Owner: SV-Client · Task: T-100
    """

    def __init__(self, api: RequestApi, *, attempt_sec: float = 5.0) -> None:
        self._api = api
        self._attempt_sec = attempt_sec

    async def send(self, entry: StoredRequest) -> DeliveryResult:
        """One attempt; a stale pooled connection gets one immediate second try."""
        body = request_body(entry)
        result, stale = await self._once(body)
        if stale:
            result, _ = await self._once(body)
        return result

    async def _once(self, body: bytes) -> tuple[DeliveryResult, bool]:
        try:
            async with asyncio.timeout(self._attempt_sec):  # its own limit; SyncApi allows 30 s
                code, raw = await self._api.request("POST", REQUESTS_PATH, limit=_REPLY_LIMIT, content=body)
        except httpx.HTTPStatusError as error:
            return _classify_status(error.response.status_code, error.response.headers), False
        except _TRANSIENT as error:
            return DeliveryResult("retry"), isinstance(error, _STALE)
        if code in (200, 201):
            return _read_reply(raw), False
        return DeliveryResult("retry_slow"), False  # an unexpected 2xx or 3xx: nothing we can rely on


def _classify_status(status: int, headers: httpx.Headers) -> DeliveryResult:
    if status in _RETRY_STATUSES or status >= 500:
        return DeliveryResult("retry", retry_after_sec=_retry_after(headers))
    is_problem = headers.get("Content-Type", "").lower().startswith("application/problem+json")
    if 400 <= status < 500 and is_problem:
        return DeliveryResult("refused")  # the server understood us and said no on purpose
    return DeliveryResult("retry_slow")


def _retry_after(headers: httpx.Headers) -> float:
    value = headers.get("Retry-After", "").strip()
    if not value.isascii() or not value.isdecimal():
        return 0.0  # a date form is not worth parsing for a request this small
    if len(value) > 7:
        return _MAX_RETRY_AFTER_SEC  # "a very long time" means the longest wait we allow, not none
    return min(float(value), _MAX_RETRY_AFTER_SEC)


def _read_reply(raw: bytes) -> DeliveryResult:
    try:
        reply = _Reply.model_validate_json(raw)
    except ValidationError:
        return DeliveryResult("sent")  # 200 or 201 already said it arrived
    if reply.status == "pending":
        return DeliveryResult("sent")
    return DeliveryResult("sent", reply.status, reply.minutes, reply.reason_code[:64])


class RetrySchedule:
    """When may each queued request be tried again? Backoff 2 s to 60 s with jitter.

    Two kinds of wait are kept apart. The ordinary backoff is forgotten when the sync client
    reaches the server (`reset`). A deadline the server asked for (`Retry-After`) or the slow wait of
    a server that has no such route yet (404 without a problem body) is a "hold": heartbeats
    succeeding says nothing about `POST /requests`, so a hold only ends by time.

    Owner: SV-Client · Task: T-100
    """

    def __init__(self, clock: Clock, uniform: Callable[[float, float], float]) -> None:
        self._clock = clock
        self._uniform = uniform
        self._failures: dict[str, int] = {}
        self._next: dict[str, float] = {}
        self._hold: dict[str, float] = {}

    def due(self, eid: str) -> bool:
        now = self._clock.monotonic()
        if self._hold.get(eid, 0.0) > now:
            return False
        self._hold.pop(eid, None)
        return self._next.get(eid, 0.0) <= now

    def failed(self, eid: str, result: DeliveryResult) -> None:
        """Count a failure and set the next time. A server hint (Retry-After) never shortens it."""
        failures = self._failures.get(eid, 0) + 1
        self._failures[eid] = failures
        now = self._clock.monotonic()
        if result.outcome == "retry_slow":
            self._hold[eid] = now + self._uniform(_MAX_BACKOFF_SEC / 2, _MAX_BACKOFF_SEC)
            return
        # The exponent is capped: 2 ** 1024 does not fit a float, and 2 ** 6 already reaches the ceiling.
        ceiling = min(_MAX_BACKOFF_SEC, float(2 ** min(failures, _MAX_EXPONENT)))
        self._next[eid] = now + self._uniform(ceiling / 2, ceiling)
        if result.retry_after_sec > 0:
            self._hold[eid] = now + result.retry_after_sec

    def reset(self) -> None:
        """The server was reached just now (`ServerContact`): forget the ordinary backoff, keep the holds."""
        self._failures.clear()
        self._next.clear()

    def forget(self, eid: str) -> None:
        for table in (self._failures, self._next, self._hold):
            table.pop(eid, None)
