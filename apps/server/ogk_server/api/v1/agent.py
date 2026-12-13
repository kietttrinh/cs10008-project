"""Agent API: /enroll, /token/refresh, /heartbeat, /policy (ETag), /events:batch (idempotent),
/commands/{id}/ack, /requests.

Routes are thin: validate the body (Pydantic, ``extra="forbid"``), rate-limit, call one use case,
return its message. Errors are raised by the use cases and rendered as problem+json
(``api/problems.py``). Logs carry ids and outcomes only: never a code, a token or a header.

Owner: SV-Server · Task: T-011, T-012, T-040
"""

from __future__ import annotations

import base64
import uuid
from collections.abc import Awaitable, Callable, Coroutine
from typing import Annotated, Any

import structlog
from fastapi import APIRouter, Depends, Query, Request, Response, status
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from ogk_core.protocol.messages import (
    EnrollRequest,
    EnrollResponse,
    Heartbeat,
    HeartbeatResponse,
    SignedEnvelope,
    TokenPair,
    TokenRefreshRequest,
)

from ogk_server.api.client_ip import client_ip
from ogk_server.api.etag import if_none_match_hits, policy_etag
from ogk_server.api.problems import RateLimited
from ogk_server.application.enroll import EnrollDevice
from ogk_server.application.heartbeat import HeartbeatError, RecordHeartbeat
from ogk_server.application.policy_sync import GetLatestPolicy, PolicyNotModified
from ogk_server.application.ports import DeviceRecord, UnitOfWork
from ogk_server.application.tokens import RefreshDeviceTokens
from ogk_server.auth.deps import current_device, verified_device_id
from ogk_server.infra.rate_limit import TokenBucketLimiter
from ogk_server.infra.uow import get_read_uow, get_uow

log = structlog.get_logger(__name__)


async def _rate_limit(request: Request, limiter: TokenBucketLimiter) -> None:
    """``async`` on purpose: on the event loop ``acquire`` runs atomically, the token bucket (a dict,
    no lock) cannot be raced."""
    wait = limiter.acquire(await client_ip(request))
    if wait:
        raise RateLimited(retry_after=wait)


async def enroll_rate_limit(request: Request) -> None:
    """5 pairing attempts per minute per client IP (04 §5.2); counts malformed requests too."""
    await _rate_limit(request, request.app.state.enroll_limiter)


async def refresh_rate_limit(request: Request) -> None:
    """60 refreshes per minute per client IP: bounds unauthenticated traffic before the database."""
    await _rate_limit(request, request.app.state.refresh_limiter)


def _limited_before_the_body(limit: Callable[[Request], Awaitable[None]]) -> type[APIRoute]:
    """A route class that runs ``limit`` before FastAPI reads the body.

    A route dependency is too late: FastAPI answers 422 to a body that is not JSON before any
    dependency runs, so ``{not json`` would never use up the bucket.
    """

    class LimitedRoute(APIRoute):
        def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
            handler = super().get_route_handler()

            async def limited_handler(request: Request) -> Response:
                await limit(request)
                return await handler(request)

            return limited_handler

    return LimitedRoute


router = APIRouter()
enroll_router = APIRouter(route_class=_limited_before_the_body(enroll_rate_limit))
refresh_router = APIRouter(route_class=_limited_before_the_body(refresh_rate_limit))


def get_enroll_device(request: Request, uow: UnitOfWork = Depends(get_uow)) -> EnrollDevice:  # noqa: B008
    state = request.app.state
    return EnrollDevice(uow, state.tokens, state.clock, server_pubkey=state.server_pubkey, kid=state.policy_kid)


@enroll_router.post("/enroll", status_code=status.HTTP_201_CREATED, response_model=EnrollResponse)
async def enroll(
    body: EnrollRequest,
    ip: str = Depends(client_ip),
    use_case: EnrollDevice = Depends(get_enroll_device),  # noqa: B008
) -> EnrollResponse:
    """Pair this PC with a child: 201 + identity and tokens; 404/409/410/422/429 as problem+json."""
    response = await use_case(body, ip)
    log.info("device_enrolled", device_id=str(response.device_id))
    return response


def get_refresh_tokens(
    request: Request,
    uow: UnitOfWork = Depends(get_uow),  # noqa: B008
    reader: UnitOfWork = Depends(get_read_uow),  # noqa: B008
) -> RefreshDeviceTokens:
    state = request.app.state
    return RefreshDeviceTokens(uow, state.tokens, state.clock, reader=reader)


@refresh_router.post("/token/refresh", response_model=TokenPair)
async def refresh_tokens(
    body: TokenRefreshRequest,
    ip: str = Depends(client_ip),
    use_case: RefreshDeviceTokens = Depends(get_refresh_tokens),  # noqa: B008
) -> TokenPair:
    """Rotate a refresh token: 200 + new pair; 401 ``invalid_refresh`` for every failure (S7 included).

    Rate-limited per IP before the body is read (spec §8, review PR #50 #4); an unknown or expired
    token is then rejected by a read-only lookup, without the write lock. Not logged on success:
    it runs every 15 minutes per device; reuse is recorded in the audit log instead.
    """
    return await use_case(body.refresh_token, ip)


async def heartbeat_rate_limit(request: Request) -> None:
    """12/min per device, burst 6 (spec T-012 §8 Q4), checked before FastAPI reads the body.

    The token is verified first (signature and expiry, no database): an unauthenticated request gets
    401 without its body being parsed and never reaches a bucket (review T-012 sec #2). Keyed by
    device, not IP: a school NAT puts many PCs behind one address. Malformed bodies count too.
    """
    wait = request.app.state.heartbeat_limiter.acquire(str(verified_device_id(request)))
    if wait:
        raise RateLimited(retry_after=wait)


def get_record_heartbeat(request: Request, uow: UnitOfWork = Depends(get_uow)) -> RecordHeartbeat:  # noqa: B008
    return RecordHeartbeat(uow, request.app.state.clock, request.app.state.bindings)


heartbeat_router = APIRouter(route_class=_limited_before_the_body(heartbeat_rate_limit))


@heartbeat_router.post("/heartbeat", response_model=HeartbeatResponse, response_model_exclude_unset=True)
async def heartbeat(
    body: Heartbeat,
    device: DeviceRecord = Depends(current_device),  # noqa: B008
    use_case: RecordHeartbeat = Depends(get_record_heartbeat),  # noqa: B008
) -> HeartbeatResponse:
    """Check-in about once a minute: 200 + server time and latest policy version; 401/403/422/429.

    ``exclude_unset`` keeps ``next_heartbeat_sec`` off the wire, so the agent keeps its own jitter.
    Logged at DEBUG (1 440 a day per device), with the device id only: never the reported usage.
    """
    try:
        response = await use_case(device, body)
    except HeartbeatError as exc:
        log.info("heartbeat_refused", device_id=str(device.id), code=exc.code)
        raise
    log.debug("heartbeat_recorded", device_id=str(device.id))
    return response


def get_latest_policy(request: Request, uow: UnitOfWork = Depends(get_read_uow)) -> GetLatestPolicy:  # noqa: B008
    return GetLatestPolicy(uow, request.app.state.bindings)


async def policy_device(request: Request, device: DeviceRecord = Depends(current_device)) -> DeviceRecord:  # noqa: B008
    """The authenticated device, rate-limited per device: burst 3, 6/min (review T-012 sec #1).

    Its own bucket, not the heartbeat's: a download must never cost a heartbeat. A correct agent
    downloads only after a heartbeat reported a newer version.
    """
    wait = request.app.state.policy_limiter.acquire(str(device.id))
    if wait:
        raise RateLimited(retry_after=wait)
    return device


@router.get("/policy", response_model=None)
async def policy(
    request: Request,
    child_id: Annotated[list[uuid.UUID] | None, Query(max_length=1)] = None,
    device: DeviceRecord = Depends(policy_device),  # noqa: B008
    use_case: GetLatestPolicy = Depends(get_latest_policy),  # noqa: B008
) -> Response:
    """A bound child's newest signed policy: 200 + envelope, or 304 if ``If-None-Match`` names it.

    Errors: 400 ``child_id_required`` (several children, none named), 401, 404 ``no_policy`` (also for
    a child not bound to this device), 422 (``child_id`` malformed or repeated), 429.
    ``ETag: "v<version>"``, or ``"<child_id>:v<version>"`` when ``?child_id=`` was sent (spec T-084
    §3.2); ``Cache-Control: no-cache`` (may be stored, must be revalidated). The binding is checked
    before ``If-None-Match``. A 304 reads only the version, never the body. The stored signature is
    served as is; the agent verifies it with the key pinned at /enroll.
    """
    named = child_id[0] if child_id else None
    sent = ",".join(request.headers.getlist("if-none-match")) or None  # repeated headers form one list
    record = await use_case(device, named, lambda version: if_none_match_hits(sent, policy_etag(version, named)))
    headers = {"ETag": policy_etag(record.version, named), "Cache-Control": "no-cache"}
    if isinstance(record, PolicyNotModified):
        log.debug("policy_served", device_id=str(device.id), version=record.version, status=304)
        return Response(status_code=status.HTTP_304_NOT_MODIFIED, headers=headers)
    envelope = SignedEnvelope(body=record.body, kid=record.kid, sig=base64.b64encode(record.signature).decode())
    log.debug("policy_served", device_id=str(device.id), version=record.version, status=200)
    return JSONResponse(envelope.model_dump(mode="json"), headers=headers)


router.include_router(enroll_router)
router.include_router(refresh_router)
router.include_router(heartbeat_router)
