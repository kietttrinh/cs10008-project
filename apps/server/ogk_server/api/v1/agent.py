"""Agent API: /enroll, /token/refresh, /heartbeat, /policy (ETag), /events:batch (idempotent),
/commands/{id}/ack, /requests, /devices/{did}/profiles, /notices.

Routes are thin: validate the body (Pydantic, ``extra="forbid"``), rate-limit, call one use case,
return its message. Errors are raised by the use cases and rendered as problem+json
(``api/problems.py``). Logs carry ids and outcomes only: never a code, a token or a header.

Owner: SV-Server · Task: T-011, T-012, T-040, T-044, T-050, T-108, T-110
"""

from __future__ import annotations

import base64
import uuid
from typing import Annotated

import structlog
from fastapi import APIRouter, Depends, Query, Request, Response, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from ogk_core.protocol.messages import (
    ChildNotice,
    ChildNoticesPage,
    ChildRequestUpload,
    CommandAck,
    EnrollRequest,
    EnrollResponse,
    EventBatch,
    EventBatchReceipt,
    Heartbeat,
    HeartbeatResponse,
    ProfileBindRequest,
    ProfileBindResponse,
    SignedEnvelope,
    TokenPair,
    TokenRefreshRequest,
)
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from ogk_server.api.body import MAX_BATCH_BYTES, BodyRejected, read_json_body
from ogk_server.api.client_ip import client_ip
from ogk_server.api.etag import if_none_match_hits, policy_etag
from ogk_server.api.limits import limited_before_the_body, rate_limit
from ogk_server.api.problems import RateLimited
from ogk_server.application.ack_command import AckCommand
from ogk_server.application.child_notices import GetChildNotices
from ogk_server.application.enroll import EnrollDevice
from ogk_server.application.heartbeat import HeartbeatError, RecordHeartbeat
from ogk_server.application.ingest_events import IngestEvents
from ogk_server.application.policy_sync import GetLatestPolicy, PolicyNotModified
from ogk_server.application.ports import DeviceRecord, UnitOfWork
from ogk_server.application.profiles import BindProfile
from ogk_server.application.requests import SubmitRequest
from ogk_server.application.tokens import RefreshDeviceTokens
from ogk_server.auth.deps import current_device, verified_device_id
from ogk_server.infra.uow import get_read_uow, get_uow

log = structlog.get_logger(__name__)


async def enroll_rate_limit(request: Request) -> None:
    """5 pairing attempts per minute per client IP (04 §5.2); counts malformed requests too."""
    await rate_limit(request, request.app.state.enroll_limiter)


async def refresh_rate_limit(request: Request) -> None:
    """60 refreshes per minute per client IP: bounds unauthenticated traffic before the database."""
    await rate_limit(request, request.app.state.refresh_limiter)


router = APIRouter()
enroll_router = APIRouter(route_class=limited_before_the_body(enroll_rate_limit))
refresh_router = APIRouter(route_class=limited_before_the_body(refresh_rate_limit))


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
    state = request.app.state
    return RecordHeartbeat(uow, state.clock, state.bindings, state.command_signer)


heartbeat_router = APIRouter(route_class=limited_before_the_body(heartbeat_rate_limit))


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


async def ack_rate_limit(request: Request) -> None:
    """30/min per device, burst 10 (spec T-044 D7), before the body is read; same order as the heartbeat's."""
    wait = request.app.state.ack_limiter.acquire(str(verified_device_id(request)))
    if wait:
        raise RateLimited(retry_after=wait)


ack_router = APIRouter(route_class=limited_before_the_body(ack_rate_limit))


def get_ack_command(request: Request, uow: UnitOfWork = Depends(get_uow)) -> AckCommand:  # noqa: B008
    return AckCommand(uow, request.app.state.clock)


@ack_router.post("/commands/{cmd_id}/ack", status_code=status.HTTP_204_NO_CONTENT)
async def ack_command(
    cmd_id: uuid.UUID,
    body: CommandAck,
    device: DeviceRecord = Depends(current_device),  # noqa: B008
    use_case: AckCommand = Depends(get_ack_command),  # noqa: B008
) -> Response:
    """What the agent did with a command: 204 always (also for an unknown, foreign or already acked id).

    401 no valid token; 422 bad body (``result`` not ``done``/``rejected``, ``code`` not ``[a-z_]{0,32}``,
    an extra field); 429. Only the authenticated device's own row can change, and the first answer wins.
    """
    await use_case(device, cmd_id, body)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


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


async def events_rate_limit(request: Request) -> None:
    """10 batches/min per device, burst 10 (04 §5, spec T-040 Q3), checked before the body is read.

    Token verified first (signature and expiry, no database): a bad token is 401 and never reaches
    a bucket. Per device, not IP: a school NAT puts many PCs behind one address. Malformed bodies
    count too.
    """
    wait = request.app.state.events_limiter.acquire(str(verified_device_id(request)))
    if wait:
        raise RateLimited(retry_after=wait)


events_router = APIRouter(route_class=limited_before_the_body(events_rate_limit))


def get_ingest_events(
    request: Request,
    uow: UnitOfWork = Depends(get_uow),  # noqa: B008
    reader: UnitOfWork = Depends(get_read_uow),  # noqa: B008  (quota lookups never wait for the write lock)
) -> IngestEvents:
    state = request.app.state
    return IngestEvents(uow, state.clock, state.bindings, state.event_quota, reader)


def _parse_batch(raw: bytes) -> EventBatch:
    """Validate the body; 501+ events is 413 (the agent splits the batch), any other error 422."""
    try:
        return EventBatch.model_validate_json(raw)
    except ValidationError as exc:
        errors = exc.errors(include_url=False, include_context=False, include_input=False)
        if any(e["type"] == "too_long" and e["loc"] == ("events",) for e in errors):
            raise BodyRejected(413, "batch_too_large") from None
        raise RequestValidationError([{**e, "loc": ("body", *e["loc"])} for e in errors]) from None


@events_router.post("/events:batch", response_model=EventBatchReceipt)
async def events_batch(
    request: Request,
    device: DeviceRecord = Depends(current_device),  # noqa: B008
    use_case: IngestEvents = Depends(get_ingest_events),  # noqa: B008
) -> EventBatchReceipt:
    """Upload usage events: 200 + receipt (accepted / duplicate / rejected by ``eid``).

    The body (plain JSON or gzip, ≤ 512 KiB inflated) is read here, after the token and the bucket.
    The one exception is a chunked body, which ``BodySizeLimit`` buffers up to 256 KiB before any
    authentication; a body with a ``Content-Length`` over that is refused without being read.
    Errors: 400 ``invalid_gzip``, 401, 413 ``batch_too_large`` (body or 501+ events: split the batch),
    415, 422 (never echoes the input), 429 ``rate_limited`` (bucket) or
    ``event_quota_exceeded`` (daily cap, until the next UTC midnight).
    Logged by the use case: counts only, never a ``subject``, ``eid`` or ``child_id``.
    """
    batch = _parse_batch(await read_json_body(request, MAX_BATCH_BYTES))
    return await use_case(device, batch)


async def request_rate_limit(request: Request) -> None:
    """Burst 6, then one every 10 s per device (spec T-048 §2.1), before the body; same order as the ack's."""
    wait = request.app.state.request_limiter.acquire(str(verified_device_id(request)))
    if wait:
        raise RateLimited(retry_after=wait)


request_router = APIRouter(route_class=limited_before_the_body(request_rate_limit))


def get_submit_request(request: Request, uow: UnitOfWork = Depends(get_uow)) -> SubmitRequest:  # noqa: B008
    state = request.app.state
    return SubmitRequest(uow, state.command_signer, state.command_pusher, state.field_cipher, state.clock)


@request_router.post("/requests", status_code=status.HTTP_201_CREATED, response_model=None)
async def child_request(
    body: ChildRequestUpload,
    device: DeviceRecord = Depends(current_device),  # noqa: B008
    use_case: SubmitRequest = Depends(get_submit_request),  # noqa: B008
) -> JSONResponse:
    """The child asks for time or reports a wrong block (NT3): 201 ``{"status": "pending"}``.

    A repeat of the same request by the same device (a lost answer) is 200 with the stored state:
    ``pending``, ``approved`` + ``minutes``, or ``rejected`` + ``reason_code``. Errors, all problem bodies:
    401; 404 ``child_not_bound``; 409 ``eid_conflict`` (the ``eid`` belongs to another device or another
    request), ``request_pending`` (one pending ``more_time`` per child), ``too_many_pending`` (20 reports);
    422; 429 ``rate_limited``. ``device_id`` comes from the token, never from the body.
    """
    result = await use_case(device, body)
    code = status.HTTP_201_CREATED if result.created else status.HTTP_200_OK
    return JSONResponse(result.reply.wire(), status_code=code, headers={"Cache-Control": "no-store"})


async def bind_rate_limit(request: Request) -> None:
    """5 codes per minute per device, before the body is read (spec T-110 D1). By device, not IP: the
    caller is authenticated, and PCs behind one NAT must not block each other."""
    wait = request.app.state.bind_limiter.acquire(str(verified_device_id(request)))
    if wait:
        raise RateLimited(retry_after=wait)


bind_router = APIRouter(route_class=limited_before_the_body(bind_rate_limit))


def get_bind_profile(request: Request, uow: UnitOfWork = Depends(get_uow)) -> BindProfile:  # noqa: B008
    return BindProfile(uow, request.app.state.clock)


@bind_router.post(
    "/devices/{device_id}/profiles", status_code=status.HTTP_201_CREATED, response_model=ProfileBindResponse
)
async def bind_profile(
    device_id: uuid.UUID,
    body: ProfileBindRequest,
    request: Request,
    response: Response,
    device: DeviceRecord = Depends(current_device),  # noqa: B008
    ip: str = Depends(client_ip),
    use_case: BindProfile = Depends(get_bind_profile),  # noqa: B008
) -> ProfileBindResponse:
    """Add a child to this paired PC with a parent's code (F4.1, T-110): 201, or 200 if already bound.

    A retry with the same code after a lost answer is 200. Errors, all problem bodies: 401
    ``invalid_token``; 404 ``not_found`` (the path is not this device), ``enroll_code_not_found`` (unknown,
    or another family's); 409 ``enroll_code_used``, ``profile_limit`` + ``limit``, ``device_idle``; 410
    ``enroll_code_expired``; 422; 429. Only 200/201 use up the code.
    """
    result = await use_case(device, device_id, body, ip)
    try:
        request.app.state.command_hub.remember_child(device.id, result.child_id)
    except Exception:  # best effort: the heartbeat announces new policy versions anyway
        log.warning("profile_bound_remember_failed", device_id=str(device.id))
    if not result.created:
        response.status_code = status.HTTP_200_OK
    response.headers["Cache-Control"] = "no-store"
    return ProfileBindResponse(child_id=result.child_id)


async def notices_rate_limit(request: Request) -> None:
    """3 at once, then one every 10 s per device (T-108 AC10), before the query is parsed or the database read."""
    wait = request.app.state.notices_limiter.acquire(str(verified_device_id(request)))
    if wait:
        raise RateLimited(retry_after=wait)


notices_router = APIRouter(route_class=limited_before_the_body(notices_rate_limit))


class NoticesQuery(BaseModel):
    """Lists only so that a repeated parameter is refused (422) instead of the last one winning."""

    model_config = ConfigDict(extra="forbid")

    child_id: list[uuid.UUID] = Field(default=[], max_length=1)
    limit: list[Annotated[int, Field(ge=1, le=50)]] = Field(default=[50], min_length=1, max_length=1)


def get_child_notices(uow: UnitOfWork = Depends(get_read_uow)) -> GetChildNotices:  # noqa: B008
    return GetChildNotices(uow)


@notices_router.get("/notices", response_model=ChildNoticesPage)
async def notices(
    query: Annotated[NoticesQuery, Query()],
    response: Response,
    device: DeviceRecord = Depends(current_device),  # noqa: B008
    use_case: GetChildNotices = Depends(get_child_notices),  # noqa: B008
) -> ChildNoticesPage:
    """The server's notices for a child bound to this PC (NT5, T-108): 200 + times and codes, newest first.

    Errors, all problem bodies: 400 ``child_id_required`` (several children, none named); 401; 404
    ``child_not_bound`` (one body whatever the reason); 422 (unknown, repeated or malformed parameter);
    429. Logged at DEBUG with a count: never a code or the child.
    """
    child_id = query.child_id[0] if query.child_id else None
    rows = await use_case(device, child_id, query.limit[0])
    response.headers["Cache-Control"] = "no-store"
    log.debug("notices_served", device_id=str(device.id), rows=len(rows))
    return ChildNoticesPage(entries=[ChildNotice(ts=row.ts, action_code=row.action_code) for row in rows])


router.include_router(enroll_router)
router.include_router(refresh_router)
router.include_router(heartbeat_router)
router.include_router(ack_router)
router.include_router(events_router)
router.include_router(request_router)
router.include_router(bind_router)
router.include_router(notices_router)
