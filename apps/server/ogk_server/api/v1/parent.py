"""Parent API (dashboard backend): quotas and grids (F1.1, F1.2), child profiles (F4.1), pairing codes (F4.5),
the daily and weekly report (F3.2), the audit log (F4.4).

``PUT /children/{child_id}/policy`` (T-020), ``POST /children`` and ``POST /enroll-codes`` (T-050),
``DELETE /devices/{device_id}/profiles/{child_id}`` (T-094), ``GET /children/{child_id}/report/today`` and
``/report/week`` (T-041), ``GET /children/{child_id}/audit`` (T-047), ``DELETE /children/{child_id}/data`` (T-046),
``DELETE /children/{child_id}`` (T-111).

Routes are thin: validate the body (Pydantic, ``extra="forbid"``, strict), rate-limit per IP before
the body is read (300/min), call one use case, return its result. The parent comes from
``current_parent``, which also checks CSRF + ``Origin`` and the per-session bucket (T-050); the
client address is audited, never taken from the body. Logs carry ids and outcomes only: never the
rules, the grids or the parent's name.

Owner: SV-Server · Task: T-020, T-041, T-044, T-046, T-047, T-050, T-094, T-111, T-123
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import unicodedata
import uuid
from datetime import datetime
from typing import Annotated, Literal

import structlog
from fastapi import APIRouter, Depends, Header, Query, Request, Response
from fastapi.responses import JSONResponse
from ogk_core.domain.schedule import B64_LENGTH, MINUTES_PER_DAY, Schedule
from ogk_core.protocol.messages import INT32_MAX, MAX_COMMAND_MINUTES, SignedEnvelope
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, model_validator

from ogk_server.api.client_ip import client_ip
from ogk_server.api.etag import if_none_match_hits
from ogk_server.api.limits import limited_before_the_body, parent_ip_rate_limit
from ogk_server.api.problems import RateLimited
from ogk_server.application.children import CreateChild
from ogk_server.application.command_status import GetCommandStatus
from ogk_server.application.decide_request import DecideRequest
from ogk_server.application.delete_child import DeleteChild, Detached
from ogk_server.application.enroll import IssueEnrollCode
from ogk_server.application.history import ClearChildHistory, ClearResult
from ogk_server.application.policy_builder import PolicyBuilder
from ogk_server.application.policy_edit import PolicyEdit
from ogk_server.application.ports import Actor, UnitOfWork
from ogk_server.application.profiles import UnbindProfile
from ogk_server.application.publish_policy import PublishPolicy
from ogk_server.application.send_command import SendCommand
from ogk_server.auth.deps import current_parent
from ogk_server.infra.uow import get_read_uow, get_uow
from ogk_server.web.audit_page import DEFAULT_LIMIT, GetAuditPage
from ogk_server.web.reports import GetChildToday, GetWeekReport, ListPendingRequests
from ogk_server.web.viewmodels import AuditPageVM, ChildTodayVM, WeekVM

log = structlog.get_logger(__name__)


router = APIRouter(route_class=limited_before_the_body(parent_ip_rate_limit))


def _valid_grid(text: str) -> str:
    """A grid is exactly the canonical base64 of 42 bytes; anything else is a 422, never a 500."""
    return Schedule.from_b64(text).to_b64()


Grid = Annotated[str, Field(min_length=B64_LENGTH, max_length=B64_LENGTH), AfterValidator(_valid_grid)]
Quota = Annotated[int, Field(ge=0, le=MINUTES_PER_DAY)]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class QuotaInput(_Strict):
    weekday: Quota
    weekend: Quota


class ScheduleInput(_Strict):
    weekday: Grid
    weekend: Grid


class PolicyEditRequest(_Strict):
    """``base_version`` is the version the parent's page was built from (0 for a child without a policy)."""

    base_version: Annotated[int, Field(ge=0, le=INT32_MAX)]
    quota_min: QuotaInput
    schedule: ScheduleInput


class PublishResponse(BaseModel):
    version: int
    changed: bool


DISPLAY_NAME_MAX = 32  # characters after NFC (spec T-050 §2)


def _display_name(value: str) -> str:
    """NFC, at least one visible character, ≤ 32 characters, no control or format characters."""
    name = unicodedata.normalize("NFC", value)
    if not name.strip() or len(name) > DISPLAY_NAME_MAX:
        raise ValueError("invalid display name")
    if any(unicodedata.category(ch) in ("Cc", "Cf") for ch in name):
        raise ValueError("invalid display name")
    return name


class CreateChildRequest(_Strict):
    """No ``parent_id``: it comes from the session (``extra="forbid"`` refuses one in the body)."""

    display_name: Annotated[str, Field(min_length=1, max_length=4 * DISPLAY_NAME_MAX), AfterValidator(_display_name)]
    birth_year: Annotated[int, Field(ge=1900, le=2200)]  # the age check (3-17) uses the server's year
    child_consent_confirmed: bool = False  # required from age 7: 422 ``child_consent_required`` (T-123)


class CreateChildResponse(BaseModel):
    child_id: uuid.UUID
    age_preset: str


class EnrollCodeRequest(_Strict):
    child_id: Annotated[uuid.UUID, Field(strict=False)]  # a JSON string, parsed as a UUID
    consent_version: Annotated[str, Field(min_length=1, max_length=32)]  # label of the current PRIVACY.md (T-105)
    child_consent_confirmed: bool = False  # required: 422 ``child_consent_required`` (T-123)


class EnrollCodeResponse(BaseModel):
    code: str  # XXXX-XXXX, shown to the parent once; never logged or audited
    expires_at: str  # RFC 3339 UTC, whole seconds


class SendCommandRequest(_Strict):
    """Lock, unlock or add time. The sender's name is never in the body: it comes from the session (NT4).

    ``purge`` and ``refresh_policy`` are not accepted: only the server's own jobs create them.
    ``minutes``: required for ``add_minutes``; for ``unlock`` the length of the override of a closed
    schedule slot (the agent uses 15 when absent); not allowed for ``lock``.
    """

    child_id: Annotated[uuid.UUID, Field(strict=False)]  # a JSON string, parsed as a UUID
    kind: Literal["lock", "unlock", "add_minutes"]
    minutes: Annotated[int, Field(ge=1, le=MAX_COMMAND_MINUTES)] | None = None

    @model_validator(mode="after")
    def _minutes_match_kind(self) -> SendCommandRequest:
        if self.kind == "add_minutes" and self.minutes is None:
            raise ValueError("minutes_required")
        if self.kind == "lock" and self.minutes is not None:
            raise ValueError("minutes_not_allowed")
        return self


class SendCommandResponse(BaseModel):
    cmd_id: uuid.UUID
    not_after: str  # RFC 3339 UTC, whole seconds
    pushed: bool  # False: the PC is not connected now; its next heartbeat delivers the command


class CommandStatusResponse(BaseModel):
    """Codes only (no translated text): the dashboard maps ``status``/``result``/``code`` with ``t()``."""

    cmd_id: uuid.UUID
    kind: str
    status: Literal["pending", "acked", "expired"]
    result: Literal["done", "rejected"] | None
    code: str | None
    created_at: str
    acked_at: str | None
    not_after: str


def _rfc3339(at: datetime) -> str:
    return at.strftime("%Y-%m-%dT%H:%M:%SZ")


def get_publish_policy(request: Request, uow: UnitOfWork = Depends(get_uow)) -> PublishPolicy:  # noqa: B008
    state = request.app.state
    return PublishPolicy(uow, state.policy_signer, state.policy_nudger, state.clock)


def get_create_child(request: Request, uow: UnitOfWork = Depends(get_uow)) -> CreateChild:  # noqa: B008
    state = request.app.state
    return CreateChild(
        uow,
        PolicyBuilder(state.policy_signer, state.clock),
        state.field_cipher,
        state.clock,
        state.preset_catalog,
    )


class AuditQuery(BaseModel):
    """Query of the audit page: unknown parameters are refused (422), the bounds are the spec's (T-047 D4)."""

    model_config = ConfigDict(extra="forbid")

    limit: int = Field(DEFAULT_LIMIT, ge=1, le=100)
    before_seq: int | None = Field(None, ge=1, le=2**63 - 1)


def get_audit_page(request: Request, uow: UnitOfWork = Depends(get_read_uow)) -> GetAuditPage:  # noqa: B008
    return GetAuditPage(uow, request.app.state.field_cipher)


def get_issue_enroll_code(request: Request, uow: UnitOfWork = Depends(get_uow)) -> IssueEnrollCode:  # noqa: B008
    return IssueEnrollCode(uow, request.app.state.clock)


def get_send_command(request: Request, uow: UnitOfWork = Depends(get_uow)) -> SendCommand:  # noqa: B008
    state = request.app.state
    return SendCommand(uow, state.command_signer, state.command_pusher, state.field_cipher, state.clock)


async def command_device(
    device_id: uuid.UUID,
    request: Request,
    actor: Actor = Depends(current_parent),  # noqa: B008
    reader: UnitOfWork = Depends(get_read_uow),  # noqa: B008
) -> Actor:
    """The logged-in parent, after the per-device send bucket: 5 at once, then 1 per 30 s (spec T-044 D7).

    Ownership is checked first (404), so a stranger's requests never use up someone else's bucket.

    Per device, not per parent: the agent keeps each used command id for 65 minutes and refuses every
    command once 512 are stored, so what one PC can be sent must stay bounded whoever sends it.
    """
    async with reader as uow:
        await uow.devices.get_owned(device_id, actor)
    wait = request.app.state.command_limiter.acquire(str(device_id))
    if wait:
        raise RateLimited(retry_after=wait)
    return actor


@router.post("/devices/{device_id}/commands", status_code=202, response_model=SendCommandResponse)
async def send_command(
    device_id: uuid.UUID,
    body: SendCommandRequest,
    actor: Actor = Depends(command_device),  # noqa: B008
    ip: str = Depends(client_ip),
    use_case: SendCommand = Depends(get_send_command),  # noqa: B008
) -> SendCommandResponse:
    """Lock / unlock / add time: 202 ``{cmd_id, not_after, pushed}``.

    401 no session; 403 ``csrf_failed``; 404 not your device, revoked, or the child is not bound to it;
    422 bad input; 429 too many commands for this device. The command is stored and audited before it
    is signed and pushed; ``pushed: false`` is normal (the PC is offline) and the heartbeat delivers it.
    """
    sent = await use_case(actor, device_id, body.child_id, body.kind, body.minutes, ip)
    log.info("command_sent", cmd_id=str(sent.cmd_id), kind=body.kind, pushed=sent.pushed)
    return SendCommandResponse(cmd_id=sent.cmd_id, not_after=_rfc3339(sent.not_after), pushed=sent.pushed)


def get_unbind_profile(request: Request, uow: UnitOfWork = Depends(get_uow)) -> UnbindProfile:  # noqa: B008
    state = request.app.state
    return UnbindProfile(uow, state.command_signer, state.clock)


@router.delete("/devices/{device_id}/profiles/{child_id}", status_code=204, response_class=Response)
async def unbind_profile(
    device_id: uuid.UUID,
    child_id: uuid.UUID,
    request: Request,
    actor: Actor = Depends(current_parent),  # noqa: B008
    ip: str = Depends(client_ip),
    use_case: UnbindProfile = Depends(get_unbind_profile),  # noqa: B008
) -> Response:
    """Unbind a child from a PC (F4.1, T-094): 204, no body.

    401 no session; 403 ``csrf_failed``; 404 not your device, revoked, or the child is not bound to it
    (also: already unbound); 422 a malformed id; 429 too many requests. The binding, the removal and its
    first ``deprovision`` are committed together; the push afterwards is best effort, the heartbeat
    delivers anyway.
    """
    result = await use_case(actor, device_id, child_id, ip)
    _deliver_unbind(request, device_id, child_id, result.envelope)
    return Response(status_code=204)


def _deliver_unbind(request: Request, device_id: uuid.UUID, child_id: uuid.UUID, envelope: SignedEnvelope) -> None:
    """Push the ``deprovision`` and stop policy nudges for the child on the live socket. Never raises."""
    state = request.app.state
    try:
        state.command_hub.forget_child(device_id, child_id)
    except Exception:
        log.warning("profile_unbound_forget_failed", device_id=str(device_id))
    try:
        state.command_pusher.push(device_id, envelope)
    except Exception:
        log.warning("profile_unbound_push_failed", device_id=str(device_id))


class ClearHistoryResponse(BaseModel):
    """How many PCs were sent a ``purge`` (server-only model, not in ``messages.py``; spec T-046 D7)."""

    devices: int


def get_clear_history(request: Request, uow: UnitOfWork = Depends(get_uow)) -> ClearChildHistory:  # noqa: B008
    state = request.app.state
    return ClearChildHistory(uow, state.command_signer, state.clock)


@router.delete("/children/{child_id}/data", status_code=202, response_model=ClearHistoryResponse)
async def clear_child_history(
    child_id: uuid.UUID,
    request: Request,
    actor: Actor = Depends(current_parent),  # noqa: B008
    ip: str = Depends(client_ip),
    use_case: ClearChildHistory = Depends(get_clear_history),  # noqa: B008
) -> ClearHistoryResponse:
    """The parent's "Delete all my child's data" (F3.4, T-046): 202 ``{devices}``, no request body.

    401 no session; 403 ``csrf_failed``; 404 not your child; 422 a malformed id; 429 too many requests.
    The history is gone on the server when this answers (the events in short batches after the
    purges are pushed; if the request dies midway, the retention job finishes them within the hour);
    each PC clears its queue when its ``purge`` arrives (pushed now, otherwise at its next heartbeat),
    and its uploads for the child are refused until then.
    """

    async def push(result: ClearResult) -> None:
        for device_id, envelope in result.envelopes:
            try:
                request.app.state.command_pusher.push(device_id, envelope)
            except Exception:
                log.warning("history_purge_push_failed", device_id=str(device_id))

    result = await use_case(actor, child_id, ip, on_committed=push)
    return ClearHistoryResponse(devices=result.devices)


class DeleteChildResponse(BaseModel):
    """How many PCs the child was removed from; each still has to clean up (server-only model, T-111)."""

    devices: int


def get_delete_child(request: Request, uow: UnitOfWork = Depends(get_uow)) -> DeleteChild:  # noqa: B008
    state = request.app.state
    return DeleteChild(uow, state.command_signer, state.clock)


@router.delete("/children/{child_id}", status_code=202, response_model=DeleteChildResponse)
async def delete_child(
    child_id: uuid.UUID,
    request: Request,
    actor: Actor = Depends(current_parent),  # noqa: B008
    ip: str = Depends(client_ip),
    use_case: DeleteChild = Depends(get_delete_child),  # noqa: B008
) -> DeleteChildResponse:
    """Delete a child's profile for good (F4.1, T-111): 202 ``{devices}``, no request body.

    401 no session; 403 ``csrf_failed``; 404 not your child (also: already deleted); 422 a malformed id; 429
    too many requests. When this answers, the profile, rules and history are gone from the server; each PC
    erases its copy when its ``deprovision`` arrives (pushed now, otherwise at its next heartbeat). A failure
    midway leaves the child listed without PCs: sending the same request again finishes it.
    """

    def push(detached: Detached) -> None:
        for device_id, envelope in detached:
            _deliver_unbind(request, device_id, child_id, envelope)

    return DeleteChildResponse(devices=await use_case(actor, child_id, ip, push))


def get_command_status(request: Request, uow: UnitOfWork = Depends(get_read_uow)) -> GetCommandStatus:  # noqa: B008
    return GetCommandStatus(uow, request.app.state.clock)


@router.get("/devices/{device_id}/commands/{cmd_id}", response_model=CommandStatusResponse)
async def command_status(
    device_id: uuid.UUID,
    cmd_id: uuid.UUID,
    actor: Actor = Depends(current_parent),  # noqa: B008
    use_case: GetCommandStatus = Depends(get_command_status),  # noqa: B008
) -> CommandStatusResponse:
    """200 with the command's state; 404 for a device or command that is not yours (or does not exist).

    ``status`` is ``expired`` once ``not_after`` has passed without an answer. Codes only.
    """
    record = (await use_case(actor, device_id, cmd_id)).command
    return CommandStatusResponse(
        cmd_id=record.id,
        kind=record.kind,
        status=record.status,  # type: ignore[arg-type]
        result=record.result,  # type: ignore[arg-type]
        code=record.code,
        created_at=_rfc3339(record.created_at),
        acked_at=None if record.acked_at is None else _rfc3339(record.acked_at),
        not_after=_rfc3339(record.not_after),
    )


def get_child_today(request: Request, uow: UnitOfWork = Depends(get_read_uow)) -> GetChildToday:  # noqa: B008
    state = request.app.state
    return GetChildToday(uow, state.field_cipher, state.clock)


def get_week_report(request: Request, uow: UnitOfWork = Depends(get_read_uow)) -> GetWeekReport:  # noqa: B008
    return GetWeekReport(uow, request.app.state.clock)


@router.post("/children", status_code=201, response_model=CreateChildResponse)
async def create_child(
    body: CreateChildRequest,
    actor: Actor = Depends(current_parent),  # noqa: B008
    ip: str = Depends(client_ip),
    use_case: CreateChild = Depends(get_create_child),  # noqa: B008
) -> CreateChildResponse:
    """201 ``{child_id, age_preset}`` with policy v1 signed; 409 ``child_limit``; 422 (age, child's consent)."""
    created = await use_case(actor, body.display_name, body.birth_year, ip, child_consent=body.child_consent_confirmed)
    log.info("child_created", child_id=str(created.child_id))
    return CreateChildResponse(child_id=created.child_id, age_preset=created.age_preset)


@router.post("/enroll-codes", status_code=201, response_model=EnrollCodeResponse)
async def issue_enroll_code(
    body: EnrollCodeRequest,
    response: Response,
    actor: Actor = Depends(current_parent),  # noqa: B008
    ip: str = Depends(client_ip),
    use_case: IssueEnrollCode = Depends(get_issue_enroll_code),  # noqa: B008
) -> EnrollCodeResponse:
    """201 ``{code, expires_at}``; 404 not your child; 409 ``consent_outdated``; 422 ``child_consent_required``."""
    issued = await use_case(actor, body.child_id, body.consent_version, ip, child_consent=body.child_consent_confirmed)
    response.headers["Cache-Control"] = "no-store"  # a pairing code is a credential for 10 minutes
    log.info("enroll_code_issued", child_id=str(body.child_id))
    return EnrollCodeResponse(code=issued.code, expires_at=_rfc3339(issued.expires_at))


@router.put("/children/{child_id}/policy", response_model=PublishResponse)
async def put_policy(
    child_id: uuid.UUID,
    body: PolicyEditRequest,
    actor: Actor = Depends(current_parent),  # noqa: B008
    ip: str = Depends(client_ip),
    use_case: PublishPolicy = Depends(get_publish_policy),  # noqa: B008
) -> PublishResponse:
    """Publish the quotas and grids as the child's next policy: 200 ``{version, changed}``.

    401 no session; 404 not your child; 409 ``policy_conflict`` (+ ``current_version``) when someone
    saved first with other settings; 422 bad input; 429 too many requests. ``changed: false`` means
    the settings already in force equal the request, so nothing was written; that includes a retry
    after a lost 200 (the page still sends the older ``base_version``): the answer carries the
    version now in force.
    """
    edit = PolicyEdit(
        quota_weekday=body.quota_min.weekday,
        quota_weekend=body.quota_min.weekend,
        schedule_weekday=Schedule.from_b64(body.schedule.weekday),
        schedule_weekend=Schedule.from_b64(body.schedule.weekend),
    )
    result = await use_case(actor, child_id, edit, body.base_version, ip)
    log.info("policy_published", child_id=str(child_id), version=result.version, changed=result.changed)
    return PublishResponse(version=result.version, changed=result.changed)


@router.get("/children/{child_id}/audit", response_model=AuditPageVM)
async def get_audit(
    child_id: uuid.UUID,
    response: Response,
    query: Annotated[AuditQuery, Query()],
    actor: Actor = Depends(current_parent),  # noqa: B008
    use_case: GetAuditPage = Depends(get_audit_page),  # noqa: B008
) -> AuditPageVM:
    """The change log about a child, newest first, ``limit`` (1-100, default 50) rows per page.

    Pass ``next_before_seq`` of an answer as ``before_seq`` to get the next older page (``null`` =
    last page). 401 no session; 404 not your child; 422 bad query; 429 too many requests. No CSRF
    token (GET); the answer is never cached. Logs carry the number of rows, never their content.
    """
    page = await use_case(actor, child_id, query.before_seq, query.limit)
    response.headers["Cache-Control"] = "no-store"
    log.info("audit_page_read", rows=len(page.entries))
    return page


@router.get("/children/{child_id}/report/today", response_model=ChildTodayVM)
async def report_today(
    child_id: uuid.UUID,
    response: Response,
    actor: Actor = Depends(current_parent),  # noqa: B008
    use_case: GetChildToday = Depends(get_child_today),  # noqa: B008
) -> ChildTodayVM:
    """The child's day: time used against the quota, top 10 apps and sites, blocks, requests, PCs.

    404 not your child (same body as an unknown id); 401 no session; 429 too many requests.
    Read from ``daily_rollup``, so it can trail the child's PC by about 6 minutes (next heartbeat + one round).
    """
    response.headers["Cache-Control"] = "no-store"  # a child's activity is never kept by a shared phone's cache
    return await use_case(actor, child_id)


@router.get("/children/{child_id}/report/week", response_model=WeekVM)
async def report_week(
    child_id: uuid.UUID,
    response: Response,
    actor: Actor = Depends(current_parent),  # noqa: B008
    use_case: GetWeekReport = Depends(get_week_report),  # noqa: B008
) -> WeekVM:
    """The last 7 local days: seconds per day and per category (all six categories always present)."""
    response.headers["Cache-Control"] = "no-store"
    return await use_case(actor, child_id)


# ---------- child requests (NT3, T-048) ----------
class DecisionRequest(_Strict):
    decision: Literal["approved", "rejected"]


class DecisionResponse(BaseModel):
    status: str
    cmd_id: uuid.UUID | None  # None: a reject after the PC was removed (nothing to tell it)
    pushed: bool


def get_pending_requests(request: Request, uow: UnitOfWork = Depends(get_read_uow)) -> ListPendingRequests:  # noqa: B008
    return ListPendingRequests(uow)


def get_decide_request(request: Request, uow: UnitOfWork = Depends(get_uow)) -> DecideRequest:  # noqa: B008
    state = request.app.state
    return DecideRequest(
        uow,
        state.command_signer,
        state.command_pusher,
        state.field_cipher,
        state.clock,
        PublishPolicy(uow, state.policy_signer, state.policy_nudger, state.clock),
        state.preset_catalog,
    )


@router.get("/children/{child_id}/requests", response_model=None)
async def pending_requests(
    child_id: uuid.UUID,
    actor: Actor = Depends(current_parent),  # noqa: B008
    if_none_match: Annotated[str | None, Header()] = None,
    use_case: ListPendingRequests = Depends(get_pending_requests),  # noqa: B008
) -> Response:
    """The child's pending requests: 200 ``{"items": [RequestVM]}``, oldest first, at most 20.

    ``ETag`` is a hash of the list, so the dashboard's poll every few seconds (spec T-048 D7) is mostly a
    304 with no body. 404 not your child (same body as an unknown id); 401; 429.
    """
    items = [dataclasses.asdict(vm) for vm in await use_case(actor, child_id)]
    raw = json.dumps({"items": items}, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    tag = f'"{hashlib.sha256(raw).hexdigest()[:32]}"'
    headers = {"ETag": tag, "Cache-Control": "no-store"}
    if if_none_match_hits(if_none_match, tag):
        return Response(status_code=304, headers=headers)
    return Response(raw, media_type="application/json", headers=headers)


@router.post("/children/{child_id}/requests/{request_id}/decision", response_model=DecisionResponse)
async def decide_request(
    child_id: uuid.UUID,
    request_id: uuid.UUID,
    body: DecisionRequest,
    actor: Actor = Depends(current_parent),  # noqa: B008
    ip: str = Depends(client_ip),
    use_case: DecideRequest = Depends(get_decide_request),  # noqa: B008
) -> JSONResponse:
    """Approve or reject one child request: 200 ``{status, cmd_id, pushed}``.

    An approved ``more_time`` sends ``add_minutes`` with the minutes asked; an approved ``wrong_block`` also
    allows its domain or app in a new policy version. The same decision again answers the stored one.
    401; 403 ``csrf_failed``; 404 not your child or request; 409 ``request_closed`` (+ ``request_status``: decided
    or expired), ``device_unavailable`` (approve after the PC was removed), ``rule_limit_reached``; 422; 429.
    """
    result = await use_case(actor, child_id, request_id, body.decision, ip)
    out = DecisionResponse(status=result.status, cmd_id=result.cmd_id, pushed=result.pushed)
    return JSONResponse(out.model_dump(mode="json"), headers={"Cache-Control": "no-store"})
