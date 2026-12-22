"""Parent API (dashboard backend): quotas and grids (F1.1, F1.2), child profiles (F4.1), pairing codes (F4.5),
the daily and weekly report (F3.2), the audit log (F4.4).

``PUT /children/{child_id}/policy`` (T-020), ``POST /children`` and ``POST /enroll-codes`` (T-050),
``GET /children/{child_id}/report/today`` and ``/report/week`` (T-041), ``GET /children/{child_id}/audit`` (T-047).

Routes are thin: validate the body (Pydantic, ``extra="forbid"``, strict), rate-limit per IP before
the body is read (300/min), call one use case, return its result. The parent comes from
``current_parent``, which also checks CSRF + ``Origin`` and the per-session bucket (T-050); the
client address is audited, never taken from the body. Logs carry ids and outcomes only: never the
rules, the grids or the parent's name.

Owner: SV-Server · Task: T-020, T-041, T-047, T-050
"""

from __future__ import annotations

import unicodedata
import uuid
from datetime import datetime
from typing import Annotated

import structlog
from fastapi import APIRouter, Depends, Query, Request, Response
from ogk_core.domain.schedule import B64_LENGTH, MINUTES_PER_DAY, Schedule
from ogk_core.protocol.messages import INT32_MAX
from pydantic import AfterValidator, BaseModel, ConfigDict, Field

from ogk_server.api.client_ip import client_ip
from ogk_server.api.limits import limited_before_the_body, parent_ip_rate_limit
from ogk_server.application.children import CreateChild
from ogk_server.application.enroll import IssueEnrollCode
from ogk_server.application.policy_builder import PolicyBuilder
from ogk_server.application.policy_edit import PolicyEdit
from ogk_server.application.ports import Actor, UnitOfWork
from ogk_server.application.publish_policy import PublishPolicy
from ogk_server.auth.deps import current_parent
from ogk_server.infra.uow import get_read_uow, get_uow
from ogk_server.web.audit_page import DEFAULT_LIMIT, GetAuditPage
from ogk_server.web.reports import GetChildToday, GetWeekReport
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


class CreateChildResponse(BaseModel):
    child_id: uuid.UUID
    age_preset: str


class EnrollCodeRequest(_Strict):
    child_id: Annotated[uuid.UUID, Field(strict=False)]  # a JSON string, parsed as a UUID
    consent_version: Annotated[str, Field(min_length=1, max_length=32)]  # label of the current PRIVACY.md (T-105)


class EnrollCodeResponse(BaseModel):
    code: str  # XXXX-XXXX, shown to the parent once; never logged or audited
    expires_at: str  # RFC 3339 UTC, whole seconds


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
    """201 ``{child_id, age_preset}`` with policy v1 signed; 409 ``child_limit``; 422 (age outside 3-17 too)."""
    created = await use_case(actor, body.display_name, body.birth_year, ip)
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
    """201 ``{code, expires_at}``; 404 not your child; 409 ``consent_outdated``. Audited with the consent."""
    issued = await use_case(actor, body.child_id, body.consent_version, ip)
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
