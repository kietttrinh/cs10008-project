"""Parent API (dashboard backend): ``PUT /children/{child_id}/policy`` — set quotas and the 7×48 grids (F1.1, F1.2).

Routes are thin: validate the body (Pydantic, ``extra="forbid"``, strict), rate-limit per IP before
the body is read, call one use case, return its result. The parent comes from ``current_parent``
(always 401 until T-050); the client address is audited, never taken from the body. Logs carry ids
and outcomes only: never the rules, the grids or the parent's name.

CSRF: this is a cookie-authenticated ``PUT``, so T-050 must add the synchronizer token + ``Origin``
check together with the session. Until then the route is closed (401), which is why it is safe to wait.

Owner: SV-Server · Task: T-020
"""

from __future__ import annotations

import uuid
from typing import Annotated

import structlog
from fastapi import APIRouter, Depends, Request
from ogk_core.domain.schedule import B64_LENGTH, MINUTES_PER_DAY, Schedule
from ogk_core.protocol.messages import INT32_MAX
from pydantic import AfterValidator, BaseModel, ConfigDict, Field

from ogk_server.api.client_ip import client_ip
from ogk_server.api.limits import limited_before_the_body, rate_limit
from ogk_server.application.policy_edit import PolicyEdit
from ogk_server.application.ports import Actor, UnitOfWork
from ogk_server.application.publish_policy import PublishPolicy
from ogk_server.auth.deps import current_parent
from ogk_server.infra.uow import get_uow

log = structlog.get_logger(__name__)


async def parent_rate_limit(request: Request) -> None:
    """60 parent-API requests per minute per client IP (04 §5.2); runs before the body is read."""
    await rate_limit(request, request.app.state.parent_limiter)


router = APIRouter(route_class=limited_before_the_body(parent_rate_limit))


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


def get_publish_policy(request: Request, uow: UnitOfWork = Depends(get_uow)) -> PublishPolicy:  # noqa: B008
    state = request.app.state
    return PublishPolicy(uow, state.policy_signer, state.policy_nudger, state.clock)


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
