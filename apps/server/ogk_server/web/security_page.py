"""``GET /security``: whether two-step verification is on (contract B, spec T-099 §3.5).

Answers ``SecurityVM`` as JSON until SV-UI adds ``security.html``, as T-050 did for ``/login``. Needs a
session; never returns the secret, a code or a hash.

Owner: SV-Server · Task: T-099 · Contract B reviewer: SV-UI
"""

from __future__ import annotations

from dataclasses import asdict

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse

from ogk_server.api.limits import limited_before_the_body, parent_ip_rate_limit
from ogk_server.application.login import SessionContext
from ogk_server.application.ports import UnitOfWork
from ogk_server.auth.deps import current_session
from ogk_server.infra.uow import get_read_uow
from ogk_server.web.viewmodels import SecurityVM

router = APIRouter(route_class=limited_before_the_body(parent_ip_rate_limit))


async def security_vm(uow: UnitOfWork, context: SessionContext) -> SecurityVM:
    parent = context.parent
    async with uow as u:
        left = await u.recovery_codes.count(parent.id)
    enabled_at = None if parent.totp_enabled_at is None else parent.totp_enabled_at.isoformat()
    return SecurityVM(totp_enabled=parent.totp_enabled, enabled_at=enabled_at, recovery_codes_left=left)


@router.get("/security")
async def security_page(
    request: Request,
    context: SessionContext = Depends(current_session),  # noqa: B008
    uow: UnitOfWork = Depends(get_read_uow),  # noqa: B008
) -> JSONResponse:
    # TODO(SV-UI): render security.html with this view model and context.session.csrf_secret
    return JSONResponse(asdict(await security_vm(uow, context)), headers={"Cache-Control": "no-store"})
