"""``GET /security``: parent two-step verification page (contract B, spec T-099 §3.5 / T-099-ui).

Needs a parent session; never returns the secret, a code or a hash. Unauthenticated requests redirect
to ``/login?next=/security`` via ``DashboardPageRoute``.

Owner: SV-Server + SV-UI · Task: T-099
"""

from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends
from fastapi.responses import HTMLResponse

from ogk_server.application.login import SessionContext
from ogk_server.application.policy_edit import DEFAULT_TZ
from ogk_server.application.ports import UnitOfWork
from ogk_server.application.reports import zone_of
from ogk_server.auth.deps import current_session
from ogk_server.infra.uow import get_read_uow
from ogk_server.web.nav import PROFILES, NavUrls, urls_for
from ogk_server.web.pages import DashboardPageRoute, Page, dashboard_page
from ogk_server.web.viewmodels import LayoutVM, SecurityVM

router = APIRouter(route_class=DashboardPageRoute)


async def security_vm(uow: UnitOfWork, context: SessionContext) -> SecurityVM:
    parent = context.parent
    async with uow as u:
        left = await u.recovery_codes.count(parent.id)
    enabled_at = None if parent.totp_enabled_at is None else parent.totp_enabled_at.isoformat()
    return SecurityVM(totp_enabled=parent.totp_enabled, enabled_at=enabled_at, recovery_codes_left=left)


async def get_security_vm(
    context: SessionContext = Depends(current_session),  # noqa: B008
    uow: UnitOfWork = Depends(get_read_uow),  # noqa: B008
) -> SecurityVM:
    return await security_vm(uow, context)


def _format_enabled_at(raw: str | None, page: Page) -> str:
    if not raw:
        return ""
    try:
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is not None:
            dt = dt.astimezone(zone_of(DEFAULT_TZ))
        return page.tr.dt(dt)
    except ValueError:
        return raw


@router.get("/security", response_class=HTMLResponse)
async def security_page(
    page: Page = Depends(dashboard_page),  # noqa: B008
    vm: SecurityVM = Depends(get_security_vm),  # noqa: B008
) -> HTMLResponse:
    if page.children:
        first_id = page.children[0].id
        urls = urls_for(first_id, "today", [child.id for child in page.children])
        layout = LayoutVM(page.children, None, "en" if page.locale == "en" else "vi")
    else:
        urls = NavUrls(today="", week="", schedule="", rules="", profiles=PROFILES, security="/security")
        layout = LayoutVM([], None, "en" if page.locale == "en" else "vi")
    return page.render(
        "security.html",
        vm=vm,
        enabled_date=_format_enabled_at(vm.enabled_at, page),
        urls=urls,
        layout=layout,
        active_nav="security",
    )
