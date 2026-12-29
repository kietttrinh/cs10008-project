"""The real dashboard pages: HTML behind the parent's session (spec T-104 §3.1).

Every route here is a ``GET`` that writes nothing; the page's scripts call ``/api/v1`` for every
change, so validation, CSRF and audit stay in one place. ``current_session`` gives the actor, the
page language and the CSRF token of ``<meta name="csrf-token">``. A child that is not the parent's
is the same 404 page as an unknown or malformed id (04 §5.5). Nothing is cacheable: a page holds a
child's activity and the session's CSRF token.

Owner: SV-Server · Task: T-095, T-104, T-118, T-123, T-127 · Templates: SV-UI
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Coroutine
from datetime import date, datetime, tzinfo
from typing import Annotated, Any
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, RedirectResponse
from ogk_core.i18n.translator import Translator

from ogk_server.api.limits import limited_before_the_body, parent_ip_rate_limit
from ogk_server.api.problems import RateLimited
from ogk_server.application.login import NotAuthenticated, SessionContext
from ogk_server.application.ports import Actor, NotFound, UnitOfWork
from ogk_server.application.reports import zone_of
from ogk_server.auth.deps import current_parent, current_session
from ogk_server.infra.uow import get_read_uow
from ogk_server.web.audit_page import GetAuditPage
from ogk_server.web.audit_presenter import present_audit
from ogk_server.web.children import ListChildren
from ogk_server.web.error_pages import error_page
from ogk_server.web.i18n import apply_i18n_headers, current_next_url, request_locale, tr_for
from ogk_server.web.nav import HOME, PROFILES, NavUrls, Section, page_url, safe_page_after_login, urls_for
from ogk_server.web.profiles_page import GetChildProfiles
from ogk_server.web.report_presenter import (
    build_day_strip,
    build_week_strip,
    present_today,
    present_week,
    request_rows,
)
from ogk_server.web.reports import GetChildToday, GetWeekReport, ListPendingRequests
from ogk_server.web.routes import schedule_matrix, templates
from ogk_server.web.rules_page import GetRulesPage
from ogk_server.web.schedule_settings import GetScheduleSettings
from ogk_server.web.viewmodels import ChildSummaryVM, LayoutVM, ProfilesPageVM

NO_STORE = {"Cache-Control": "no-store"}


def _to_login(request: Request) -> RedirectResponse:
    target = safe_page_after_login(current_next_url(request))
    where = "/login" if target == HOME else f"/login?{urlencode({'next': target})}"
    return RedirectResponse(where, status_code=303, headers=NO_STORE)


class DashboardPageRoute(limited_before_the_body(parent_ip_rate_limit)):  # type: ignore[misc]
    """Turns the known failures into pages; ``/api/v1`` keeps ``problem+json`` (spec T-104 §3.2)."""

    def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
        handler: Callable[[Request], Coroutine[Any, Any, Response]] = super().get_route_handler()

        async def page_handler(request: Request) -> Response:
            try:
                return await handler(request)
            except NotAuthenticated:
                return _to_login(request)
            except (NotFound, RequestValidationError):  # a malformed id looks like an unknown one
                return error_page(request, 404)
            except RateLimited as exc:
                return error_page(request, 429, exc.retry_after)

        return page_handler


router = APIRouter(route_class=DashboardPageRoute)


class Page:
    """What every page needs: the request, the session, the parent's children. One per request."""

    def __init__(
        self,
        request: Request,
        session: SessionContext,
        children: list[ChildSummaryVM],
        *,
        account_name: str = "",
    ) -> None:
        self.request = request
        self.children = children
        self.account_name = account_name
        self.locale = request_locale(
            request, parent_locale=session.parent.locale, query_lang=request.query_params.get("lang")
        )
        self.tr = tr_for(self.locale)
        self._csrf = session.session.csrf_secret

    def name_of(self, child_id: str) -> str:
        return next((child.name for child in self.children if child.id == child_id), "")

    def for_child(self, template: str, child_id: str, section: Section, **context: Any) -> HTMLResponse:
        """``template`` with the header (children, nav) of ``child_id``."""
        urls = urls_for(child_id, section, [child.id for child in self.children])
        layout = LayoutVM(self.children, child_id, "en" if self.locale == "en" else "vi")
        active = "today" if section == "week" else section  # Week is a tab of Today
        return self.render(template, urls=urls, layout=layout, child_id=child_id, active_nav=active, **context)

    def for_family(self, template: str, active_nav: str, **context: Any) -> HTMLResponse:
        """``template`` with a nav to the first child's pages and no child picked (T-126)."""
        if self.children:
            urls = urls_for(self.children[0].id, "today", [child.id for child in self.children])
        else:
            urls = NavUrls(today="", week="", schedule="", rules="", profiles=PROFILES, security="/security")
        layout = LayoutVM(self.children, None, "en" if self.locale == "en" else "vi")
        return self.render(template, urls=urls, layout=layout, active_nav=active_nav, **context)

    def render(self, template: str, **context: Any) -> HTMLResponse:
        shell = {
            "t": self.tr.t,
            "fmt": self.tr,
            "lang": self.locale,
            "csrf_token": self._csrf,
            "next_path": current_next_url(self.request),
            "signed_in": True,
            "account_name": self.account_name,
            "api_mode": True,
            "lang_qs": "",
        }
        page = templates.TemplateResponse(
            request=self.request, name=template, context={**shell, **context}, headers=NO_STORE
        )
        return apply_i18n_headers(page, self.locale)


async def dashboard_page(
    request: Request,
    session: SessionContext = Depends(current_session),  # noqa: B008
    actor: Actor = Depends(current_parent),  # noqa: B008
    uow: UnitOfWork = Depends(get_read_uow),  # noqa: B008
) -> Page:
    return Page(
        request,
        session,
        await ListChildren(uow, request.app.state.field_cipher)(actor),
        account_name=actor.display or "",
    )


def _fmt_local_dt(raw: str, tr: Translator, zone: tzinfo) -> str:
    if not raw:
        return "—"
    try:
        at = datetime.fromisoformat(raw)
        return tr.dt(at.astimezone(zone) if at.tzinfo is not None else at)
    except (ValueError, OverflowError, OSError):
        return raw


def _present_profiles(vm: ProfilesPageVM, tr: Translator) -> dict[str, Any]:
    """Format ``ProfilesPageVM`` timestamps in ``vm.tz`` and numbered PC names for ``_profiles.html``."""
    zone = zone_of(vm.tz)
    children = [
        {
            "id": child.id,
            "name": child.name,
            "age_preset": child.age_preset,
            "pcs": [
                {
                    "device_id": pc.device_id,
                    "number": pc.number,
                    "pc_name": tr.t("dash.profiles.pc_name", number=pc.number, name=child.name),
                    "online": pc.online,
                    "last_seen_text": _fmt_local_dt(pc.last_seen, tr, zone),
                    "only_child": pc.only_child,
                    "flags": pc.flags,
                }
                for pc in child.pcs
            ],
        }
        for child in vm.children
    ]
    cleanups = [
        {
            "device_id": item.device_id,
            "row_text": (
                tr.t("dash.profiles.cleanup_row", name=item.child_name, when=_fmt_local_dt(item.removed_at, tr, zone))
                if item.child_name
                else tr.t("dash.profiles.cleanup_row_deleted", when=_fmt_local_dt(item.removed_at, tr, zone))
            ),
        }
        for item in vm.cleanups
    ]
    return {"children": children, "cleanups": cleanups, "at_limit": len(vm.children) >= vm.child_limit}


@router.get("/", response_model=None)
async def home(page: Page = Depends(dashboard_page)) -> Response:  # noqa: B008
    """The first child's day; a parent without a child lands on the Child Profiles page (T-095)."""
    if not page.children:
        return RedirectResponse(PROFILES, status_code=303, headers=NO_STORE)
    return RedirectResponse(page_url(page.children[0].id, "today"), status_code=303, headers=NO_STORE)


@router.get(PROFILES, response_class=HTMLResponse)
async def profiles_page(
    request: Request,
    page: Page = Depends(dashboard_page),  # noqa: B008
    actor: Actor = Depends(current_parent),  # noqa: B008
    uow: UnitOfWork = Depends(get_read_uow),  # noqa: B008
) -> HTMLResponse:
    """The family's children, their PCs and the PCs still cleaning up (F4.1, T-095)."""
    vm = await GetChildProfiles(uow, request.app.state.field_cipher, request.app.state.clock)(actor)
    return page.for_family("profiles.html", "profiles", vm=vm, display=_present_profiles(vm, page.tr))


@router.get(f"{PROFILES}/list-panel", response_class=HTMLResponse)
async def profiles_list_panel(
    request: Request,
    page: Page = Depends(dashboard_page),  # noqa: B008
    actor: Actor = Depends(current_parent),  # noqa: B008
    uow: UnitOfWork = Depends(get_read_uow),  # noqa: B008
) -> HTMLResponse:
    """Rendered children + pending clean-ups panel alone for live refresh & pairing poll (T-095)."""
    vm = await GetChildProfiles(uow, request.app.state.field_cipher, request.app.state.clock)(actor)
    return page.render("_profiles.html", vm=vm, display=_present_profiles(vm, page.tr))


@router.get("/children/{child_id}/schedule", response_class=HTMLResponse)
async def schedule_page(
    child_id: uuid.UUID,
    page: Page = Depends(dashboard_page),  # noqa: B008
    actor: Actor = Depends(current_parent),  # noqa: B008
    uow: UnitOfWork = Depends(get_read_uow),  # noqa: B008
) -> HTMLResponse:
    """Quotas and the 7x48 grid of the latest policy; Save calls ``PUT …/policy`` (F1.1, F1.2)."""
    vm = await GetScheduleSettings(uow)(actor, child_id)
    return page.for_child("schedule.html", vm.child_id, "schedule", vm=vm, grid=schedule_matrix(vm))


@router.get("/children/{child_id}/rules", response_class=HTMLResponse)
async def rules_page(
    child_id: uuid.UUID,
    page: Page = Depends(dashboard_page),  # noqa: B008
    actor: Actor = Depends(current_parent),  # noqa: B008
    uow: UnitOfWork = Depends(get_read_uow),  # noqa: B008
) -> HTMLResponse:
    """Categories, sites, apps and SafeSearch; the forms call the T-032 routes (F2.1-F2.5)."""
    vm = await GetRulesPage(uow)(actor, child_id)
    return page.for_child("rules.html", vm.child_id, "rules", vm=vm, use_api_rules=True)


@router.get("/children/{child_id}/audit", response_class=HTMLResponse)
async def audit_page(
    child_id: uuid.UUID,
    request: Request,
    before_seq: Annotated[int | None, Query(ge=1, le=2**63 - 1)] = None,
    page: Page = Depends(dashboard_page),  # noqa: B008
    actor: Actor = Depends(current_parent),  # noqa: B008
    uow: UnitOfWork = Depends(get_read_uow),  # noqa: B008
) -> HTMLResponse:
    """The change log about the child, newest first, 50 rows; ``before_seq`` opens older ones (F4.4, T-123)."""
    vm = await GetAuditPage(uow, request.app.state.field_cipher)(actor, child_id, before_seq)
    return page.for_child("audit.html", vm.child_id, "audit", vm=vm, rows=present_audit(vm, page.tr))


async def child_zone(
    child_id: uuid.UUID,
    actor: Actor = Depends(current_parent),  # noqa: B008
    uow: UnitOfWork = Depends(get_read_uow),  # noqa: B008
) -> tzinfo:
    """The time zone of the child's policy: the database holds UTC, the page shows the child's local time."""
    return zone_of((await GetScheduleSettings(uow)(actor, child_id)).tz)


@router.get("/children/{child_id}/today", response_class=HTMLResponse)
async def today_page(
    child_id: uuid.UUID,
    request: Request,
    day: str | None = None,
    zone: tzinfo = Depends(child_zone),  # noqa: B008
    page: Page = Depends(dashboard_page),  # noqa: B008
    actor: Actor = Depends(current_parent),  # noqa: B008
    uow: UnitOfWork = Depends(get_read_uow),  # noqa: B008
) -> HTMLResponse:
    """One local day of the child, its pending requests and, for today, its PCs with their buttons (F3.2, F4.2)."""
    vm = await GetChildToday(uow, request.app.state.field_cipher, request.app.state.clock)(actor, child_id, day)
    strip = build_day_strip(
        date.fromisoformat(vm.day),
        date.fromisoformat(vm.max_day),
        page.tr,
        base_url=page_url(vm.child_id, "today"),
    )
    return page.for_child(
        "child.html",
        vm.child_id,
        "today",
        vm=vm,
        display=present_today(vm, page.tr, zone),
        day_strip=strip,
    )


@router.get("/children/{child_id}/week", response_class=HTMLResponse)
async def week_page(
    child_id: uuid.UUID,
    request: Request,
    week: str = "",
    page: Page = Depends(dashboard_page),  # noqa: B008
    actor: Actor = Depends(current_parent),  # noqa: B008
    uow: UnitOfWork = Depends(get_read_uow),  # noqa: B008
) -> HTMLResponse:
    """A Sunday-Saturday week of the child; the current one unless ``week`` holds a date of another (F3.2)."""
    vm = await GetWeekReport(uow, request.app.state.clock)(actor, child_id, week)
    strip = build_week_strip(
        date.fromisoformat(vm.days[0]),
        date.fromisoformat(vm.max_day),
        page.tr,
        base_url=page_url(vm.child_id, "week"),
    )
    name = page.name_of(vm.child_id)
    return page.for_child(
        "report_week.html",
        vm.child_id,
        "week",
        vm=vm,
        child_name=name,
        display=present_week(vm, page.tr),
        week_strip=strip,
    )


@router.get("/children/{child_id}/requests-panel", response_class=HTMLResponse)
async def requests_panel(
    child_id: uuid.UUID,
    zone: tzinfo = Depends(child_zone),  # noqa: B008
    page: Page = Depends(dashboard_page),  # noqa: B008
    actor: Actor = Depends(current_parent),  # noqa: B008
    uow: UnitOfWork = Depends(get_read_uow),  # noqa: B008
) -> HTMLResponse:
    """The rendered list of pending requests alone; the script fetches it when its poll sees a change (NT3)."""
    rows = request_rows(await ListPendingRequests(uow)(actor, child_id), page.tr, zone)
    return page.render("_requests.html", child_id=str(child_id), display={"requests": rows})


@router.get("/children/{child_id}/picker", response_class=HTMLResponse)
async def child_picker(
    child_id: uuid.UUID,
    section: Section,
    page: Page = Depends(dashboard_page),  # noqa: B008
) -> HTMLResponse:
    """The child picker alone, with who is waiting for an answer; its script asks again now and then (T-127)."""
    current = str(child_id)
    if all(child.id != current for child in page.children):
        raise NotFound
    return page.for_child("_child_picker.html", current, section)
