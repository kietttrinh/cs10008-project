"""Dashboard routes. Owner: SV-Server (logic) · Template: SV-UI (Task: T-025).

The /web/demo/* routes only use fixtures so SV-UI can build and test the UI without a database. They
are served only with ``OGK_ENV=dev`` (T-104): their "Saved" message saves nothing.

``GET /login`` (T-050 / T-025) issues the login form's pre-session CSRF token (purpose ``login``),
sets the ``__Host-ogk_pre`` cookie it is bound to, and renders ``login.html`` with ``LoginVM`` and
``Cache-Control: no-store``.

T-085 pages (``/register``, ``/complete-signup``; ``/forgot-password`` and ``/reset-password``):
each issues the pre-session token of its form and renders ``AnonymousFormVM``. The templates are
SV-UI's (T-096); until a template exists its page answers 404 (spec T-085 §0 D1). A link page
gets ``Referrer-Policy: no-referrer`` too: its token travels in the URL fragment.

Page language (``web.i18n.request_locale``, T-072): ``?lang=`` > the ``ogk_lang`` cookie > the browser's
``Accept-Language`` > ``vi``, for ``/login`` and the four T-085 pages alike, so a page speaks the
language its mail does (the mail follows ``Accept-Language`` unless the form sends ``locale``).
"""

from __future__ import annotations

import hmac
import secrets
from collections.abc import Collection
from dataclasses import asdict
from datetime import date, datetime, timedelta
from ipaddress import IPv4Address, IPv6Address, ip_address
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.datastructures import FormData
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from jinja2 import TemplateNotFound
from ogk_core.domain.schedule import Schedule
from ogk_core.i18n.translator import SUPPORTED, Translator

from ogk_server.api.limits import parent_ip_rate_limit
from ogk_server.application.locale import SetParentLocale
from ogk_server.application.login import SessionContext
from ogk_server.application.password_reset import RESET_TTL
from ogk_server.application.ports import Actor
from ogk_server.application.signup import SIGNUP_TTL
from ogk_server.auth.deps import check_csrf, optional_session
from ogk_server.auth.presession import (
    LOGIN,
    LOGIN_CODE,
    PRE_COOKIE,
    RESET_CONFIRM,
    RESET_REQUEST,
    SIGNUP_CONFIRM,
    SIGNUP_REQUEST,
    PreSessionCsrf,
)
from ogk_server.auth.sessions import MFA_COOKIE, SESSION_COOKIE, CsrfFailed, hash_session_id
from ogk_server.infra.uow import get_read_uow, get_uow
from ogk_server.web.demo_rules import apply_demo_rule_action
from ogk_server.web.i18n import (
    LANG_COOKIE,
    LANG_COOKIE_MAX_AGE,
    apply_i18n_headers,
    current_next_url,
    request_locale,
    safe_next_url,
    tr_for,
)
from ogk_server.web.nav import DEMO_URLS, safe_page_after_login
from ogk_server.web.report_presenter import (
    build_day_strip,
    build_week_strip,
    present_today,
    present_week,
    resolve_report_date,
    resolve_week_start,
    shift_week_to_start,
)
from ogk_server.web.viewmodels import (
    AnonymousFormVM,
    ChildSummaryVM,
    ChildTodayVM,
    LayoutVM,
    LoginVM,
    ScheduleVM,
    ToastVM,
    load_child_today,
    load_rules,
    load_schedule,
    load_week,
)

WEB_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = WEB_DIR / "templates"
STATIC_DIR = (WEB_DIR / "static").resolve()
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

_CSRF_COOKIE = "ogk_demo_csrf"
_LOGIN_ERROR_KEYS: dict[str, str] = {
    "invalid_credentials": "auth.error.invalid_credentials",
    "csrf_failed": "auth.error.csrf_failed",
}
_STATIC_MEDIA_TYPES: dict[str, str] = {
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".png": "image/png",
    ".ttf": "font/ttf",
}

router = APIRouter(prefix="/web")
demo = APIRouter(prefix="/web/demo")  # fixtures only: ``create_app`` serves it with OGK_ENV=dev alone (T-104)
pages = APIRouter()


def _csrf_token(request: Request) -> tuple[str, bool]:
    existing = request.cookies.get(_CSRF_COOKIE)
    if existing and len(existing) >= 16:
        return existing, False
    return secrets.token_urlsafe(32), True


def _verify_csrf(request: Request, form_token: str = "") -> str:
    cookie_token = request.cookies.get(_CSRF_COOKIE, "")
    candidate = request.headers.get("X-CSRF-Token", "") or form_token
    if not cookie_token or not candidate or not hmac.compare_digest(candidate, cookie_token):
        raise HTTPException(status_code=403, detail="csrf_invalid")
    return cookie_token


def _verify_any_web_csrf(request: Request, form_token: str = "") -> None:
    """Accept the pre-session token of any anonymous form (T-050, T-085) or, only where the demo pages are
    served, the demo cookie."""
    candidate = request.headers.get("X-CSRF-Token", "") or form_token
    demo_on = getattr(request.app.state, "demo_pages", False)
    cookie_token = request.cookies.get(_CSRF_COOKIE, "") if demo_on else ""
    if cookie_token and candidate and hmac.compare_digest(candidate, cookie_token):
        return
    presession: PreSessionCsrf | None = getattr(request.app.state, "presession", None)
    if presession is not None and presession.verify_any(request.cookies.get(PRE_COOKIE), candidate):
        return
    raise HTTPException(status_code=403, detail="csrf_invalid")


def _locale_goes_to_account(request: Request, session: SessionContext | None, form_token: str) -> bool:
    """Check the language switch's CSRF token; True when it is the session's own, so the account may change.

    An anonymous page (``/complete-signup``, ``/reset-password``...) can be open in a signed-in browser: its
    token is good for the cookie only, under the same rule as when signed out. ``Origin`` is not part of that
    rule: these pages are ``no-referrer``, so their form post without JavaScript sends ``Origin: null``.
    """
    if session is not None:
        try:
            check_csrf(request, session.session.csrf_secret, request.headers.get("X-CSRF-Token") or form_token)
        except CsrfFailed:
            pass  # not the session's token: it may still be the page's own
        else:
            return True
    _verify_any_web_csrf(request, form_token)
    return False


def _is_https(request: Request) -> bool:
    if request.url.scheme == "https":
        return True
    if request.headers.get("x-forwarded-proto") != "https":
        return False
    peer = request.client.host if request.client else None
    if not peer:
        return False
    try:
        peer_ip = ip_address(peer.strip())
    except ValueError:
        return False
    if isinstance(peer_ip, IPv6Address) and peer_ip.ipv4_mapped is not None:
        peer_ip = peer_ip.ipv4_mapped
    trusted: Collection[IPv4Address | IPv6Address] = getattr(request.app.state, "trusted_proxies", frozenset())
    return peer_ip in trusted


def _parse_locked_until(raw: str | None, tr: Translator) -> str | None:
    if not raw or len(raw) > 64:
        return None
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return None
    return tr.dt(dt)


def _demo_layout(tr: Translator, active_child_id: str) -> LayoutVM:
    today = load_child_today()
    child = ChildSummaryVM(id=today.child_id, name=today.name, age_preset="6-11")
    loc: Literal["vi", "en"] = "en" if tr.locale == "en" else "vi"
    return LayoutVM(children=[child], active_child_id=active_child_id, locale=loc)


def schedule_matrix(vm: ScheduleVM) -> list[list[bool]]:
    weekday = Schedule.from_b64(vm.weekday_b64)
    weekend = Schedule.from_b64(vm.weekend_b64)
    return [[(weekday if day < 5 else weekend).is_open(day, slot) for slot in range(48)] for day in range(7)]


def _parse_budgets(form: FormData, base_budgets: dict[str, int | None]) -> dict[str, int | None]:
    updated: dict[str, int | None] = {}
    for cat, default_val in base_budgets.items():
        key = f"budget_{cat}"
        if key not in form:
            updated[cat] = default_val
            continue
        raw = str(form.get(key, "")).strip()
        if not raw:
            updated[cat] = None
            continue
        try:
            mins = int(raw)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail="invalid_budget") from exc
        if not (0 <= mins <= 1440):
            raise HTTPException(status_code=422, detail="budget_out_of_range")
        updated[cat] = mins
    return updated


@pages.get("/login", response_model=None)
async def login_page(
    request: Request,
    lang: str | None = None,
    restart: int = 0,
    next_page: str | None = Query(None, alias="next"),
    session: SessionContext | None = Depends(optional_session),  # noqa: B008
) -> HTMLResponse | RedirectResponse:
    """Render login.html with a fresh pre-session CSRF token and its cookie (never cached).

    ``next`` is where a page without a session sent the browser from; only dashboard pages count.
    A parent who is already signed in goes straight there: this form's token could not switch their language.

    While a password step waits for its code (T-099), ``vm.require_totp`` is True and the token is for
    ``POST /auth/login/code``; ``?restart=1`` ignores that step ("use another account").
    """
    if session is not None:
        return RedirectResponse(
            safe_page_after_login(next_page), status_code=303, headers={"Cache-Control": "no-store"}
        )
    loc = request_locale(request, query_lang=lang)
    tr = tr_for(loc)
    presession: PreSessionCsrf = request.app.state.presession
    code_step = not restart and await _login_waits_for_code(request)
    cookie, token = presession.issue(LOGIN_CODE if code_step else LOGIN)
    state = request.app.state
    vm = LoginVM(
        require_totp=code_step,
        csrf_token=token,
        registration_open=getattr(state, "registration_open", False),
        password_reset_available=getattr(state, "mail_enabled", False),
    )
    response = templates.TemplateResponse(
        request=request,
        name="login.html",
        context={
            "vm": vm,
            "error_key": None,
            "t": tr.t,
            "fmt": tr,
            "lang": loc,
            "csrf_token": token,
            "next_path": current_next_url(request),
            "login_action": "/api/v1/auth/login/code" if code_step else "/api/v1/auth/login",
            "next_url": safe_page_after_login(next_page),
            "use_api_login": True,
            "active_nav": "login",
            "hide_nav": True,
        },
        headers={"Cache-Control": "no-store"},
    )
    response.headers.append("set-cookie", PreSessionCsrf.cookie(cookie))
    return apply_i18n_headers(response, loc)


async def _login_waits_for_code(request: Request) -> bool:
    """A live pending second step behind the browser's ``__Host-ogk_mfa`` cookie (read-only).

    Any cookie value costs a lookup, so the per-IP bucket comes first (04 §5.6, T-112). With a session
    cookie ``optional_session`` has already taken this request's token.
    """
    ticket = request.cookies.get(MFA_COOKIE)
    if not ticket:
        return False
    if not request.cookies.get(SESSION_COOKIE):
        await parent_ip_rate_limit(request)
    async with get_read_uow(request) as uow:
        return await uow.sessions.get_pending(hash_session_id(ticket), request.app.state.clock.wall()) is not None


@router.post("/prefs/locale", response_model=None)
async def set_locale_pref(
    request: Request,
    locale: str = Form(..., max_length=16),
    next_url: str = Form("/login", alias="next", max_length=512),
    csrf_token: str = Form("", max_length=128),
    session: SessionContext | None = Depends(optional_session),  # noqa: B008
) -> RedirectResponse | JSONResponse:
    """Switch dashboard language (F6.2): set ogk_lang cookie and preserve path + query string.

    With the session's own CSRF token and ``Origin`` it also stores the choice on the account (F6.3); the
    token of an anonymous page is not enough to change an account and sets the cookie only.
    """
    to_account = _locale_goes_to_account(request, session, csrf_token)
    if locale not in SUPPORTED:
        raise HTTPException(status_code=422, detail="invalid_locale")
    if session is not None and to_account:
        await SetParentLocale(get_uow(request))(Actor.parent(session.parent.id), session.parent.locale, locale)
    resp: RedirectResponse | JSONResponse
    if request.headers.get("x-requested-with") == "fetch":
        resp = JSONResponse({"locale": locale})
    else:
        resp = RedirectResponse(url=safe_next_url(next_url), status_code=303)
    resp.set_cookie(
        LANG_COOKIE,
        locale,
        max_age=LANG_COOKIE_MAX_AGE,
        httponly=True,
        samesite="lax",
        path="/",
        secure=_is_https(request),
    )
    return apply_i18n_headers(resp, locale)


_NO_STORE = {"Cache-Control": "no-store"}


def _minutes(ttl: timedelta) -> int:
    return int(ttl.total_seconds() // 60)


_LINK_PAGE = {**_NO_STORE, "Referrer-Policy": "no-referrer"}


def anonymous_form_page(
    request: Request, *, purpose: str, template: str, enabled: bool, link_minutes: int, link_page: bool
) -> HTMLResponse:
    """A page holding one anonymous T-085 form: 404 when its flow is off or its template is missing."""
    if not enabled:
        raise HTTPException(status_code=404, detail="not_found")
    try:
        templates.env.get_template(template)
    except TemplateNotFound:
        raise HTTPException(status_code=404, detail="not_found") from None  # T-096 adds the template
    loc = request_locale(request, query_lang=request.query_params.get("lang"))
    tr = tr_for(loc)
    presession: PreSessionCsrf = request.app.state.presession
    cookie, token = presession.issue(purpose)
    response = templates.TemplateResponse(
        request=request,
        name=template,
        context={
            "vm": AnonymousFormVM(csrf_token=token, link_minutes=link_minutes),
            "t": tr.t,
            "fmt": tr,
            "lang": loc,
            "csrf_token": token,
            "next_path": current_next_url(request),
            "hide_nav": True,
        },
        headers=_LINK_PAGE if link_page else _NO_STORE,
    )
    response.headers.append("set-cookie", PreSessionCsrf.cookie(cookie))
    return apply_i18n_headers(response, loc)


@pages.get("/register", response_class=HTMLResponse)
async def register_page(request: Request) -> HTMLResponse:
    """Step 1 of signup: the email and the hidden ``homepage`` field (spec T-085 §3.2)."""
    return anonymous_form_page(
        request,
        purpose=SIGNUP_REQUEST,
        template="register.html",
        enabled=request.app.state.registration_open,
        link_minutes=_minutes(SIGNUP_TTL),
        link_page=False,
    )


@pages.get("/complete-signup", response_class=HTMLResponse)
async def complete_signup_page(request: Request) -> HTMLResponse:
    """Step 2 of signup: display name and password; the token is in the fragment (spec T-085 §3.15)."""
    return anonymous_form_page(
        request,
        purpose=SIGNUP_CONFIRM,
        template="complete_signup.html",
        enabled=request.app.state.registration_open,
        link_minutes=_minutes(SIGNUP_TTL),
        link_page=True,
    )


@pages.get("/forgot-password", response_class=HTMLResponse)
async def forgot_password_page(request: Request) -> HTMLResponse:
    """Step 1 of a reset: the email and the hidden ``homepage`` field (spec T-085 §3.12)."""
    return anonymous_form_page(
        request,
        purpose=RESET_REQUEST,
        template="forgot_password.html",
        enabled=request.app.state.mail_enabled,
        link_minutes=_minutes(RESET_TTL),
        link_page=False,
    )


@pages.get("/reset-password", response_class=HTMLResponse)
async def reset_password_page(request: Request) -> HTMLResponse:
    """Step 2 of a reset: the new password twice; the token is in the fragment (spec T-085 §3.15)."""
    return anonymous_form_page(
        request,
        purpose=RESET_CONFIRM,
        template="reset_password.html",
        enabled=request.app.state.mail_enabled,
        link_minutes=_minutes(RESET_TTL),
        link_page=True,
    )


@pages.get("/documentation", response_class=HTMLResponse)
async def documentation_page(
    request: Request,
    lang: str | None = Query(None, max_length=16),
    session: SessionContext | None = Depends(optional_session),  # noqa: B008
) -> HTMLResponse:
    """Public Documentation & relative installer download page (Owner: SV-UI)."""
    chosen = lang if lang in SUPPORTED else None
    loc = request_locale(
        request,
        query_lang=chosen,
        parent_locale=session.parent.locale if session is not None else None,
    )
    tr = tr_for(loc)
    response = templates.TemplateResponse(
        request=request,
        name="documentation.html",
        context={
            "lang": loc,
            "t": tr.t,
            "hide_nav": True,
            "urls": None,
            "csrf_token": "",
            "signed_in": session is not None,
            "active_nav": "docs",
        },
    )
    response = apply_i18n_headers(response, loc)
    if chosen is not None:
        response.set_cookie(
            LANG_COOKIE,
            chosen,
            max_age=LANG_COOKIE_MAX_AGE,
            httponly=True,
            samesite="lax",
            path="/",
            secure=_is_https(request),
        )
    return response


@router.get("/static/{filename:path}")
async def web_static(filename: str) -> FileResponse:
    """Serve self-hosted CSS/JS assets strictly confined to STATIC_DIR."""
    candidate = (STATIC_DIR / filename).resolve()
    try:
        candidate.relative_to(STATIC_DIR)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail="not_found") from exc
    if not candidate.is_file() or candidate.suffix not in _STATIC_MEDIA_TYPES:
        raise HTTPException(status_code=404, detail="not_found")
    return FileResponse(candidate, media_type=_STATIC_MEDIA_TYPES[candidate.suffix])


@demo.get("/child-today")
async def demo_child_today() -> JSONResponse:
    # TODO(T-043): return TemplateResponse("child.html", {"vm": vm, "t": tr.t, "fmt": tr, "lang": loc})
    return JSONResponse(asdict(load_child_today()))


@demo.get("/login", response_class=HTMLResponse)
async def demo_login(
    request: Request,
    lang: str | None = None,
    error: str | None = None,
    totp: int = 0,
    locked_until: str | None = None,
) -> HTMLResponse:
    loc = request_locale(request, query_lang=lang)
    tr = tr_for(loc)
    token, is_new = _csrf_token(request)
    formatted_lock = _parse_locked_until(locked_until, tr)
    vm = LoginVM(error_code=error, locked_until=formatted_lock, require_totp=bool(totp), csrf_token=token)
    error_key = _LOGIN_ERROR_KEYS.get(error, "auth.error.invalid_credentials") if error else None
    resp = templates.TemplateResponse(
        request=request,
        name="login.html",
        context={
            "vm": vm,
            "error_key": error_key,
            "t": tr.t,
            "fmt": tr,
            "lang": loc,
            "csrf_token": token,
            "next_path": current_next_url(request),
            "login_action": "/web/demo/login",
            "next_url": "/web/demo/schedule",
            "use_api_login": False,
            "active_nav": "login",
            "hide_nav": True,
        },
    )
    if is_new:
        resp.set_cookie(_CSRF_COOKIE, token, httponly=True, samesite="lax")
    return apply_i18n_headers(resp, loc)


_DEMO_EMAIL = "parent@ogk.example"


@demo.post("/login", response_model=None)
async def demo_login_post(
    request: Request,
    lang: str | None = None,
    email: str = Form(..., max_length=254),
    password: str = Form(..., max_length=128),
    csrf_token: str = Form("", max_length=128),
) -> RedirectResponse | HTMLResponse:
    token = _verify_csrf(request, csrf_token)
    loc = request_locale(request, query_lang=lang)
    tr = tr_for(loc)
    if email.strip().lower() != _DEMO_EMAIL or not password:
        resp = templates.TemplateResponse(
            request=request,
            name="login.html",
            status_code=401,
            context={
                "vm": LoginVM(error_code="invalid_credentials", csrf_token=token),
                "error_key": "auth.error.invalid_credentials",
                "t": tr.t,
                "fmt": tr,
                "lang": loc,
                "csrf_token": token,
                "next_path": current_next_url(request),
                "login_action": "/web/demo/login",
                "next_url": "/web/demo/schedule",
                "use_api_login": False,
                "active_nav": "login",
                "hide_nav": True,
            },
        )
        return apply_i18n_headers(resp, loc)
    target = f"/web/demo/schedule?lang={loc}" if lang in SUPPORTED else "/web/demo/schedule"
    return RedirectResponse(url=target, status_code=303)


@demo.get("/schedule", response_class=HTMLResponse)
async def demo_schedule_get(request: Request, lang: str | None = None) -> HTMLResponse:
    loc = request_locale(request, query_lang=lang)
    tr = tr_for(loc)
    token, is_new = _csrf_token(request)
    vm = load_schedule()
    resp = templates.TemplateResponse(
        request=request,
        name="schedule.html",
        context={
            "vm": vm,
            "layout": _demo_layout(tr, vm.child_id),
            "grid": schedule_matrix(vm),
            "t": tr.t,
            "fmt": tr,
            "lang": loc,
            "csrf_token": token,
            "next_path": current_next_url(request),
            "urls": DEMO_URLS,
            "active_nav": "schedule",
        },
    )
    if is_new:
        resp.set_cookie(_CSRF_COOKIE, token, httponly=True, samesite="lax")
    return apply_i18n_headers(resp, loc)


@demo.post("/schedule", response_class=HTMLResponse)
async def demo_schedule_post(
    request: Request,
    lang: str | None = None,
    quota_weekday_min: int = Form(...),
    quota_weekend_min: int = Form(...),
    weekday_b64: str = Form(..., max_length=64),
    weekend_b64: str = Form(..., max_length=64),
    csrf_token: str = Form("", max_length=128),
) -> HTMLResponse:
    token = _verify_csrf(request, csrf_token)
    if not (0 <= quota_weekday_min <= 1440 and 0 <= quota_weekend_min <= 1440):
        raise HTTPException(status_code=422, detail="quota_out_of_range")
    try:
        Schedule.from_b64(weekday_b64)
        Schedule.from_b64(weekend_b64)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="invalid_schedule") from exc

    loc = request_locale(request, query_lang=lang)
    tr, base = tr_for(loc), load_schedule()
    budgets = _parse_budgets(await request.form(), base.category_budgets)
    vm = ScheduleVM(
        child_id=base.child_id,
        weekday_b64=weekday_b64,
        weekend_b64=weekend_b64,
        quota_weekday_min=quota_weekday_min,
        quota_weekend_min=quota_weekend_min,
        tz=base.tz,
        policy_version=base.policy_version + 1,
        category_budgets=budgets,
    )
    resp = templates.TemplateResponse(
        request=request,
        name="_schedule_grid.html",
        context={
            "vm": vm,
            "grid": schedule_matrix(vm),
            "urls": DEMO_URLS,
            "partial_toast": ToastVM(level="success", message_key="dash.schedule.saved"),
            "t": tr.t,
            "fmt": tr,
            "lang": loc,
            "csrf_token": token,
        },
    )
    return apply_i18n_headers(resp, loc)


@demo.get("/rules", response_class=HTMLResponse)
async def demo_rules_get(request: Request, lang: str | None = None) -> HTMLResponse:
    loc = request_locale(request, query_lang=lang)
    tr = tr_for(loc)
    token, is_new = _csrf_token(request)
    vm = load_rules()
    resp = templates.TemplateResponse(
        request=request,
        name="rules.html",
        context={
            "vm": vm,
            "layout": _demo_layout(tr, vm.child_id),
            "t": tr.t,
            "fmt": tr,
            "lang": loc,
            "csrf_token": token,
            "next_path": current_next_url(request),
            "use_api_rules": False,
            "urls": DEMO_URLS,
            "active_nav": "rules",
        },
    )
    if is_new:
        resp.set_cookie(_CSRF_COOKIE, token, httponly=True, samesite="lax")
    return apply_i18n_headers(resp, loc)


@demo.post("/rules", response_class=HTMLResponse)
async def demo_rules_post(
    request: Request,
    lang: str | None = None,
    csrf_token: str = Form("", max_length=128),
) -> HTMLResponse:
    token = _verify_csrf(request, csrf_token)
    loc = request_locale(request, query_lang=lang)
    tr = tr_for(loc)
    form = await request.form()
    catalog = getattr(request.app.state, "preset_catalog", None)
    vm = apply_demo_rule_action(load_rules(), form, nt6=catalog.nt6 if catalog is not None else None)
    resp = templates.TemplateResponse(
        request=request,
        name="_rules.html",
        context={
            "vm": vm,
            "urls": DEMO_URLS,
            "partial_toast": ToastVM(level="success", message_key="dash.rules.saved"),
            "t": tr.t,
            "fmt": tr,
            "lang": loc,
            "csrf_token": token,
            "use_api_rules": False,
        },
    )
    return apply_i18n_headers(resp, loc)


@demo.get("/today", response_class=HTMLResponse)
async def demo_today_get(request: Request, day: str | None = None, lang: str | None = None) -> HTMLResponse:
    loc = request_locale(request, query_lang=lang)
    tr = tr_for(loc)
    token, is_new = _csrf_token(request)
    vm = load_child_today()
    chosen, _, max_day = resolve_report_date(day, date.today())
    qlang = loc if lang in SUPPORTED else None
    resp = templates.TemplateResponse(
        request=request,
        name="child.html",
        context={
            "vm": vm,
            "display": present_today(vm, tr),
            "day_strip": build_day_strip(chosen, max_day, tr, query_lang=qlang),
            "lang_qs": f"?lang={qlang}" if qlang else "",
            "layout": _demo_layout(tr, vm.child_id),
            "t": tr.t,
            "fmt": tr,
            "lang": loc,
            "csrf_token": token,
            "next_path": current_next_url(request),
            "urls": DEMO_URLS,
            "active_nav": "today",
        },
    )
    if is_new:
        resp.set_cookie(_CSRF_COOKIE, token, httponly=True, samesite="lax")
    return apply_i18n_headers(resp, loc)


@demo.get("/report-week", response_class=HTMLResponse)
async def demo_report_week_get(
    request: Request,
    week: str | None = None,
    lang: str | None = None,
) -> HTMLResponse:
    loc = request_locale(request, query_lang=lang)
    tr = tr_for(loc)
    token, is_new = _csrf_token(request)
    today = load_child_today()
    max_day = date.today()
    start_sun, _ = resolve_week_start(week, max_day)
    week_vm = shift_week_to_start(load_week(), start_sun)
    qlang = loc if lang in SUPPORTED else None
    resp = templates.TemplateResponse(
        request=request,
        name="report_week.html",
        context={
            "vm": week_vm,
            "child_name": today.name,
            "display": present_week(week_vm, tr),
            "week_strip": build_week_strip(start_sun, max_day, tr, query_lang=qlang),
            "lang_qs": f"?lang={qlang}" if qlang else "",
            "layout": _demo_layout(tr, today.child_id),
            "t": tr.t,
            "fmt": tr,
            "lang": loc,
            "csrf_token": token,
            "next_path": current_next_url(request),
            "urls": DEMO_URLS,
            "active_nav": "today",
        },
    )
    if is_new:
        resp.set_cookie(_CSRF_COOKIE, token, httponly=True, samesite="lax")
    return apply_i18n_headers(resp, loc)


@demo.post("/requests/{request_id}", response_class=HTMLResponse)
async def demo_request_decide(
    request: Request,
    request_id: str,
    decision: str = Form(..., max_length=16),
    csrf_token: str = Form("", max_length=128),
    lang: str | None = None,
) -> HTMLResponse:
    token = _verify_csrf(request, csrf_token)
    if decision not in ("approve", "reject"):
        raise HTTPException(status_code=422, detail="invalid_decision")
    loc = request_locale(request, query_lang=lang)
    tr = tr_for(loc)
    qlang = loc if lang in SUPPORTED else None
    base = load_child_today()
    remaining = [r for r in base.pending_requests if r.id != request_id]
    updated = ChildTodayVM(
        child_id=base.child_id,
        name=base.name,
        used_sec=base.used_sec,
        quota_sec=base.quota_sec,
        top_apps=base.top_apps,
        top_domains=base.top_domains,
        blocked_count=base.blocked_count,
        pending_requests=remaining,
        devices=base.devices,
    )
    toast_key = "dash.reports.req_approved_toast" if decision == "approve" else "dash.reports.req_rejected_toast"
    toast_level: Literal["success", "error"] = "success" if decision == "approve" else "error"
    resp = templates.TemplateResponse(
        request=request,
        name="_requests.html",
        context={
            "display": present_today(updated, tr),
            "urls": DEMO_URLS,
            "partial_toast": ToastVM(level=toast_level, message_key=toast_key),
            "lang_qs": f"?lang={qlang}" if qlang else "",
            "t": tr.t,
            "fmt": tr,
            "lang": loc,
            "csrf_token": token,
        },
    )
    return apply_i18n_headers(resp, loc)
