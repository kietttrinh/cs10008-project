"""Dashboard routes. Owner: SV-Server (logic) · Template: SV-UI (Task: T-025).

The /web/demo/* routes only use fixtures so SV-UI can build and test the UI before real use cases
are wired (T-041 / T-020).

``GET /login`` (T-050 / T-025) issues the login form's pre-session CSRF token (purpose ``login``),
sets the ``__Host-ogk_pre`` cookie it is bound to, and renders ``login.html`` with ``LoginVM`` and
``Cache-Control: no-store``.

T-085 pages (``/register``, ``/complete-signup``; ``/forgot-password`` and ``/reset-password``):
each issues the pre-session token of its form and renders ``AnonymousFormVM``. The templates are
SV-UI's (T-096); until a template exists its page answers 404 (spec T-085 §0 D1). A link page
gets ``Referrer-Policy: no-referrer`` too: its token travels in the URL fragment.

Page language (``page_locale``, review #145): ``?lang=`` > the ``ogk_lang`` cookie > the browser's
``Accept-Language`` > ``vi``, for ``/login`` and the four T-085 pages alike, so a page speaks the
language its mail does (the mail follows ``Accept-Language`` unless the form sends ``locale``).
"""

from __future__ import annotations

import hmac
import secrets
from dataclasses import asdict
from datetime import datetime, timedelta
from pathlib import Path

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.datastructures import FormData
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from jinja2 import TemplateNotFound
from ogk_core.domain.schedule import Schedule
from ogk_core.i18n.translator import Translator, negotiate

from ogk_server.application.password_reset import RESET_TTL
from ogk_server.application.signup import SIGNUP_TTL
from ogk_server.auth.presession import (
    LOGIN,
    RESET_CONFIRM,
    RESET_REQUEST,
    SIGNUP_CONFIRM,
    SIGNUP_REQUEST,
    PreSessionCsrf,
)
from ogk_server.web.viewmodels import (
    AnonymousFormVM,
    ChildSummaryVM,
    LayoutVM,
    LoginVM,
    ScheduleVM,
    ToastVM,
    load_child_today,
    load_schedule,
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
}

router = APIRouter(prefix="/web")
pages = APIRouter()


def _translator(lang: str | None) -> Translator:
    return Translator(locale="en" if lang == "en" else "vi")


def page_locale(request: Request) -> str:
    """``?lang=`` > ``ogk_lang`` cookie > ``Accept-Language`` > ``vi``; each choice is checked on its own,
    so an unsupported ``?lang=fr`` falls through to the cookie (review #145 round 2)."""
    for choice in (request.query_params.get("lang"), request.cookies.get("ogk_lang")):
        if choice and negotiate(None, choice) == choice.split("-")[0].lower():
            return negotiate(None, choice)
    return negotiate(request.headers.get("accept-language"))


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
    loc = "en" if tr.locale == "en" else "vi"
    return LayoutVM(children=[child], active_child_id=active_child_id, locale=loc)


def _schedule_matrix(vm: ScheduleVM) -> list[list[bool]]:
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


@pages.get("/login", response_class=HTMLResponse)
async def login_page(request: Request, lang: str | None = None) -> HTMLResponse:
    """Render login.html with a fresh pre-session CSRF token and its cookie (never cached)."""
    tr = _translator(page_locale(request))  # ``lang`` is read there, with the cookie and Accept-Language
    presession: PreSessionCsrf = request.app.state.presession
    cookie, token = presession.issue(LOGIN)
    state = request.app.state
    vm = LoginVM(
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
            "lang": tr.locale,
            "csrf_token": token,
            "login_action": "/api/v1/auth/login",
            "next_url": f"/web/demo/schedule?lang={tr.locale}",
            "use_api_login": True,
            "active_nav": "login",
            "hide_nav": True,
        },
        headers={"Cache-Control": "no-store"},
    )
    response.headers.append("set-cookie", PreSessionCsrf.cookie(cookie))
    return response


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
    tr = _translator(page_locale(request))
    presession: PreSessionCsrf = request.app.state.presession
    cookie, token = presession.issue(purpose)
    response = templates.TemplateResponse(
        request=request,
        name=template,
        context={
            "vm": AnonymousFormVM(csrf_token=token, link_minutes=link_minutes),
            "t": tr.t,
            "fmt": tr,
            "lang": tr.locale,
            "csrf_token": token,
            "hide_nav": True,
        },
        headers=_LINK_PAGE if link_page else _NO_STORE,
    )
    response.headers.append("set-cookie", PreSessionCsrf.cookie(cookie))
    return response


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


@router.get("/demo/child-today")
async def demo_child_today() -> JSONResponse:
    # TODO(T-072): return TemplateResponse("child.html", {"vm": vm, "t": tr.t, "fmt": tr, "lang": loc})
    return JSONResponse(asdict(load_child_today()))


@router.get("/demo/login", response_class=HTMLResponse)
async def demo_login(
    request: Request,
    lang: str = "vi",
    error: str | None = None,
    totp: int = 0,
    locked_until: str | None = None,
) -> HTMLResponse:
    tr = _translator(lang)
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
            "lang": tr.locale,
            "csrf_token": token,
            "login_action": f"/web/demo/login?lang={tr.locale}",
            "next_url": f"/web/demo/schedule?lang={tr.locale}",
            "use_api_login": False,
            "active_nav": "login",
            "hide_nav": True,
        },
    )
    if is_new:
        resp.set_cookie(_CSRF_COOKIE, token, httponly=True, samesite="lax")
    return resp


_DEMO_EMAIL = "parent@ogk.example"


@router.post("/demo/login", response_model=None)
async def demo_login_post(
    request: Request,
    lang: str = "vi",
    email: str = Form(..., max_length=254),
    password: str = Form(..., max_length=128),
    csrf_token: str = Form("", max_length=128),
) -> RedirectResponse | HTMLResponse:
    token = _verify_csrf(request, csrf_token)
    tr = _translator(lang)
    if email.strip().lower() != _DEMO_EMAIL or not password:
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            status_code=401,
            context={
                "vm": LoginVM(error_code="invalid_credentials", csrf_token=token),
                "error_key": "auth.error.invalid_credentials",
                "t": tr.t,
                "fmt": tr,
                "lang": tr.locale,
                "csrf_token": token,
                "login_action": f"/web/demo/login?lang={tr.locale}",
                "next_url": f"/web/demo/schedule?lang={tr.locale}",
                "use_api_login": False,
                "active_nav": "login",
                "hide_nav": True,
            },
        )
    return RedirectResponse(url=f"/web/demo/schedule?lang={tr.locale}", status_code=303)


@router.get("/demo/schedule", response_class=HTMLResponse)
async def demo_schedule_get(request: Request, lang: str = "vi") -> HTMLResponse:
    tr = _translator(lang)
    token, is_new = _csrf_token(request)
    vm = load_schedule()
    resp = templates.TemplateResponse(
        request=request,
        name="schedule.html",
        context={
            "vm": vm,
            "layout": _demo_layout(tr, vm.child_id),
            "grid": _schedule_matrix(vm),
            "t": tr.t,
            "fmt": tr,
            "lang": tr.locale,
            "csrf_token": token,
            "active_nav": "schedule",
        },
    )
    if is_new:
        resp.set_cookie(_CSRF_COOKIE, token, httponly=True, samesite="lax")
    return resp


@router.post("/demo/schedule", response_class=HTMLResponse)
async def demo_schedule_post(
    request: Request,
    lang: str = "vi",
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

    tr, base = _translator(lang), load_schedule()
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
    return templates.TemplateResponse(
        request=request,
        name="_schedule_grid.html",
        context={
            "vm": vm,
            "grid": _schedule_matrix(vm),
            "partial_toast": ToastVM(level="success", message_key="dash.schedule.saved"),
            "t": tr.t,
            "fmt": tr,
            "lang": tr.locale,
            "csrf_token": token,
        },
    )
