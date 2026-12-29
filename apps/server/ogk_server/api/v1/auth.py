"""Parent login, session and logout routes (F5, spec T-050 §2, §3 "HTTP layer").

``POST /auth/login`` has no session yet, so its CSRF protection is the pre-session token of the
login page (purpose ``login``, ``__Host-ogk_pre``) plus the ``Origin`` check (login CSRF, T-050
D11). Both run **before the body is read**, right after the login bucket (10/min/IP, 04 §5.2), so a
refused request never pays for JSON parsing or Argon2. ``/auth/session`` and ``/auth/logout`` are
ordinary parent routes: the parent-API bucket per IP, then ``current_session`` (cookie, per-session
bucket, CSRF on ``POST``). Login is not audited (D6); logs carry outcome codes only, never the
email, the password or a cookie.

Owner: SV-Server · Task: T-050, T-099
"""

from __future__ import annotations

from typing import Annotated

import structlog
from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import JSONResponse
from pydantic import AfterValidator, BaseModel, ConfigDict, Field

from ogk_server.api.limits import (
    limited_before_the_body,
    login_rate_limit,
    parent_ip_rate_limit,
    refuse_when_busy,
)
from ogk_server.application.emails import EMAIL_MAX_BYTES, is_valid_email, normalise_email
from ogk_server.application.login import LoggedIn, Logout, MfaRequired, PasswordLogin, SessionContext
from ogk_server.application.ports import FieldCipher, UnitOfWork, parent_display_name
from ogk_server.auth.deps import current_session
from ogk_server.auth.presession import LOGIN, PRE_COOKIE, PreSessionCsrf
from ogk_server.auth.sessions import (
    SESSION_COOKIE,
    CsrfFailed,
    SessionIdService,
    clear_session_cookie,
    expire_old_session_cookie,
    mfa_cookie,
    origin_matches,
    session_cookie,
)
from ogk_server.infra.uow import get_read_uow, get_uow

log = structlog.get_logger(__name__)
PASSWORD_MAX = 128  # Argon2 hashes any length; the cap bounds the work and the body (spec T-050 §3)
# A new password field (signup and reset confirms) only bounds the body: 10–128 characters is a rule
# (422 ``password_length``), checked before the token, not a Pydantic limit (``invalid_request``).
NEW_PASSWORD_FIELD_MAX = 1024
NO_STORE = {"Cache-Control": "no-store"}  # a response that sets or reveals a credential is never cached


async def check_login_form(request: Request, purpose: str) -> None:
    """Before the body: the login bucket, then ``Origin`` and the page's pre-session token of ``purpose``."""
    await login_rate_limit(request)
    state = request.app.state
    same_origin = origin_matches(request.headers.get("origin"), request.headers.get("referer"), state.public_origin)
    presession: PreSessionCsrf = state.presession
    age = presession.verify(purpose, request.cookies.get(PRE_COOKIE), request.headers.get("x-csrf-token"))
    if not same_origin or age is None:
        raise CsrfFailed


async def login_guard(request: Request) -> None:
    await check_login_form(request, LOGIN)
    refuse_when_busy(request)


login_router = APIRouter(route_class=limited_before_the_body(login_guard))
router = APIRouter(route_class=limited_before_the_body(parent_ip_rate_limit))


def email_shape(value: str) -> str:
    """The T-085 §3.5 shape check on the normalised form; the use case normalises again to hash it."""
    if not is_valid_email(normalise_email(value)):
        raise ValueError("invalid email")
    return value


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    email: Annotated[str, Field(min_length=3, max_length=EMAIL_MAX_BYTES), AfterValidator(email_shape)]
    password: Annotated[str, Field(min_length=1, max_length=PASSWORD_MAX)]


class SessionResponse(BaseModel):
    account_name: str
    locale: str
    csrf_token: str  # the dashboard sends it back as X-CSRF-Token on every write


def get_password_login(
    request: Request,
    uow: UnitOfWork = Depends(get_uow),  # noqa: B008
    reader: UnitOfWork = Depends(get_read_uow),  # noqa: B008
) -> PasswordLogin:
    s = request.app.state
    return PasswordLogin(uow, reader, s.passwords, s.email_hasher, SessionIdService(), s.unknown_accounts, s.clock)


def get_logout(uow: UnitOfWork = Depends(get_uow)) -> Logout:  # noqa: B008
    return Logout(uow, SessionIdService())


@login_router.post("/auth/login")
async def login(body: LoginRequest, use_case: PasswordLogin = Depends(get_password_login)) -> JSONResponse:  # noqa: B008
    """200 ``{}`` + the session cookie; 401 ``invalid_credentials``; 423 ``account_locked``; 403; 422; 429.

    With TOTP on: 200 ``{"mfa_required": true}`` + the 5-minute pending cookie, no session (T-099).
    """
    result = await use_case(body.email, body.password)
    if isinstance(result, MfaRequired):
        pending = JSONResponse({"mfa_required": True}, headers=NO_STORE)
        pending.headers.append("set-cookie", mfa_cookie(result.ticket))
        return pending
    return logged_in(result)


def logged_in(result: LoggedIn) -> JSONResponse:
    """200 ``{}`` with the new session cookie; the login forms' cookies are spent."""
    response = JSONResponse({}, headers=NO_STORE)
    response.headers.append("set-cookie", session_cookie(result.sid))
    response.headers.append("set-cookie", PreSessionCsrf.clear_cookie())  # the login form is spent
    response.headers.append("set-cookie", expire_old_session_cookie())
    log.info("parent_logged_in")
    return response


@router.get("/auth/session", response_model=SessionResponse)
async def session_info(
    request: Request,
    response: Response,
    context: SessionContext = Depends(current_session),  # noqa: B008
) -> SessionResponse:
    """The logged-in parent's display name, locale and CSRF token; 401 ``not_authenticated``."""
    cipher: FieldCipher = request.app.state.field_cipher
    response.headers.update(NO_STORE)
    return SessionResponse(
        account_name=parent_display_name(cipher, context.parent),
        locale=context.parent.locale,
        csrf_token=context.session.csrf_secret,
    )


@router.post("/auth/logout", status_code=204)
async def logout(
    request: Request,
    _context: SessionContext = Depends(current_session),  # noqa: B008  (session + CSRF first)
    use_case: Logout = Depends(get_logout),  # noqa: B008
) -> Response:
    """204: the session row is deleted server-side and the cookie cleared."""
    await use_case(request.cookies[SESSION_COOKIE])
    response = Response(status_code=204, headers={"set-cookie": clear_session_cookie(), **NO_STORE})
    response.headers.append("set-cookie", expire_old_session_cookie())
    return response
