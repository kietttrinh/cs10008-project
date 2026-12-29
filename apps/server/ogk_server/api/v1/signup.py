"""Parent signup routes: ask for a link by email, then confirm with it (F5, spec T-085 §3.2–§3.8).

Both are anonymous forms. Before the body is read, in this order (§3.3): the registration switch
(closed, or no SMTP → 404), the route's own per-IP bucket, then ``Origin`` and the pre-session token
of the form's purpose. The request handler then checks the honeypot and the 2-second time trap and
**queues one job**: it calls no repository, so a new email, an email that has an account and a
trapped request all get the same 202 after the same work. The confirm runs ``ConfirmSignup`` and
answers 201 with a new session cookie. Logs carry outcome codes only.

Owner: SV-Server · Task: T-085, T-123
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Annotated, Literal

import structlog
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from ogk_core.i18n.translator import negotiate
from pydantic import AfterValidator, BaseModel, ConfigDict, Field

from ogk_server.api.limits import limited_before_the_body, rate_limit, refuse_when_busy
from ogk_server.api.v1.auth import NEW_PASSWORD_FIELD_MAX, NO_STORE, email_shape
from ogk_server.application.emails import EMAIL_MAX_BYTES
from ogk_server.application.password_rules import check_password_length
from ogk_server.application.signup import ConfirmSignup, RequestSignup
from ogk_server.auth.form_traps import MailFormTraps
from ogk_server.auth.presession import PRE_COOKIE, SIGNUP_CONFIRM, SIGNUP_REQUEST, PreSessionCsrf
from ogk_server.auth.sessions import (
    CsrfFailed,
    SessionIdService,
    expire_old_session_cookie,
    origin_matches,
    session_cookie,
)
from ogk_server.infra.uow import SqlUnitOfWork

log = structlog.get_logger(__name__)
TOKEN_MAX = 256  # longer is 422 like any oversized field; shorter but malformed is the generic 400
HONEYPOT_MAX = 256  # not 0: a bot must not learn from a 422 that the field is a trap
NAME_MAX = 4 * 32  # input bound only: NFD may spend 3 code points on one Vietnamese letter; 32 after NFC (§3.6)

Guard = Callable[[Request], Awaitable[None]]


def anonymous_form_guard(purpose: str, limiter: str, enabled: str, *, hashes: bool = False) -> Guard:
    """Switch → per-IP bucket → ``Origin`` and pre-session token → (``hashes``) the Argon2 queue (D6).

    Stores the token's age for the traps.
    """

    async def guard(request: Request) -> None:
        state = request.app.state
        if not getattr(state, enabled):
            raise HTTPException(status_code=404, detail="not_found")
        await rate_limit(request, getattr(state, limiter))
        same_origin = origin_matches(request.headers.get("origin"), request.headers.get("referer"), state.public_origin)
        presession: PreSessionCsrf = state.presession
        age = presession.verify(purpose, request.cookies.get(PRE_COOKIE), request.headers.get("x-csrf-token"))
        if not same_origin or age is None:
            raise CsrfFailed
        if hashes:
            refuse_when_busy(request)
        request.state.form_age = age

    return guard


request_router = APIRouter(
    route_class=limited_before_the_body(
        anonymous_form_guard(SIGNUP_REQUEST, "signup_request_limiter", "registration_open")
    )
)
confirm_router = APIRouter(
    route_class=limited_before_the_body(
        anonymous_form_guard(SIGNUP_CONFIRM, "signup_confirm_limiter", "registration_open", hashes=True)
    )
)


def _accepted(value: bool) -> bool:
    """Only ``true``. Not ``Literal[True]``: that also takes the number 1."""
    if not value:
        raise ValueError("consent required")
    return value


class SignupRequestIn(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    email: Annotated[str, Field(min_length=3, max_length=EMAIL_MAX_BYTES), AfterValidator(email_shape)]
    consent_accepted: Annotated[bool, AfterValidator(_accepted)]  # Terms of Use and Privacy Terms (T-123)
    locale: Literal["vi", "en"] | None = None
    homepage: str = Field(default="", max_length=HONEYPOT_MAX)


class SignupConfirmIn(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    token: str = Field(max_length=TOKEN_MAX)  # shape checked by the use case: same 400 as unknown
    password: str = Field(max_length=NEW_PASSWORD_FIELD_MAX)  # never stripped; length and rules → 422 codes
    account_name: str = Field(min_length=1, max_length=NAME_MAX)


def _request_signup(request: Request) -> RequestSignup:
    s = request.app.state
    return RequestSignup(
        SqlUnitOfWork(s.db.sessions, s.clock),
        SqlUnitOfWork(s.db.read_sessions, s.clock, read_only=True),
        s.email_hasher,
        s.field_cipher,
        s.mail_outbox,
        s.mail_texts,
        s.signup_quota,
        s.clock,
        s.public_origin,
    )


@request_router.post("/auth/register", status_code=202)
async def register(body: SignupRequestIn, request: Request) -> JSONResponse:
    """Always 202 ``signup_requested`` (unless 403/404/422/429); the lookup and the mail run later."""
    traps: MailFormTraps = request.app.state.form_traps
    if not traps.tripped(honeypot=body.homepage, age=request.state.form_age):
        locale = body.locale or negotiate(request.headers.get("accept-language"))
        job = _request_signup(request)
        email = body.email
        request.app.state.mail_jobs.submit(lambda: job(email, locale))
    return JSONResponse({"status": "signup_requested"}, status_code=202, headers=NO_STORE)


@confirm_router.post("/auth/register/confirm", status_code=201)
async def confirm_signup(body: SignupConfirmIn, request: Request) -> JSONResponse:
    """201 + a new session cookie; 400 ``signup_link_invalid``; 422 with a rule code; 403; 404; 429."""
    check_password_length(body.password)  # before the token, like every other length error (§3.3 step 4)
    s = request.app.state
    use_case = ConfirmSignup(
        SqlUnitOfWork(s.db.sessions, s.clock),
        SqlUnitOfWork(s.db.read_sessions, s.clock, read_only=True),
        s.field_cipher,
        s.passwords,
        SessionIdService(),
        s.unknown_accounts,
        s.clock,
    )
    result = await use_case(body.token, body.password, body.account_name)
    response = JSONResponse({}, status_code=201, headers=NO_STORE)
    response.headers.append("set-cookie", session_cookie(result.sid))
    response.headers.append("set-cookie", PreSessionCsrf.clear_cookie())  # the form is spent
    response.headers.append("set-cookie", expire_old_session_cookie())
    log.info("parent_registered")
    return response
