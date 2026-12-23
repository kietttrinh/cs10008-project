"""Password reset routes: ask for a link by email, then set a new password with it (F5, spec T-085 §3.12).

Both are anonymous forms guarded like the signup ones (``anonymous_form_guard``): no SMTP → 404,
the route's own per-IP bucket before the body (request 5/min, confirm 10/min), then ``Origin`` and
the pre-session token of the form's purpose. The request handler checks the honeypot and the time
trap and **queues one job**, so a known and an unknown email take the same path and get the same
202. The confirm runs ``ConfirmPasswordReset`` and answers 200; the page then goes to the login
page (the parent logs in with the new password). Logs carry outcome codes only.

Owner: SV-Server · Task: T-085
"""

from __future__ import annotations

from typing import Annotated

import structlog
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import AfterValidator, BaseModel, ConfigDict, Field

from ogk_server.api.client_ip import client_ip
from ogk_server.api.limits import limited_before_the_body
from ogk_server.api.v1.auth import NEW_PASSWORD_FIELD_MAX, NO_STORE, email_shape
from ogk_server.api.v1.signup import HONEYPOT_MAX, TOKEN_MAX, anonymous_form_guard
from ogk_server.application.emails import EMAIL_MAX_BYTES
from ogk_server.application.password_reset import ConfirmPasswordReset, RequestPasswordReset
from ogk_server.application.password_rules import check_password_length
from ogk_server.auth.form_traps import MailFormTraps
from ogk_server.auth.presession import RESET_CONFIRM, RESET_REQUEST, PreSessionCsrf
from ogk_server.infra.uow import SqlUnitOfWork

log = structlog.get_logger(__name__)

request_router = APIRouter(
    route_class=limited_before_the_body(anonymous_form_guard(RESET_REQUEST, "reset_request_limiter", "mail_enabled"))
)
confirm_router = APIRouter(
    route_class=limited_before_the_body(
        anonymous_form_guard(RESET_CONFIRM, "reset_confirm_limiter", "mail_enabled", hashes=True)
    )
)


class ResetRequestIn(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    email: Annotated[str, Field(min_length=3, max_length=EMAIL_MAX_BYTES), AfterValidator(email_shape)]
    homepage: str = Field(default="", max_length=HONEYPOT_MAX)


class ResetConfirmIn(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    token: str = Field(max_length=TOKEN_MAX)  # shape checked by the use case: same 400 as unknown
    new_password: str = Field(max_length=NEW_PASSWORD_FIELD_MAX)  # never stripped; length and rules → 422 codes


def _request_reset(request: Request) -> RequestPasswordReset:
    s = request.app.state
    return RequestPasswordReset(
        SqlUnitOfWork(s.db.sessions, s.clock),
        SqlUnitOfWork(s.db.read_sessions, s.clock, read_only=True),
        s.email_hasher,
        s.field_cipher,
        s.mail_outbox,
        s.mail_texts,
        s.reset_quota,
        s.clock,
        s.public_origin,
    )


@request_router.post("/auth/password-reset/request", status_code=202)
async def request_reset(body: ResetRequestIn, request: Request) -> JSONResponse:
    """Always 202 ``reset_requested`` (unless 403/404/422/429); the lookup and the mail run later."""
    traps: MailFormTraps = request.app.state.form_traps
    if not traps.tripped(honeypot=body.homepage, age=request.state.form_age):
        job = _request_reset(request)
        email = body.email
        request.app.state.mail_jobs.submit(lambda: job(email))
    return JSONResponse({"status": "reset_requested"}, status_code=202, headers=NO_STORE)


@confirm_router.post("/auth/password-reset/confirm")
async def confirm_reset(body: ResetConfirmIn, request: Request) -> JSONResponse:
    """200 → the login page; 400 ``reset_link_invalid``; 422 with a rule code; 403; 404; 429."""
    check_password_length(body.new_password)  # before the token, like every other length error (§3.14 step 4)
    s = request.app.state
    use_case = ConfirmPasswordReset(
        SqlUnitOfWork(s.db.sessions, s.clock),
        SqlUnitOfWork(s.db.read_sessions, s.clock, read_only=True),
        s.field_cipher,
        s.passwords,
        s.mail_outbox,
        s.mail_texts,
        s.clock,
    )
    await use_case(body.token, body.new_password, await client_ip(request))
    response = JSONResponse({"status": "password_changed", "next": "/login"}, headers=NO_STORE)
    response.headers.append("set-cookie", PreSessionCsrf.clear_cookie())  # the form is spent
    log.info("parent_password_reset")
    return response
