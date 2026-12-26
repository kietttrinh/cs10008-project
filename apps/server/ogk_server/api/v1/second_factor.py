"""Two-step verification routes (F5, spec T-099 §3.2).

``POST /auth/login/code`` is the second step of a login. It has no session yet, so it is protected
like ``/auth/login``: the login bucket (10/min/IP, shared), ``Origin`` and the page's pre-session
token (purpose ``login-code``), all before the body is read; then the ``__Host-ogk_mfa`` cookie.

Logs carry outcome codes only: never a code, a secret or a cookie.

Owner: SV-Server · Task: T-099
"""

from __future__ import annotations

from typing import Annotated

import structlog
from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from pydantic import AfterValidator, BaseModel, ConfigDict, Field

from ogk_server.api.limits import limited_before_the_body
from ogk_server.api.v1.auth import check_login_form, logged_in
from ogk_server.application.login_code import ConfirmLoginCode
from ogk_server.application.ports import UnitOfWork
from ogk_server.application.recovery_codes import normalise_code
from ogk_server.application.second_factor import SecondFactor
from ogk_server.auth.presession import LOGIN_CODE
from ogk_server.auth.sessions import MFA_COOKIE, SessionIdService, clear_mfa_cookie
from ogk_server.infra.uow import get_uow

log = structlog.get_logger(__name__)
CODE_FIELD_MAX = 64  # a recovery code is 19 characters as shown; room for spaces, then 422


async def _code_guard(request: Request) -> None:
    await check_login_form(request, LOGIN_CODE)


code_router = APIRouter(route_class=limited_before_the_body(_code_guard))


def _code_shape(value: str) -> str:
    code = normalise_code(value)
    if code is None:
        raise ValueError("neither a TOTP code nor a recovery code")
    return code


Code = Annotated[str, Field(min_length=6, max_length=CODE_FIELD_MAX), AfterValidator(_code_shape)]


class CodeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    code: Code


def get_second_factor(request: Request) -> SecondFactor:
    s = request.app.state
    return SecondFactor(s.totp, s.field_cipher, s.clock)


def get_confirm_login_code(
    request: Request,
    uow: UnitOfWork = Depends(get_uow),  # noqa: B008
    second_factor: SecondFactor = Depends(get_second_factor),  # noqa: B008
) -> ConfirmLoginCode:
    return ConfirmLoginCode(uow, second_factor, SessionIdService(), request.app.state.clock)


@code_router.post("/auth/login/code")
async def login_code(
    request: Request,
    body: CodeRequest,
    use_case: ConfirmLoginCode = Depends(get_confirm_login_code),  # noqa: B008
) -> JSONResponse:
    """200 ``{}`` + the session cookie; 401 ``mfa_code_invalid`` / ``mfa_session_expired``; 403; 422; 423; 429."""
    result = await use_case(request.cookies.get(MFA_COOKIE), body.code)
    response = logged_in(result)
    response.headers.append("set-cookie", clear_mfa_cookie())
    return response
