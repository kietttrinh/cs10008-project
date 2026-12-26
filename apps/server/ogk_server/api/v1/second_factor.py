"""Two-step verification routes (F5, spec T-099 §3.2).

``POST /auth/login/code`` is the second step of a login. It has no session yet, so it is protected
like ``/auth/login``: the login bucket (10/min/IP, shared), ``Origin`` and the page's pre-session
token (purpose ``login-code``), all before the body is read; then the ``__Host-ogk_mfa`` cookie.

The four ``/auth/totp/*`` routes are ordinary parent routes (session, CSRF, both buckets) that ask for
the password again. Inside a session a wrong password or code is 403: 401 means "logged out" to the
dashboard. The secret and the recovery codes are in one answer each, ``no-store``, never again.

Logs carry outcome codes only: never a code, a secret or a cookie.

Owner: SV-Server · Task: T-099
"""

from __future__ import annotations

from typing import Annotated

import structlog
from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import JSONResponse
from pydantic import AfterValidator, BaseModel, ConfigDict, Field

from ogk_server.api.client_ip import client_ip
from ogk_server.api.limits import limited_before_the_body, parent_ip_rate_limit
from ogk_server.api.v1.auth import NO_STORE, PASSWORD_MAX, check_login_form, logged_in
from ogk_server.application.login import SessionContext
from ogk_server.application.login_code import ConfirmLoginCode
from ogk_server.application.ports import UnitOfWork, parent_display_name
from ogk_server.application.recovery_codes import normalise_code
from ogk_server.application.second_factor import SecondFactor
from ogk_server.application.totp_settings import (
    ConfirmPassword,
    DisableTotp,
    EnableTotp,
    RenewRecoveryCodes,
    StartTotpSetup,
)
from ogk_server.auth.deps import current_session
from ogk_server.auth.presession import LOGIN_CODE
from ogk_server.auth.sessions import MFA_COOKIE, SessionIdService, clear_mfa_cookie
from ogk_server.auth.totp import qr_svg_path
from ogk_server.infra.uow import get_uow

log = structlog.get_logger(__name__)
CODE_FIELD_MAX = 64  # a recovery code is 19 characters as shown; room for spaces, then 422


async def _code_guard(request: Request) -> None:
    await check_login_form(request, LOGIN_CODE)


code_router = APIRouter(route_class=limited_before_the_body(_code_guard))
router = APIRouter(route_class=limited_before_the_body(parent_ip_rate_limit))


def _code_shape(value: str) -> str:
    code = normalise_code(value)
    if code is None:
        raise ValueError("neither a TOTP code nor a recovery code")
    return code


Code = Annotated[str, Field(min_length=6, max_length=CODE_FIELD_MAX), AfterValidator(_code_shape)]
Password = Annotated[str, Field(min_length=1, max_length=PASSWORD_MAX)]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class CodeRequest(_Strict):
    code: Code


class PasswordRequest(_Strict):
    password: Password


class PasswordAndCodeRequest(_Strict):
    password: Password
    code: Code


class SetupResponse(BaseModel):
    secret: str  # base32, for manual entry
    otpauth_uri: str  # what the QR code holds; on a phone, a link that opens the authenticator app
    qr_path: str  # the ``d`` of one <path> in a ``qr_size`` × ``qr_size`` viewBox
    qr_size: int


class RecoveryCodesResponse(BaseModel):
    recovery_codes: list[str]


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


def get_confirm_password(request: Request, uow: UnitOfWork = Depends(get_uow)) -> ConfirmPassword:  # noqa: B008
    return ConfirmPassword(uow, request.app.state.passwords, request.app.state.clock)


@router.post("/auth/totp/setup", response_model=SetupResponse)
async def totp_setup(
    request: Request,
    response: Response,
    body: PasswordRequest,
    context: SessionContext = Depends(current_session),  # noqa: B008
    confirm: ConfirmPassword = Depends(get_confirm_password),  # noqa: B008
) -> SetupResponse:
    """A new secret to scan; TOTP stays off until ``/auth/totp/enable``. 403, 409, 423."""
    state = request.app.state
    secret = await StartTotpSetup(confirm, state.totp, state.totp_setups)(context, body.password)
    uri = state.totp.uri(secret, parent_display_name(state.field_cipher, context.parent))
    path, size = qr_svg_path(uri)
    response.headers.update(NO_STORE)
    return SetupResponse(secret=secret, otpauth_uri=uri, qr_path=path, qr_size=size)


@router.post("/auth/totp/enable", response_model=RecoveryCodesResponse)
async def totp_enable(
    request: Request,
    response: Response,
    body: CodeRequest,
    context: SessionContext = Depends(current_session),  # noqa: B008
    uow: UnitOfWork = Depends(get_uow),  # noqa: B008
) -> RecoveryCodesResponse:
    """TOTP on; the ten recovery codes, shown once. 403 ``mfa_code_invalid``, 409."""
    s = request.app.state
    use_case = EnableTotp(uow, s.totp, s.totp_setups, s.field_cipher, s.clock)
    codes = await use_case(context, body.code, await client_ip(request))
    response.headers.update(NO_STORE)
    log.info("totp_enabled", parent_id=str(context.parent.id))
    return RecoveryCodesResponse(recovery_codes=codes)


@router.post("/auth/totp/disable", status_code=204)
async def totp_disable(
    request: Request,
    body: PasswordAndCodeRequest,
    context: SessionContext = Depends(current_session),  # noqa: B008
    confirm: ConfirmPassword = Depends(get_confirm_password),  # noqa: B008
    second_factor: SecondFactor = Depends(get_second_factor),  # noqa: B008
    uow: UnitOfWork = Depends(get_uow),  # noqa: B008
) -> Response:
    """204: TOTP off, recovery codes gone, other sessions ended. 403, 409, 423."""
    await DisableTotp(uow, confirm, second_factor)(context, body.password, body.code, await client_ip(request))
    log.info("totp_disabled", parent_id=str(context.parent.id))
    return Response(status_code=204, headers=NO_STORE)


@router.post("/auth/totp/recovery-codes", response_model=RecoveryCodesResponse)
async def renew_recovery_codes(
    request: Request,
    response: Response,
    body: PasswordAndCodeRequest,
    context: SessionContext = Depends(current_session),  # noqa: B008
    confirm: ConfirmPassword = Depends(get_confirm_password),  # noqa: B008
    second_factor: SecondFactor = Depends(get_second_factor),  # noqa: B008
    uow: UnitOfWork = Depends(get_uow),  # noqa: B008
) -> RecoveryCodesResponse:
    """Ten new codes; every old one stops working. 403, 409, 423."""
    use_case = RenewRecoveryCodes(uow, confirm, second_factor)
    codes = await use_case(context, body.password, body.code, await client_ip(request))
    response.headers.update(NO_STORE)
    return RecoveryCodesResponse(recovery_codes=codes)
