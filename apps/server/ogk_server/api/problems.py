"""RFC 9457 Problem Details for every API error (02 §6): ``application/problem+json``.

Body: ``{"type": "about:blank", "title": <HTTP reason>, "status": <int>, "code": <stable code>}``.
Clients (the agent, the tray's translations) switch on ``code`` and never parse ``title``.
Validation errors list *where* the input is wrong (``loc``, ``type``, ``msg``) but never echo the
input itself: it may be a pairing code or a token.

Owner: SV-Server · Task: T-011, T-012, T-020, T-032, T-040, T-041, T-050, T-051, T-085, T-099, T-110
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from http import HTTPStatus
from typing import Any

import structlog
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from ogk_core.protocol.display_name import DisplayNameError
from starlette.exceptions import HTTPException as StarletteHTTPException

from ogk_server.api.body import BodyRejected
from ogk_server.application.child_notices import ChildNotBound
from ogk_server.application.children import BirthYearOutOfRange, ChildConsentRequired, ChildLimitReached
from ogk_server.application.enroll import (
    ConsentOutdated,
    EnrollCodeExpired,
    EnrollCodeNotFound,
    EnrollCodeUsed,
    EnrollError,
)
from ogk_server.application.heartbeat import DeviceMismatch, DeviceNotActive, HeartbeatError
from ogk_server.application.ingest_events import EventQuotaExceeded
from ogk_server.application.login import AccountLocked, InvalidCredentials, NotAuthenticated
from ogk_server.application.login_code import LoginCodeInvalid, MfaSessionExpired
from ogk_server.application.password_reset import ResetLinkInvalid
from ogk_server.application.password_rules import PasswordRuleError
from ogk_server.application.policy_changes import RuleLimitReached, RuleRejected
from ogk_server.application.policy_sync import ChildIdRequired, NoPolicy
from ogk_server.application.ports import FieldDecryptError, HashingBusy, NotFound
from ogk_server.application.profiles import DeviceIdle, ProfileLimitReached
from ogk_server.application.publish_policy import PolicyConflict
from ogk_server.application.requests import RequestRefused
from ogk_server.application.second_factor import MfaCodeInvalid
from ogk_server.application.signup import SignupLinkInvalid
from ogk_server.application.tokens import InvalidRefresh
from ogk_server.application.totp_settings import (
    TotpAlreadyEnabled,
    TotpNotEnabled,
    TotpSetupExpired,
    WrongPassword,
)
from ogk_server.auth.sessions import CsrfFailed

PROBLEM_JSON = "application/problem+json"
_log = structlog.get_logger(__name__)
_ENROLL_STATUS: dict[type[EnrollError], int] = {
    EnrollCodeNotFound: 404,
    EnrollCodeUsed: 409,
    EnrollCodeExpired: 410,
    DeviceIdle: 409,
    ProfileLimitReached: 409,
}
_CODE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")


class RateLimited(Exception):
    """Too many requests from one client; ``retry_after`` seconds until the next one is allowed."""

    def __init__(self, retry_after: int) -> None:
        super().__init__("rate_limited")
        self.retry_after = retry_after


class ServerBusy(Exception):
    """Too many password hashes already wait (spec T-085 D6): 503, try again in 5 seconds."""


def problem(status: int, code: str, headers: dict[str, str] | None = None, **extra: Any) -> JSONResponse:
    """An error is never worth caching: ``no-store`` keeps a shared phone or a proxy from replaying it."""
    body = {"type": "about:blank", "title": HTTPStatus(status).phrase, "status": status, "code": code, **extra}
    merged = {"Cache-Control": "no-store", **(headers or {})}
    return JSONResponse(body, status_code=status, headers=merged, media_type=PROBLEM_JSON)


async def _enroll_error(_request: Request, exc: Exception) -> JSONResponse:
    if not isinstance(exc, EnrollError):  # a real check: asserts vanish under -O
        raise exc
    extra: dict[str, Any] = {"limit": exc.limit} if isinstance(exc, ProfileLimitReached) else {}
    return problem(_ENROLL_STATUS.get(type(exc), 400), exc.code, **extra)


async def _heartbeat_error(_request: Request, exc: Exception) -> JSONResponse:
    if isinstance(exc, DeviceNotActive):  # revoked after authentication: the same 401 as current_device
        return problem(401, exc.code, headers={"WWW-Authenticate": 'Bearer error="invalid_token"'})
    if isinstance(exc, DeviceMismatch):
        return problem(403, exc.code)
    raise exc


async def _no_policy(_request: Request, _exc: Exception) -> JSONResponse:
    return problem(404, "no_policy")


async def _child_id_required(_request: Request, _exc: Exception) -> JSONResponse:
    return problem(400, "child_id_required")


async def _child_not_bound(_request: Request, _exc: Exception) -> JSONResponse:
    return problem(404, ChildNotBound.code)  # one body for unknown, not owned and removed (T-108)


async def _invalid_refresh(_request: Request, _exc: Exception) -> JSONResponse:
    return problem(401, "invalid_refresh")


async def _not_found(_request: Request, _exc: Exception) -> JSONResponse:
    return problem(404, "not_found")  # not owned or absent: the same answer (04 §5.5)


async def _policy_conflict(_request: Request, exc: Exception) -> JSONResponse:
    if not isinstance(exc, PolicyConflict):  # a real check: asserts vanish under -O
        raise exc
    return problem(409, exc.code, current_version=exc.current_version)


async def _body_rejected(_request: Request, exc: Exception) -> JSONResponse:
    if not isinstance(exc, BodyRejected):  # a real check: asserts vanish under -O
        raise exc
    return problem(exc.status, exc.code)  # 400 / 413 / 415; never an echo of the body


async def _event_quota_exceeded(_request: Request, exc: Exception) -> JSONResponse:
    if not isinstance(exc, EventQuotaExceeded):  # a real check: asserts vanish under -O
        raise exc
    return problem(429, exc.code, headers={"Retry-After": str(exc.retry_after)})


async def _not_authenticated(_request: Request, _exc: Exception) -> JSONResponse:
    return problem(401, "not_authenticated")


async def _invalid_credentials(_request: Request, _exc: Exception) -> JSONResponse:
    return problem(401, "invalid_credentials")  # the same body for every reason (no account enumeration)


async def _login_code_invalid(_request: Request, _exc: Exception) -> JSONResponse:
    return problem(401, "mfa_code_invalid")


async def _mfa_code_invalid(_request: Request, _exc: Exception) -> JSONResponse:
    return problem(403, "mfa_code_invalid")  # inside a session 401 would mean "logged out" (spec T-099 §3.2)


async def _wrong_password(_request: Request, _exc: Exception) -> JSONResponse:
    return problem(403, "wrong_password")


async def _totp_already_enabled(_request: Request, _exc: Exception) -> JSONResponse:
    return problem(409, "totp_already_enabled")


async def _totp_not_enabled(_request: Request, _exc: Exception) -> JSONResponse:
    return problem(409, "totp_not_enabled")


async def _totp_setup_expired(_request: Request, _exc: Exception) -> JSONResponse:
    return problem(409, "totp_setup_expired")


async def _mfa_session_expired(_request: Request, _exc: Exception) -> JSONResponse:
    return problem(401, "mfa_session_expired")


async def _account_locked(_request: Request, exc: Exception) -> JSONResponse:
    if not isinstance(exc, AccountLocked):  # a real check: asserts vanish under -O
        raise exc
    return problem(423, "account_locked", headers={"Retry-After": str(exc.retry_after)})


async def _rule_rejected(_request: Request, exc: Exception) -> JSONResponse:
    if not isinstance(exc, RuleRejected):  # a real check: asserts vanish under -O
        raise exc
    return problem(422, exc.code)  # ``nt6_protected``: the allowlist is never blocked (NT6)


async def _rule_limit(_request: Request, _exc: Exception) -> JSONResponse:
    return problem(409, RuleLimitReached.code)


async def _child_limit(_request: Request, _exc: Exception) -> JSONResponse:
    return problem(409, ChildLimitReached.code, limit=ChildLimitReached.limit)


async def _age_out_of_range(_request: Request, _exc: Exception) -> JSONResponse:
    """The age check needs the server's year, so it runs in the use case; same shape as other 422s."""
    return problem(422, "invalid_request", errors=[{"loc": ["body", "birth_year"], "type": "age_out_of_range"}])


async def _child_consent_required(_request: Request, _exc: Exception) -> JSONResponse:
    return problem(422, ChildConsentRequired.code)


async def _consent_outdated(_request: Request, _exc: Exception) -> JSONResponse:
    return problem(409, "consent_outdated")  # the page was built for an older PRIVACY.md: reload it


async def _signup_link_invalid(_request: Request, _exc: Exception) -> JSONResponse:
    return problem(400, "signup_link_invalid")  # unknown, used, expired, malformed or taken: one code


async def _server_busy(_request: Request, _exc: Exception) -> JSONResponse:
    return problem(503, "server_busy", headers={"Retry-After": "5"})


async def _reset_link_invalid(_request: Request, _exc: Exception) -> JSONResponse:
    return problem(400, "reset_link_invalid")  # unknown, used, expired, malformed or gone: one code


async def _password_rule(_request: Request, exc: Exception) -> JSONResponse:
    if not isinstance(exc, PasswordRuleError):  # a real check: asserts vanish under -O
        raise exc
    return problem(422, exc.code)  # ``password_length`` / ``password_same``; the value is never echoed


async def _display_name(_request: Request, exc: Exception) -> JSONResponse:
    if not isinstance(exc, DisplayNameError):  # a real check: asserts vanish under -O
        raise exc
    return problem(422, f"name_{exc.code}")  # ``name_invalid`` / ``name_reserved`` (spec T-085 §3.6)


async def _csrf_failed(_request: Request, _exc: Exception) -> JSONResponse:
    return problem(403, "csrf_failed")


async def _request_refused(_request: Request, exc: Exception) -> JSONResponse:
    if not isinstance(exc, RequestRefused):  # a real check: asserts vanish under -O
        raise exc
    return problem(exc.status, exc.code, **exc.extra)  # codes only: never the subject of the request (NT2)


async def _rate_limited(_request: Request, exc: Exception) -> JSONResponse:
    if not isinstance(exc, RateLimited):  # a real check: asserts vanish under -O
        raise exc
    return problem(429, "rate_limited", headers={"Retry-After": str(exc.retry_after)})


async def _validation(_request: Request, exc: Exception) -> JSONResponse:
    if not isinstance(exc, RequestValidationError):  # a real check: asserts vanish under -O
        raise exc
    return problem(422, "invalid_request", errors=_safe_errors(exc.errors()))


MAX_VALIDATION_ERRORS = 10


def _safe_errors(raw: Sequence[Any]) -> list[dict[str, Any]]:
    """Where and what, in names the server chose: ``loc`` up to the top-level field + Pydantic's ``type``.

    Dropped (review PR #50): ``msg`` (English free text), ``input``/``ctx`` (client data), the
    client-chosen key of an unknown field (``extra_forbidden``) and anything below the top-level
    field (e.g. a dict key). Duplicates merged and the list capped, so 300 unknown keys stay short.
    One exception: the integer position in a list (``["body", "events", 7]``) is the server's own
    count, not client data, so it is kept; the agent drops exactly that row (T-102).
    """
    errors: list[dict[str, Any]] = []
    for error in raw:
        full = list(error["loc"])
        if error["type"] == "extra_forbidden":
            full = full[:-1]  # the last element is the client-chosen key
        loc = full[:3] if len(full) > 2 and type(full[2]) is int else full[:2]
        entry = {"loc": loc, "type": error["type"]}
        if entry not in errors:
            errors.append(entry)
        if len(errors) == MAX_VALIDATION_ERRORS:
            break
    return errors


async def _http_error(_request: Request, exc: Exception) -> JSONResponse:
    """FastAPI/Starlette errors (e.g. ``current_device``'s 401, unknown route 404, 405)."""
    if not isinstance(exc, StarletteHTTPException):  # a real check: asserts vanish under -O
        raise exc
    detail = exc.detail if isinstance(exc.detail, str) else ""
    code = detail if _CODE.match(detail) else HTTPStatus(exc.status_code).phrase.lower().replace(" ", "_")
    return problem(exc.status_code, code, headers=getattr(exc, "headers", None))


async def _field_decrypt_failed(_request: Request, exc: Exception) -> JSONResponse:
    """A stored value that does not decrypt (tampered, moved, wrong key): a bare 500 (spec T-051 D6).

    The log names the column only (``code``); never the row, the stored text or the key.
    """
    column = exc.column.value if isinstance(exc, FieldDecryptError) else "unknown"
    _log.error("field_decrypt_failed", code=column)
    return problem(500, "internal_error")


async def _unexpected(_request: Request, _exc: Exception) -> JSONResponse:
    """Anything else (e.g. "database is locked"): a bare 500, never the exception text or a path.

    Starlette still logs the traceback server-side; the client only learns that it failed.
    """
    return problem(500, "internal_error")


def install_problem_handlers(app: FastAPI) -> None:
    """Map every error the API can raise to a problem+json response."""
    app.add_exception_handler(EnrollError, _enroll_error)
    app.add_exception_handler(BodyRejected, _body_rejected)
    app.add_exception_handler(EventQuotaExceeded, _event_quota_exceeded)
    app.add_exception_handler(HeartbeatError, _heartbeat_error)
    app.add_exception_handler(InvalidRefresh, _invalid_refresh)
    app.add_exception_handler(NoPolicy, _no_policy)
    app.add_exception_handler(ChildIdRequired, _child_id_required)
    app.add_exception_handler(ChildNotBound, _child_not_bound)
    app.add_exception_handler(NotAuthenticated, _not_authenticated)
    app.add_exception_handler(CsrfFailed, _csrf_failed)
    app.add_exception_handler(SignupLinkInvalid, _signup_link_invalid)
    app.add_exception_handler(ResetLinkInvalid, _reset_link_invalid)
    app.add_exception_handler(PasswordRuleError, _password_rule)
    app.add_exception_handler(DisplayNameError, _display_name)
    app.add_exception_handler(InvalidCredentials, _invalid_credentials)
    app.add_exception_handler(AccountLocked, _account_locked)
    app.add_exception_handler(LoginCodeInvalid, _login_code_invalid)
    app.add_exception_handler(MfaCodeInvalid, _mfa_code_invalid)
    app.add_exception_handler(MfaSessionExpired, _mfa_session_expired)
    app.add_exception_handler(WrongPassword, _wrong_password)
    app.add_exception_handler(TotpAlreadyEnabled, _totp_already_enabled)
    app.add_exception_handler(TotpNotEnabled, _totp_not_enabled)
    app.add_exception_handler(TotpSetupExpired, _totp_setup_expired)
    app.add_exception_handler(ChildLimitReached, _child_limit)
    app.add_exception_handler(BirthYearOutOfRange, _age_out_of_range)
    app.add_exception_handler(ChildConsentRequired, _child_consent_required)
    app.add_exception_handler(ConsentOutdated, _consent_outdated)
    app.add_exception_handler(NotFound, _not_found)
    app.add_exception_handler(FieldDecryptError, _field_decrypt_failed)
    app.add_exception_handler(PolicyConflict, _policy_conflict)
    app.add_exception_handler(RuleRejected, _rule_rejected)
    app.add_exception_handler(RuleLimitReached, _rule_limit)
    app.add_exception_handler(RateLimited, _rate_limited)
    app.add_exception_handler(ServerBusy, _server_busy)
    app.add_exception_handler(HashingBusy, _server_busy)  # the hard cap inside PasswordService
    app.add_exception_handler(RequestRefused, _request_refused)
    app.add_exception_handler(RequestValidationError, _validation)
    app.add_exception_handler(StarletteHTTPException, _http_error)
    app.add_exception_handler(Exception, _unexpected)
