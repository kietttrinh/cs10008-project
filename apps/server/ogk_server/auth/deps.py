"""FastAPI dependencies for agent authentication: ``current_device`` (04 §5.3).

A valid JWT is not enough: the device must still exist and be ``active``, so a device revoked by
re-pairing or by refresh-token reuse (S7) is locked out immediately, not when its 15-minute
token expires. The device id comes only from the verified token, never from the request body or
path, so one device can never act as another (anti-IDOR). Every failure is the same 401.
A device seen in the last 30 s is answered from ``DeviceStatusCache`` (04 §5.3, T-012), so a
heartbeat does not read the ``device`` table; a revoke evicts it on commit, so revocation still
takes effect on the next request.

``current_parent`` is the parent counterpart (T-050, 04 §5.1, §5.6): the ``__Host-ogk_sid`` cookie → the
SHA-256 of the id → a session row that has not expired → an account with role ``parent`` →
``Actor.parent(id, display=<account name>)``. The same dependency takes a token from the
**per-session** bucket (60/min) and, on any method other than GET/HEAD/OPTIONS, checks
``X-CSRF-Token`` against the session's secret and ``Origin`` (or ``Referer``) against
``OGK_PUBLIC_ORIGIN``. A parent route cannot get the actor without passing CSRF (spec T-050 D5).
Parent routes accept no Bearer token and agent routes no cookie (04 §6).

Owner: SV-Server · Task: T-011, T-012, T-020, T-044, T-050, T-104
"""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.security.utils import get_authorization_scheme_param

from ogk_server.api.limits import parent_ip_rate_limit, session_rate_limit
from ogk_server.application.login import CurrentSession, NotAuthenticated, SessionContext
from ogk_server.application.ports import Actor, DeviceRecord, FieldCipher, UnitOfWork, parent_display_name
from ogk_server.auth.device_cache import DeviceStatusCache
from ogk_server.auth.device_tokens import DeviceTokenService, InvalidAccessToken
from ogk_server.auth.sessions import (
    SAFE_METHODS,
    SESSION_COOKIE,
    CsrfFailed,
    SessionIdService,
    csrf_matches,
    origin_matches,
)
from ogk_server.infra.uow import get_read_uow, get_uow

__all__ = [
    "NotAuthenticated",
    "check_csrf",
    "current_device",
    "current_parent",
    "current_session",
    "optional_session",
    "verified_device_id",
]

_bearer = HTTPBearer(auto_error=False)  # we raise our own uniform 401 instead of FastAPI's 403


def _unauthorized() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="invalid_token",
        headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},  # RFC 6750 §3
    )


def get_current_session(
    request: Request,
    uow: UnitOfWork = Depends(get_uow),  # noqa: B008  (deletes an expired row)
    reader: UnitOfWork = Depends(get_read_uow),  # noqa: B008  (the lookup never waits for the write lock)
) -> CurrentSession:
    return CurrentSession(uow, reader, SessionIdService(), request.app.state.clock)


async def current_session(
    request: Request,
    lookup: CurrentSession = Depends(get_current_session),  # noqa: B008
) -> SessionContext:
    """The logged-in parent's session; 401 ``not_authenticated``, 429 per session, 403 ``csrf_failed``.

    The bucket is taken before the CSRF check, so requests that then fail it still count.
    """
    context = await lookup(request.cookies.get(SESSION_COOKIE))
    await session_rate_limit(request, context.session.id_hash)
    if request.method not in SAFE_METHODS:
        check_csrf(request, context.session.csrf_secret, request.headers.get("x-csrf-token"))
    return context


async def optional_session(request: Request) -> SessionContext | None:
    """The session if the browser has a live one, for a route that also serves the login page.

    It does **not** check CSRF: the route must call ``check_csrf`` before it changes the account.
    """
    sid = request.cookies.get(SESSION_COOKIE)
    if not sid:
        return None  # the login page: no database work at all
    await parent_ip_rate_limit(request)  # any cookie value costs a lookup, so a flood stops here (04 §5.2)
    try:
        context = await get_current_session(request, get_uow(request), get_read_uow(request))(sid)
    except NotAuthenticated:
        return None
    await session_rate_limit(request, context.session.id_hash)
    return context


def check_csrf(request: Request, csrf_secret: str, token: str | None) -> None:
    """``Origin``/``Referer`` = ``OGK_PUBLIC_ORIGIN`` and ``token`` = the session's secret (04 §5.6)."""
    same_origin = origin_matches(
        request.headers.get("origin"), request.headers.get("referer"), request.app.state.public_origin
    )
    if not same_origin or not csrf_matches(csrf_secret, token):
        raise CsrfFailed


async def current_parent(
    request: Request,
    context: SessionContext = Depends(current_session),  # noqa: B008
) -> Actor:
    """The logged-in parent as an ``Actor`` carrying the name the child sees as "set by" (NT4)."""
    cipher: FieldCipher = request.app.state.field_cipher
    return Actor.parent(context.parent.id, display=parent_display_name(cipher, context.parent))


def verified_device_id(request: Request) -> uuid.UUID:
    """The device id of a valid Bearer access token: signature and expiry only, no database.

    For checks that must run before the body is read (``POST /heartbeat``'s bucket). It does not
    say the device is still active: the route still depends on ``current_device``.
    """
    scheme, token = get_authorization_scheme_param(request.headers.get("Authorization"))
    if scheme.lower() != "bearer" or not token:
        raise _unauthorized()
    tokens: DeviceTokenService = request.app.state.tokens
    try:
        return tokens.verify_access(token)
    except InvalidAccessToken:
        raise _unauthorized() from None


async def current_device(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),  # noqa: B008 (FastAPI idiom)
    uow: UnitOfWork = Depends(get_read_uow),  # noqa: B008  (a lookup: never waits for the write lock)
) -> DeviceRecord:
    """The authenticated, active device of this request; 401 otherwise."""
    if credentials is None:
        raise _unauthorized()
    tokens: DeviceTokenService = request.app.state.tokens
    try:
        device_id = tokens.verify_access(credentials.credentials)
    except InvalidAccessToken:
        raise _unauthorized() from None
    device = await active_device(request.app.state, device_id, uow)
    if device is None:
        raise _unauthorized()
    return device


async def active_device(state: Any, device_id: uuid.UUID, uow: UnitOfWork) -> DeviceRecord | None:
    """The device if it is ``active``: from the 30 s cache, else the database (then cached).

    Shared by ``current_device`` and the WebSocket handshake (T-044), so both refuse a revoked device
    the same way and fill the same cache.
    """
    cache: DeviceStatusCache | None = getattr(state, "device_cache", None)
    if cache is not None and (cached := cache.get(device_id)) is not None:
        return cached
    epoch = cache.epoch if cache is not None else 0  # before the read: a revoke during it voids put()
    async with uow:
        device = await uow.devices.get_active(device_id)
    if device is not None and cache is not None:
        cache.put(device, epoch)
    return device
