"""FastAPI dependencies for agent authentication: ``current_device`` (04 §5.3).

A valid JWT is not enough: the device must still exist and be ``active``, so a device revoked by
re-pairing or by refresh-token reuse (S7) is locked out immediately, not when its 15-minute
token expires. The device id comes only from the verified token, never from the request body or
path, so one device can never act as another (anti-IDOR). Every failure is the same 401.
A device seen in the last 30 s is answered from ``DeviceStatusCache`` (04 §5.3, T-012), so a
heartbeat does not read the ``device`` table; a revoke evicts it on commit, so revocation still
takes effect on the next request.

``current_parent`` is the parent counterpart (T-020): until T-050 brings sessions it always answers
401 ``not_authenticated``, so every parent route is closed in every environment (no development
bypass). T-050 replaces its body; tests override it with ``app.dependency_overrides``.

Owner: SV-Server · Task: T-011, T-012, T-020
"""

from __future__ import annotations

import uuid

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.security.utils import get_authorization_scheme_param

from ogk_server.application.ports import Actor, DeviceRecord, UnitOfWork
from ogk_server.auth.device_cache import DeviceStatusCache
from ogk_server.auth.device_tokens import DeviceTokenService, InvalidAccessToken
from ogk_server.infra.uow import get_read_uow

_bearer = HTTPBearer(auto_error=False)  # we raise our own uniform 401 instead of FastAPI's 403


def _unauthorized() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="invalid_token",
        headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},  # RFC 6750 §3
    )


class NotAuthenticated(Exception):
    """No valid parent session: 401 ``not_authenticated`` (rendered by ``api/problems.py``)."""

    code = "not_authenticated"

    def __init__(self) -> None:
        super().__init__(self.code)


async def current_parent() -> Actor:
    """The logged-in parent as an ``Actor`` (with their display name); 401 otherwise.

    T-050 replaces this body: read the session cookie, build ``Actor.parent(id, display=…)``, and
    check CSRF + ``Origin`` on unsafe methods. Until then there is no way to log in, so it never
    returns.
    """
    raise NotAuthenticated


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
    cache: DeviceStatusCache | None = getattr(request.app.state, "device_cache", None)
    if cache is not None and (cached := cache.get(device_id)) is not None:
        return cached
    epoch = cache.epoch if cache is not None else 0  # before the read: a revoke during it voids put()
    async with uow:
        device = await uow.devices.get_active(device_id)
    if device is None:
        raise _unauthorized()
    if cache is not None:
        cache.put(device, epoch)
    return device
