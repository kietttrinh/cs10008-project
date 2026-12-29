"""Per-client rate limits that run before the body is read (04 §5.2), shared by every router.

Buckets (``main.py`` builds them; in RAM, one Uvicorn worker, 02 §1): ``/enroll`` 5/min/IP,
``/token/refresh`` 60/min/IP, ``/auth/login`` 10/min/IP, the parent API 300/min/IP before
authentication and 60/min per **session** after it. A family shares one public IPv4 behind NAT,
so the per-IP bucket is generous and only guards against floods; the per-session bucket is the
real per-parent limit. Every request from that NAT still takes a token from the IP bucket first:
a device on the same network sending more than 300/min delays a logged-in parent by
``Retry-After`` seconds (residual risk, spec T-050 R8). IPv6 clients count per ``/64``.

Owner: SV-Server · Task: T-011, T-012, T-020, T-050, T-085, T-125
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Coroutine
from typing import Any

from fastapi import Request, Response
from fastapi.routing import APIRoute

from ogk_server.api.client_ip import client_ip, rate_limit_key
from ogk_server.api.problems import RateLimited, ServerBusy
from ogk_server.infra.rate_limit import TokenBucketLimiter


def _take(limiter: TokenBucketLimiter, key: str) -> None:
    wait = limiter.acquire(key)
    if wait:
        raise RateLimited(retry_after=wait)


async def rate_limit(request: Request, limiter: TokenBucketLimiter) -> None:
    """``async`` on purpose: on the event loop ``acquire`` runs atomically, the token bucket (a dict,
    no lock) cannot be raced."""
    _take(limiter, rate_limit_key(await client_ip(request)))


async def login_rate_limit(request: Request) -> None:
    """10 ``POST /auth/login`` per minute per client (04 §5.2); the T-085 routes have their own buckets."""
    await rate_limit(request, request.app.state.login_limiter)


async def parent_ip_rate_limit(request: Request) -> None:
    """300 parent-API requests per minute per client before authentication (cheap, before the body)."""
    await rate_limit(request, request.app.state.parent_ip_limiter)


async def session_rate_limit(request: Request, session_key: str) -> None:
    """60 parent-API requests per minute per session, after the session dependency found it."""
    _take(request.app.state.session_limiter, session_key)


def change_password_rate_limit(request: Request, parent_id: str) -> None:
    """10 password changes per hour per account, whatever the session: each one can cost a mail (T-114)."""
    _take(request.app.state.change_password_limiter, parent_id)


def delete_account_rate_limit(request: Request, parent_id: str) -> None:
    """5 attempts to delete the account per hour per account, whatever the session (T-125)."""
    _take(request.app.state.delete_account_limiter, parent_id)


EXPORT_BUSY_RETRY_SEC = 60  # another download of the same account is running


def export_slot(request: Request, parent_id: str) -> None:
    """5 exports per hour and 1 at a time per account (T-125); ``release_export_slot`` ends it.

    ``running_exports`` is a set in RAM (one Uvicorn worker, 02 §1). A second download at the same time
    is refused before it uses up one of the five.
    """
    running: set[str] = request.app.state.running_exports
    if parent_id in running:
        raise RateLimited(retry_after=EXPORT_BUSY_RETRY_SEC)
    _take(request.app.state.export_limiter, parent_id)
    running.add(parent_id)


def release_export_slot(request: Request, parent_id: str) -> None:
    request.app.state.running_exports.discard(parent_id)


def refuse_when_busy(request: Request) -> None:
    """503 ``server_busy`` before a route that hashes a password, when Argon2 already has a queue (D6)."""
    if request.app.state.passwords.busy():
        raise ServerBusy


def limited_before_the_body(limit: Callable[[Request], Awaitable[None]]) -> type[APIRoute]:
    """A route class that runs ``limit`` before FastAPI reads the body.

    A route dependency is too late: FastAPI answers 422 to a body that is not JSON before any
    dependency runs, so ``{not json`` would never use up the bucket.
    """

    class LimitedRoute(APIRoute):
        def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
            handler = super().get_route_handler()

            async def limited_handler(request: Request) -> Response:
                await limit(request)
                return await handler(request)

            return limited_handler

    return LimitedRoute
