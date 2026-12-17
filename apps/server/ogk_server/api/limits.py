"""Rate limiting shared by the API routers: a token bucket checked before FastAPI reads the body.

Owner: SV-Server · Task: T-011, T-012, T-020
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Coroutine
from typing import Any

from fastapi import Request, Response
from fastapi.routing import APIRoute

from ogk_server.api.client_ip import client_ip
from ogk_server.api.problems import RateLimited
from ogk_server.infra.rate_limit import TokenBucketLimiter


async def rate_limit(request: Request, limiter: TokenBucketLimiter) -> None:
    """``async`` on purpose: on the event loop ``acquire`` runs atomically, the token bucket (a dict,
    no lock) cannot be raced."""
    wait = limiter.acquire(await client_ip(request))
    if wait:
        raise RateLimited(retry_after=wait)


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
