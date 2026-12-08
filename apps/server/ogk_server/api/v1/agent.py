"""Agent API: /enroll, /token/refresh, /heartbeat, /policy (ETag), /events:batch (idempotent),
/commands/{id}/ack, /requests.

Routes are thin: validate the body (Pydantic, ``extra="forbid"``), rate-limit, call one use case,
return its message. Errors are raised by the use cases and rendered as problem+json
(``api/problems.py``). Logs carry ids and outcomes only: never a code, a token or a header.

Owner: SV-Server · Task: T-011, T-012, T-040
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable

import structlog
from fastapi import APIRouter, Depends, Request, Response, status
from fastapi.routing import APIRoute
from ogk_core.protocol.messages import EnrollRequest, EnrollResponse, TokenPair, TokenRefreshRequest

from ogk_server.api.client_ip import client_ip
from ogk_server.api.problems import RateLimited
from ogk_server.application.enroll import EnrollDevice
from ogk_server.application.ports import UnitOfWork
from ogk_server.application.tokens import RefreshDeviceTokens
from ogk_server.infra.uow import get_uow

log = structlog.get_logger(__name__)


async def enroll_rate_limit(request: Request) -> None:
    """5 pairing attempts per minute per client IP (04 §5.2); counts malformed requests too.

    ``async`` on purpose: on the event loop ``acquire`` runs atomically, the token bucket (a dict,
    no lock) cannot be raced.
    """
    wait = request.app.state.enroll_limiter.acquire(await client_ip(request))
    if wait:
        raise RateLimited(retry_after=wait)


class EnrollRateLimitedRoute(APIRoute):
    """Runs ``enroll_rate_limit`` before FastAPI reads the body.

    A route dependency is too late: FastAPI answers 422 to a body that is not JSON before any
    dependency runs, so ``{not json`` would never use up the bucket.
    """

    def get_route_handler(self) -> Callable[[Request], Awaitable[Response]]:
        handler = super().get_route_handler()

        async def limited_handler(request: Request) -> Response:
            await enroll_rate_limit(request)
            return await handler(request)

        return limited_handler


router = APIRouter()
enroll_router = APIRouter(route_class=EnrollRateLimitedRoute)


def get_enroll_device(request: Request, uow: UnitOfWork = Depends(get_uow)) -> EnrollDevice:  # noqa: B008
    state = request.app.state
    return EnrollDevice(uow, state.tokens, state.clock, server_pubkey=state.server_pubkey, kid=state.policy_kid)


@enroll_router.post("/enroll", status_code=status.HTTP_201_CREATED, response_model=EnrollResponse)
async def enroll(
    body: EnrollRequest,
    ip: str = Depends(client_ip),
    use_case: EnrollDevice = Depends(get_enroll_device),  # noqa: B008
) -> EnrollResponse:
    """Pair this PC with a child: 201 + identity and tokens; 404/409/410/422/429 as problem+json."""
    response = await use_case(body, ip)
    log.info("device_enrolled", device_id=str(response.device_id))
    return response


def get_refresh_tokens(request: Request, uow: UnitOfWork = Depends(get_uow)) -> RefreshDeviceTokens:  # noqa: B008
    state = request.app.state
    return RefreshDeviceTokens(uow, state.tokens, state.clock)


@router.post("/token/refresh", response_model=TokenPair)
async def refresh_tokens(
    body: TokenRefreshRequest,
    ip: str = Depends(client_ip),
    use_case: RefreshDeviceTokens = Depends(get_refresh_tokens),  # noqa: B008
) -> TokenPair:
    """Rotate a refresh token: 200 + new pair; 401 ``invalid_refresh`` for every failure (S7 included).

    No rate limit (spec §8): 04 §5.2 sets none for this route and a 256-bit token cannot be guessed;
    flood protection belongs in front of the app (Caddy / Uvicorn). Not logged on success: it runs
    every 15 minutes per device; reuse is recorded in the audit log instead.
    """
    return await use_case(body.refresh_token, ip)


router.include_router(enroll_router)
