"""Agent API: /enroll, /token/refresh, /heartbeat, /policy (ETag), /events:batch (idempotent),
/commands/{id}/ack, /requests.

Routes are thin: validate the body (Pydantic, ``extra="forbid"``), rate-limit, call one use case,
return its message. Errors are raised by the use cases and rendered as problem+json
(``api/problems.py``). Logs carry ids and outcomes only: never a code, a token or a header.

Owner: SV-Server · Task: T-011, T-012, T-040
"""

from __future__ import annotations

import structlog
from fastapi import APIRouter, Depends, Request, status
from ogk_core.protocol.messages import EnrollRequest, EnrollResponse, TokenPair, TokenRefreshRequest

from ogk_server.api.client_ip import client_ip
from ogk_server.api.problems import RateLimited
from ogk_server.application.enroll import EnrollDevice
from ogk_server.application.ports import UnitOfWork
from ogk_server.application.tokens import RefreshDeviceTokens
from ogk_server.infra.uow import get_uow

router = APIRouter()
log = structlog.get_logger(__name__)


async def enroll_rate_limit(request: Request, ip: str = Depends(client_ip)) -> None:
    """5 pairing attempts per minute per client IP (04 §5.2); counts malformed requests too.

    ``async`` on purpose: FastAPI runs plain ``def`` dependencies in a threadpool, where the token
    bucket (a dict, no lock) could be raced. On the event loop ``acquire`` runs atomically.
    """
    wait = request.app.state.enroll_limiter.acquire(ip)
    if wait:
        raise RateLimited(retry_after=wait)


def get_enroll_device(request: Request, uow: UnitOfWork = Depends(get_uow)) -> EnrollDevice:  # noqa: B008
    state = request.app.state
    return EnrollDevice(uow, state.tokens, state.clock, server_pubkey=state.server_pubkey, kid=state.policy_kid)


@router.post(
    "/enroll",
    status_code=status.HTTP_201_CREATED,
    response_model=EnrollResponse,
    dependencies=[Depends(enroll_rate_limit)],
)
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
