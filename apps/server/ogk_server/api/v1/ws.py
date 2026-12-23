"""``WS /api/v1/ws/agent``: the agent's long-lived connection for urgent commands (F4.2, F4.6; spec T-044).

The agent opens it (a child PC is behind a router and cannot be called) with its access token in the
``Authorization`` header. The handshake is the only authentication (D2): the token and the device are
checked **before** ``accept()``, so a refusal is a plain HTTP 403 and nothing is registered; the
connection is not closed when the 15-minute token expires, because the agent rotates its token only
after an HTTP 401 and a close would leave it without a channel. A revoked device is closed at once
(``4403``, from the revoking commit); a second connection of the same device replaces the first
(``4000``).

The server only sends. Any data frame from the agent closes the connection (``1008``); pings and
pongs are answered by the protocol layer. Never logged: the token, a header, a command body.

Owner: SV-Server · Task: T-044, T-094
"""

from __future__ import annotations

import asyncio
import contextlib
import uuid

import structlog
from fastapi import APIRouter, WebSocket
from fastapi.security.utils import get_authorization_scheme_param

from ogk_server.application.heartbeat import MAX_PENDING
from ogk_server.application.history import PurgeDelivery
from ogk_server.application.ports import DeviceRecord
from ogk_server.application.removals import RemovalDelivery
from ogk_server.auth.deps import active_device
from ogk_server.auth.device_tokens import InvalidAccessToken
from ogk_server.infra.uow import SqlUnitOfWork
from ogk_server.infra.ws_hub import CLOSE_POLICY, CLOSE_SUPERSEDED, AgentConnection

log = structlog.get_logger(__name__)

router = APIRouter()


async def _handshake_device(websocket: WebSocket) -> DeviceRecord | None:
    """The active device of a valid Bearer token within its connect budget, else None (refuse)."""
    state = websocket.app.state
    scheme, token = get_authorization_scheme_param(websocket.headers.get("authorization"))
    if scheme.lower() != "bearer" or not token:
        return None
    try:
        device_id: uuid.UUID = state.tokens.verify_access(token)
    except InvalidAccessToken:
        return None
    if state.ws_connect_limiter.acquire(str(device_id)):  # 6/min per device, burst 3: a reconnect storm stops here
        return None
    reader = SqlUnitOfWork(state.db.read_sessions, state.clock, read_only=True)
    return await active_device(state, device_id, reader)


@router.websocket("/ws/agent")
async def agent_socket(websocket: WebSocket) -> None:
    device = await _handshake_device(websocket)
    if device is None:
        await websocket.close(code=CLOSE_POLICY)  # before accept(): the client sees HTTP 403, no 101
        return
    state = websocket.app.state
    children = await state.bindings.bound_children(device)
    await websocket.accept()
    conn = AgentConnection(device.id, children, websocket)
    conn.hold()  # pushes wait for the replay below, so a new unlock never overtakes an older pending lock
    previous = state.command_hub.register(conn)
    if previous is not None:
        previous.request_close(CLOSE_SUPERSEDED)  # the newest connection wins: the old one may be a dead socket
    sender = asyncio.create_task(conn.run())
    await _replay_pending(websocket, conn)
    log.info("agent_socket_open", device_id=str(device.id))
    try:
        await _read_until_closed(websocket, sender)
    finally:
        state.command_hub.unregister(conn)
        conn.request_close(CLOSE_POLICY)
        with contextlib.suppress(Exception):
            await asyncio.wait_for(sender, timeout=3)
        sender.cancel()
        log.info("agent_socket_closed", device_id=str(device.id))


async def _replay_pending(websocket: WebSocket, conn: AgentConnection) -> None:
    """Queue the device's unacknowledged commands right after it connects (spec T-044, net review).

    A command sent while the PC was between connections, or into a half-open socket, would otherwise wait
    for the next 55 s heartbeat. Registered first, read second: a command pushed in between is held by the
    connection, then sent once and in ``issued_at`` order with the replayed ones (review #123). Best effort.
    Unexpired ``deprovision`` (T-094) and then ``purge`` (T-046) commands are picked first, so they count
    first against ``MAX_PENDING``, but are sent in that same ``issued_at`` order; this read-only transaction
    never mints one, the next heartbeat does.
    """
    state = websocket.app.state
    frames: list[str] = []
    try:
        now = state.clock.wall()
        reader = SqlUnitOfWork(state.db.read_sessions, state.clock, read_only=True)
        async with reader as uow:
            signed = await RemovalDelivery(state.command_signer).for_replay(uow, conn.device_id, now)
            signed += await PurgeDelivery(state.command_signer).for_replay(uow, conn.device_id, now)
            signed = signed[:MAX_PENDING]
            pending = await uow.commands.pending_for_device(conn.device_id, now, MAX_PENDING - len(signed))
        envelopes = [*signed, *(state.command_signer.sign(record) for record in pending)]
        frames = [envelope.model_dump_json() for envelope in envelopes]
    except Exception:  # the heartbeat still carries them
        log.warning("agent_socket_replay_failed", device_id=str(conn.device_id))
    finally:
        conn.release(frames)  # always: a held push must never stay held


async def _read_until_closed(websocket: WebSocket, sender: asyncio.Task[None]) -> None:
    """Return when the peer disconnects, the sender ends (we closed), or the agent sends a data frame."""
    while True:
        receive = asyncio.ensure_future(websocket.receive())
        await asyncio.wait({receive, sender}, return_when=asyncio.FIRST_COMPLETED)
        if not receive.done():
            receive.cancel()
            return  # the sender closed the socket (revoked, superseded, too slow, shutting down)
        message = receive.result()
        if message["type"] == "websocket.disconnect":
            return
        # The agent never sends data on this channel. Anything is a protocol violation.
        with contextlib.suppress(Exception):
            await websocket.close(code=CLOSE_POLICY)
        return
