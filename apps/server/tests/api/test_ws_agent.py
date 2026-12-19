"""``/api/v1/ws/agent`` against a real Uvicorn on loopback and the ``websockets`` client (spec T-044 §2).

Owner: SV-Server · Task: T-044
"""

from __future__ import annotations

import asyncio
import base64
import uuid
from collections.abc import AsyncIterator
from datetime import timedelta
from typing import TYPE_CHECKING, Any

import pytest
import uvicorn
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from ogk_core.crypto.signing import verify
from ogk_core.protocol.messages import CommandBody, SignedEnvelope
from ogk_server.application.ports import Actor
from ogk_server.infra.uow import SqlUnitOfWork
from structlog.testing import capture_logs
from websockets.asyncio.client import ClientConnection, connect
from websockets.exceptions import ConnectionClosed, InvalidStatus

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    import httpx
    from conftest import Family, OpenSession, ParentLogin, Seed
    from fastapi import FastAPI
    from ogk_server.infra.clock import FixedClock
    from ogk_server.infra.db import Database

    Call = Callable[..., Awaitable[httpx.Response]]

PARENT_IP = "198.51.100.60"


@pytest.fixture
async def base_url(app: FastAPI) -> AsyncIterator[str]:
    """The app on 127.0.0.1 with the production WebSocket limits (spec T-044 D8)."""
    config = uvicorn.Config(
        app, host="127.0.0.1", port=0, log_level="warning", lifespan="off",
        ws_ping_interval=120, ws_ping_timeout=20, ws_max_size=16384,
    )  # fmt: skip
    server = uvicorn.Server(config)
    task = asyncio.create_task(server.serve())
    while not server.started:  # noqa: ASYNC110 (uvicorn offers no event for "listening")
        await asyncio.sleep(0.01)
    port = server.servers[0].sockets[0].getsockname()[1]
    yield f"ws://127.0.0.1:{port}/api/v1/ws/agent"
    server.should_exit = True
    await task


def _auth(app: FastAPI, device_id: uuid.UUID) -> dict[str, str]:
    return {"Authorization": f"Bearer {app.state.tokens.issue_access(device_id)}"}


async def _open(url: str, app: FastAPI, device_id: uuid.UUID) -> ClientConnection:
    ws = await connect(url, additional_headers=_auth(app, device_id), open_timeout=3)
    for _ in range(100):  # the hub registers right after accept()
        if app.state.command_hub.is_connected(device_id):
            return ws
        await asyncio.sleep(0.01)
    raise AssertionError("the hub never saw the connection")


async def _refused(url: str, headers: dict[str, str] | None) -> int:
    with pytest.raises(InvalidStatus) as refused:
        await connect(url, additional_headers=headers, open_timeout=3)
    return refused.value.response.status_code


@pytest.fixture
async def login(family: Family, open_session: OpenSession) -> ParentLogin:
    return await open_session(family.parent_id)


async def _send_command(call: Call, login: ParentLogin, family: Family, **body: Any) -> httpx.Response:
    payload = {"child_id": str(family.child_id), "kind": "lock", **body}
    return await call(
        "POST", f"/api/v1/devices/{family.device_id}/commands", json=payload, headers=login.headers(), peer=PARENT_IP
    )


async def _closed_with(ws: ClientConnection) -> int:
    with pytest.raises(ConnectionClosed):
        await asyncio.wait_for(ws.recv(), 3)
    assert ws.close_code is not None
    return ws.close_code


# ---- handshake ----------------------------------------------------------------------------------
async def test_f4_2_ws_rejects_bad_token_before_accept(
    app: FastAPI, base_url: str, family: Family, seed: Seed, clock: FixedClock
) -> None:
    revoked = await seed(device_status="revoked")
    expired = _auth(app, family.device_id)
    clock.advance(timedelta(hours=1))  # the 15-minute token is now past its expiry
    forged = {"Authorization": "Bearer " + _auth(app, family.device_id)["Authorization"][7:-4] + "AAAA"}
    token_text = expired["Authorization"].removeprefix("Bearer ")
    with capture_logs() as logs:
        for headers in (
            None,
            {"Authorization": "Bearer"},
            {"Authorization": "Basic abc"},
            {"Authorization": "Bearer not.a.token"},
            forged,
            expired,
            _auth(app, revoked.device_id),
            _auth(app, uuid.uuid4()),
        ):
            assert await _refused(base_url, headers) == 403  # HTTP refusal: no 101 was ever sent
    assert not any(token_text in str(entry) for entry in logs)
    assert app.state.command_hub.devices_of(family.child_id) == []


async def test_f4_2_ws_connect_is_rate_limited_per_device(app: FastAPI, base_url: str, family: Family) -> None:
    for _ in range(3):
        ws = await _open(base_url, app, family.device_id)
        await ws.close()
    assert await _refused(base_url, _auth(app, family.device_id)) == 403


# ---- delivery -----------------------------------------------------------------------------------
async def test_f4_2_ws_push_signed_command(
    app: FastAPI, base_url: str, call: Call, family: Family, login: ParentLogin, db: Database
) -> None:
    ws = await _open(base_url, app, family.device_id)
    response = await _send_command(call, login, family, kind="add_minutes", minutes=15)
    assert (response.status_code, response.json()["pushed"]) == (202, True)
    frame = await asyncio.wait_for(ws.recv(), 3)
    assert isinstance(frame, str)  # exactly one text frame
    envelope = SignedEnvelope.model_validate_json(frame)
    pinned = {app.state.policy_kid: Ed25519PublicKey.from_public_bytes(base64.b64decode(app.state.server_pubkey))}
    body = CommandBody.model_validate(verify(pinned, envelope))
    assert (str(body.cmd_id), body.kind, body.args.minutes) == (response.json()["cmd_id"], "add_minutes", 15)
    assert (body.device_id, body.child_id) == (str(family.device_id), str(family.child_id))
    assert body.actor_display == "enc"  # the seeded account name, through the session's Actor
    await ws.close()


async def test_f4_2_ws_newest_connection_wins(app: FastAPI, base_url: str, family: Family) -> None:
    old = await _open(base_url, app, family.device_id)
    new = await connect(base_url, additional_headers=_auth(app, family.device_id), open_timeout=3)
    assert await _closed_with(old) == 4000
    await asyncio.sleep(0.05)
    assert app.state.command_hub.is_connected(family.device_id)  # the old handler did not unregister the new one
    await new.close()


async def test_f4_2_ws_unregisters_on_disconnect(app: FastAPI, base_url: str, family: Family) -> None:
    ws = await _open(base_url, app, family.device_id)
    await ws.close()
    for _ in range(100):
        if not app.state.command_hub.is_connected(family.device_id):
            return
        await asyncio.sleep(0.01)
    raise AssertionError("the hub still lists a closed connection")


async def test_f4_2_ws_closed_on_revoke(app: FastAPI, base_url: str, family: Family, db: Database) -> None:
    ws = await _open(base_url, app, family.device_id)
    uow = SqlUnitOfWork(
        db.sessions, app.state.clock, device_cache=app.state.device_cache, command_hub=app.state.command_hub
    )
    async with uow:
        assert await uow.devices.revoke(family.device_id, Actor.system()) is True
        assert app.state.command_hub.is_connected(family.device_id)  # not before the commit
        await uow.commit()
    assert await _closed_with(ws) == 4403


# ---- agent → server -----------------------------------------------------------------------------
async def test_f4_2_ws_inbound_data_closes(app: FastAPI, base_url: str, family: Family) -> None:
    ws = await _open(base_url, app, family.device_id)
    await ws.send("hello")
    assert await _closed_with(ws) == 1008


async def test_f4_2_ws_oversized_frame_refused(app: FastAPI, base_url: str, family: Family) -> None:
    ws = await _open(base_url, app, family.device_id)
    await ws.send("x" * 20_000)  # above ws_max_size (16 KiB)
    assert await _closed_with(ws) == 1009
