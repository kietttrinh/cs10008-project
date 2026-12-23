"""``/api/v1/ws/agent`` against a real Uvicorn on loopback and the ``websockets`` client (spec T-044 §2).

Owner: SV-Server · Task: T-044
"""

from __future__ import annotations

import asyncio
import base64
import uuid
from datetime import timedelta
from typing import TYPE_CHECKING, Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from ogk_core.crypto.signing import verify
from ogk_core.domain.schedule import Schedule
from ogk_core.protocol.messages import CommandBody, SignedEnvelope
from ogk_server.application.history import ClearChildHistory
from ogk_server.application.ports import Actor
from ogk_server.application.profiles import UnbindProfile
from ogk_server.infra.models import Command
from ogk_server.infra.uow import SqlUnitOfWork
from ogk_server.workers.socket_sweeper import close_revoked
from sqlalchemy import func, select
from structlog.testing import capture_logs
from websockets.asyncio.client import ClientConnection, connect
from websockets.exceptions import ConnectionClosed, InvalidStatus

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    import httpx
    from conftest import AddSibling, Family, OpenSession, ParentLogin, Seed
    from fastapi import FastAPI
    from ogk_server.infra.clock import FixedClock
    from ogk_server.infra.db import Database

    Call = Callable[..., Awaitable[httpx.Response]]

PARENT_IP = "198.51.100.60"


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
    head, payload, _ = _auth(app, family.device_id)["Authorization"].removeprefix("Bearer ").split(".")
    forged = {"Authorization": f"Bearer {head}.{payload}.{base64.urlsafe_b64encode(bytes(64)).rstrip(b'=').decode()}"}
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


# ---- the refresh_policy nudge -------------------------------------------------------------------
def _policy_body(base_version: int) -> dict[str, Any]:
    night = Schedule.night_lock().to_b64()
    return {
        "base_version": base_version,
        "quota_min": {"weekday": 90, "weekend": 150},
        "schedule": {"weekday": night, "weekend": night},
    }


async def _publish(call: Call, login: ParentLogin, family: Family, base_version: int) -> httpx.Response:
    return await call(
        "PUT", f"/api/v1/children/{family.child_id}/policy", json=_policy_body(base_version),
        headers=login.headers(), peer=PARENT_IP,
    )  # fmt: skip


async def test_f4_2_nudge_on_publish(
    app: FastAPI, base_url: str, call: Call, family: Family, login: ParentLogin, db: Database
) -> None:
    """The first save after connecting reaches the PC as a signed refresh_policy; the parent's 200 does not wait."""
    ws = await _open(base_url, app, family.device_id)
    response = await _publish(call, login, family, 0)
    assert (response.status_code, response.json()["changed"]) == (200, True)
    envelope = SignedEnvelope.model_validate_json(await asyncio.wait_for(ws.recv(), 3))
    pinned = {app.state.policy_kid: Ed25519PublicKey.from_public_bytes(base64.b64decode(app.state.server_pubkey))}
    body = CommandBody.model_validate(verify(pinned, envelope))
    assert (body.kind, body.device_id, body.child_id, body.actor_display) == (
        "refresh_policy", str(family.device_id), str(family.child_id), None,
    )  # fmt: skip
    await ws.close()


async def test_f4_2_nudge_is_ephemeral(
    app: FastAPI, base_url: str, call: Call, family: Family, login: ParentLogin, db: Database
) -> None:
    """Nothing is stored for a nudge, the heartbeat does not carry it, and its ack is still answered 204."""
    ws = await _open(base_url, app, family.device_id)
    assert (await _publish(call, login, family, 0)).status_code == 200
    envelope = SignedEnvelope.model_validate_json(await asyncio.wait_for(ws.recv(), 3))
    async with db.sessions() as session:
        assert await session.scalar(select(func.count()).select_from(Command)) == 0
    beat = {
        "device_id": str(family.device_id), "agent_version": "0.3.1", "policy_version": 0, "state": "ACTIVE",
        "used_today_sec": 0, "budget_used": {}, "outbox_len": 0, "mono_uptime_sec": 60, "wall_clock_skew_sec": 0,
        "flags": [],
    }  # fmt: skip
    headers = _auth(app, family.device_id)
    assert (await call("POST", "/api/v1/heartbeat", json=beat, headers=headers)).json()["pending_commands"] == []
    ack = await call(
        "POST", f"/api/v1/commands/{envelope.body['cmd_id']}/ack", json={"result": "done", "code": ""}, headers=headers
    )
    assert ack.status_code == 204
    await ws.close()


async def test_f4_2_ws_closed_on_cli_revoke(app: FastAPI, base_url: str, family: Family, db: Database) -> None:
    """The operator CLI is another process with no hub: the sweeper closes the socket of a revoked device."""
    ws = await _open(base_url, app, family.device_id)
    async with SqlUnitOfWork(db.sessions, app.state.clock) as cli:  # no command_hub, as in tools/ogk_admin.py
        assert await cli.devices.revoke(family.device_id, Actor.system()) is True
        await cli.commit()
    assert app.state.command_hub.is_connected(family.device_id)  # nothing closed it yet
    reader = SqlUnitOfWork(db.read_sessions, app.state.clock, read_only=True)
    assert await close_revoked(app.state.command_hub, reader) == 1
    assert await _closed_with(ws) == 4403


async def test_f4_2_ws_replays_pending_commands_on_connect(
    app: FastAPI, base_url: str, call: Call, family: Family, login: ParentLogin
) -> None:
    """A command sent while the PC had no socket reaches it at once when it connects, not at the next heartbeat."""
    sent = await _send_command(call, login, family, kind="add_minutes", minutes=5)
    assert (sent.status_code, sent.json()["pushed"]) == (202, False)
    ws = await _open(base_url, app, family.device_id)
    envelope = SignedEnvelope.model_validate_json(await asyncio.wait_for(ws.recv(), 3))
    assert envelope.body["cmd_id"] == sent.json()["cmd_id"]
    await ws.close()


async def test_f4_1_ws_replays_deprovision_first(
    app: FastAPI, base_url: str, call: Call, family: Family, login: ParentLogin, add_sibling: AddSibling
) -> None:
    """An unbinding made while the PC had no socket: its ``deprovision`` comes first on connect (T-094)."""
    sibling = await add_sibling(family)
    sent = await _send_command(call, login, family, kind="add_minutes", minutes=5)
    state = app.state
    unbind = UnbindProfile(SqlUnitOfWork(state.db.sessions, state.clock), state.command_signer, state.clock)
    removed = await unbind(Actor.parent(family.parent_id), family.device_id, sibling, PARENT_IP)
    ws = await _open(base_url, app, family.device_id)
    first = SignedEnvelope.model_validate_json(await asyncio.wait_for(ws.recv(), 3))
    second = SignedEnvelope.model_validate_json(await asyncio.wait_for(ws.recv(), 3))
    assert first == removed.envelope
    assert (first.body["kind"], first.body["child_id"]) == ("deprovision", str(sibling))
    assert second.body["cmd_id"] == sent.json()["cmd_id"]
    await ws.close()


async def test_f3_4_ws_replays_purge_without_minting(
    app: FastAPI, base_url: str, family: Family, clock: FixedClock
) -> None:
    """A clear-history request made while the PC had no socket: its ``purge`` on connect (T-046), never re-minted."""
    state = app.state
    clear = ClearChildHistory(SqlUnitOfWork(state.db.sessions, state.clock), state.command_signer, state.clock)
    ((_, purge),) = (await clear(Actor.parent(family.parent_id), family.child_id, PARENT_IP)).envelopes
    ws = await _open(base_url, app, family.device_id)
    first = SignedEnvelope.model_validate_json(await asyncio.wait_for(ws.recv(), 3))
    assert first == purge
    await ws.close()
    clock.advance(timedelta(minutes=5))  # expired: the replay sends nothing, the next heartbeat mints
    ws = await _open(base_url, app, family.device_id)
    with pytest.raises(TimeoutError):
        await asyncio.wait_for(ws.recv(), 0.3)
    await ws.close()
