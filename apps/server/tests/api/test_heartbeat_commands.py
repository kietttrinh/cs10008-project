"""Heartbeat fallback: a pending command rides in ``pending_commands``, byte for byte as pushed (F4.2, F4.6).

Owner: SV-Server · Task: T-044
"""

from __future__ import annotations

import base64
import uuid
from datetime import timedelta
from typing import TYPE_CHECKING, Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from ogk_core.crypto.signing import verify
from ogk_core.protocol.messages import CommandBody, SignedEnvelope
from ogk_server.infra.models import Command
from ogk_server.infra.rate_limit import TokenBucketLimiter
from sqlalchemy import update

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    import httpx
    from conftest import Family, OpenSession, ParentLogin, Seed
    from fastapi import FastAPI
    from ogk_server.infra.clock import FixedClock
    from ogk_server.infra.db import Database

    Call = Callable[..., Awaitable[httpx.Response]]

PARENT_IP = "198.51.100.60"


class RecordingPusher:
    def __init__(self) -> None:
        self.sent: list[SignedEnvelope] = []

    def push(self, device_id: uuid.UUID, envelope: SignedEnvelope) -> bool:
        self.sent.append(envelope)
        return True


@pytest.fixture
def pusher(app: FastAPI) -> RecordingPusher:
    recording = RecordingPusher()
    app.state.command_pusher = recording
    return recording


@pytest.fixture
async def login(family: Family, open_session: OpenSession) -> ParentLogin:
    return await open_session(family.parent_id)


async def _send(call: Call, login: ParentLogin, family: Family, **body: Any) -> str:
    payload = {"child_id": str(family.child_id), "kind": "lock", **body}
    response = await call(
        "POST", f"/api/v1/devices/{family.device_id}/commands", json=payload, headers=login.headers(), peer=PARENT_IP
    )
    assert response.status_code == 202, response.text
    return str(response.json()["cmd_id"])


async def _beat(call: Call, app: FastAPI, family: Family, device_id: uuid.UUID | None = None) -> list[dict[str, Any]]:
    device = device_id or family.device_id
    body = {
        "device_id": str(device),
        "agent_version": "0.3.1",
        "policy_version": 0,
        "state": "ACTIVE",
        "used_today_sec": 0,
        "budget_used": {},
        "outbox_len": 0,
        "mono_uptime_sec": 60,
        "wall_clock_skew_sec": 0,
        "flags": [],
    }
    headers = {"Authorization": f"Bearer {app.state.tokens.issue_access(device)}"}
    response = await call("POST", "/api/v1/heartbeat", json=body, headers=headers)
    assert response.status_code == 200, response.text
    return list(response.json()["pending_commands"])


async def test_f4_2_heartbeat_delivers_pending(
    app: FastAPI, call: Call, family: Family, login: ParentLogin, pusher: RecordingPusher
) -> None:
    cmd_id = await _send(call, login, family, kind="add_minutes", minutes=15)
    [item] = await _beat(call, app, family)
    assert item == pusher.sent[0].model_dump(mode="json")  # the very same bytes the WebSocket got
    envelope = SignedEnvelope.model_validate(item)
    body = CommandBody.model_validate(verify({app.state.policy_kid: _public_key(app)}, envelope))
    assert (body.cmd_id, body.kind, body.args.minutes) == (cmd_id, "add_minutes", 15)


def _public_key(app: FastAPI) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(base64.b64decode(app.state.server_pubkey))


async def test_f4_2_heartbeat_pending_filters(
    app: FastAPI,
    call: Call,
    family: Family,
    login: ParentLogin,
    pusher: RecordingPusher,
    seed: Seed,
    open_session: OpenSession,
    db: Database,
    clock: FixedClock,
) -> None:
    other = await seed()
    other_login = await open_session(other.parent_id)
    await _send(call, other_login, other)  # another device's command never shows up here
    acked = await _send(call, login, family)
    expired = await _send(call, login, family, kind="unlock")
    live = await _send(call, login, family, kind="add_minutes", minutes=5)
    async with db.sessions() as session, session.begin():
        await session.execute(
            update(Command)
            .where(Command.id == uuid.UUID(acked))
            .values(status="acked", result="done", code="", acked_at=clock.wall())
        )
        await session.execute(
            update(Command)
            .where(Command.id == uuid.UUID(expired))
            .values(not_after=clock.wall() - timedelta(seconds=1))
        )
    assert [item["body"]["cmd_id"] for item in await _beat(call, app, family)] == [live]


async def test_f4_2_heartbeat_lists_at_most_20_oldest_first(
    app: FastAPI, call: Call, family: Family, login: ParentLogin, pusher: RecordingPusher, clock: FixedClock
) -> None:
    app.state.command_limiter = TokenBucketLimiter(capacity=100, period_sec=60, clock=clock)  # not under test here
    ids: list[str] = []
    for _ in range(22):
        clock.advance(timedelta(seconds=1))  # distinct creation seconds, all inside the 5-minute life
        ids.append(await _send(call, login, family))
    clock.advance(timedelta(seconds=1))
    listed = [item["body"]["cmd_id"] for item in await _beat(call, app, family)]
    assert listed == ids[:20]
