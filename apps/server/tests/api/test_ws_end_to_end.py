"""A parent's command to the agent's real ``CommandChannel`` over loopback, and back as an ack (spec T-044 §2).

Real Uvicorn, real ``websockets`` client inside the agent module, real verifier and used-id store; only
the command registry is the agent's bus registry (no Windows). The agent runs on its own fake clock,
synced to the server's time, as a real agent is after its first heartbeat.

Owner: SV-Server · Task: T-044
"""

from __future__ import annotations

import asyncio
import base64
import json
import time
import uuid
from collections.abc import AsyncIterator
from pathlib import Path
from typing import TYPE_CHECKING

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from ogk_agent.modules.base import AgentContext
from ogk_agent.modules.command_channel import ChannelEndpoint, CommandChannel
from ogk_agent.modules.command_intake import CommandIntake
from ogk_agent.modules.command_registry import bus_registry
from ogk_agent.modules.command_verifier import CommandVerifier
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.service.bus_messages import CommandReceived
from ogk_agent.service.event_bus import EventBus
from ogk_agent.store.seen_commands import SeenCommands
from ogk_core.domain.clock import TrustedTime
from ogk_core.protocol.messages import SignedEnvelope
from ogk_server.infra.models import Command
from sqlalchemy import select

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    from conftest import Family, OpenSession, ParentLogin
    from fastapi import FastAPI
    from ogk_server.infra.clock import FixedClock
    from ogk_server.infra.db import Database

    Call = Callable[..., Awaitable[httpx.Response]]

PARENT_IP = "198.51.100.60"


class AgentRig:
    """The agent side: channel + intake + a bus that records what the registry would execute."""

    def __init__(self, app: FastAPI, family: Family, url: str, folder: Path, server_clock: FixedClock) -> None:
        clock = FakeClock()
        trusted = TrustedTime(clock)
        trusted.sync(server_clock.wall())
        self.bus = EventBus()
        self.received: list[CommandReceived] = []
        self.executed = asyncio.Event()
        self.bus.subscribe(CommandReceived, self._on_command)
        self.acks: list[tuple[str, str, str]] = []
        self._http = httpx.AsyncClient(base_url=url.split("/api/")[0].replace("ws://", "http://"))
        self._app, self._device = app, family.device_id
        seen = SeenCommands(folder / "seen_commands.json", trusted.now)
        registry = bus_registry(self.bus, clear_outbox=lambda: None)
        pinned = {app.state.policy_kid: Ed25519PublicKey.from_public_bytes(base64.b64decode(app.state.server_pubkey))}
        verifier = CommandVerifier(
            pinned,
            device_id=str(family.device_id),
            trusted_time=trusted,
            seen=seen,
            knows_kind=registry.knows,
            child_id=str(family.child_id),
        )
        self.intake = intake = CommandIntake(
            verifier=verifier, seen=seen, registry=registry, acknowledge=self._acknowledge
        )
        ctx = AgentContext(clock, trusted, folder)
        self.channel = CommandChannel(
            self.bus, ctx, intake=intake, endpoint=ChannelEndpoint(url, None, self._token, "0.1.0")
        )

    async def _token(self) -> str:
        return str(self._app.state.tokens.issue_access(self._device))

    async def _on_command(self, event: CommandReceived) -> None:
        self.received.append(event)
        self.executed.set()

    async def _acknowledge(self, cmd_id: str, result: str, code: str) -> None:
        """What ``connected_wiring.acknowledge`` does: POST the JSON body with the access token."""
        self.acks.append((cmd_id, result, code))
        body = json.dumps({"result": result, "code": code}).encode()
        headers = {"Authorization": f"Bearer {await self._token()}", "Content-Type": "application/json"}
        response = await self._http.post(f"/api/v1/commands/{cmd_id}/ack", content=body, headers=headers)
        assert response.status_code == 204

    async def close(self) -> None:
        await self.channel.stop()
        await self._http.aclose()


@pytest.fixture
async def agent(
    app: FastAPI, base_url: str, family: Family, tmp_path: Path, clock: FixedClock
) -> AsyncIterator[AgentRig]:
    rig = AgentRig(app, family, base_url, tmp_path, clock)
    await rig.channel.start()
    for _ in range(300):  # the channel connects in the background
        if app.state.command_hub.is_connected(family.device_id):
            break
        await asyncio.sleep(0.01)
    else:
        raise AssertionError("the agent never connected")
    yield rig
    await rig.close()


async def _acked(db: Database, cmd_id: str) -> Command:
    for _ in range(300):
        async with db.sessions() as session:
            row = (await session.execute(select(Command).where(Command.id == uuid.UUID(cmd_id)))).scalar_one()
        if row.status == "acked":
            return row
        await asyncio.sleep(0.01)
    raise AssertionError("the command was never acknowledged")


async def test_f4_2_end_to_end_ws_loopback(
    call: Call, family: Family, open_session: OpenSession, agent: AgentRig, db: Database
) -> None:
    login: ParentLogin = await open_session(family.parent_id)
    started = time.monotonic()
    response = await call(
        "POST",
        f"/api/v1/devices/{family.device_id}/commands",
        json={"child_id": str(family.child_id), "kind": "add_minutes", "minutes": 15},
        headers=login.headers(),
        peer=PARENT_IP,
    )
    assert (response.status_code, response.json()["pushed"]) == (202, True)
    await asyncio.wait_for(agent.executed.wait(), 3)
    row = await _acked(db, response.json()["cmd_id"])
    assert time.monotonic() - started < 1.0  # POST → executed → acked, on loopback
    assert (row.result, row.code) == ("done", "")
    [event] = agent.received
    assert (event.kind, event.params) == ("add_minutes", {"minutes": 15})
    assert agent.acks == [(response.json()["cmd_id"], "done", "")]


async def test_f4_2_end_to_end_heartbeat_fallback(
    app: FastAPI, call: Call, family: Family, open_session: OpenSession, agent: AgentRig, db: Database
) -> None:
    """With the socket gone the same command reaches the agent in the heartbeat, runs once and is acked."""
    await agent.channel.stop()
    for _ in range(300):
        if not app.state.command_hub.is_connected(family.device_id):
            break
        await asyncio.sleep(0.01)
    login = await open_session(family.parent_id)
    sent = await call(
        "POST",
        f"/api/v1/devices/{family.device_id}/commands",
        json={"child_id": str(family.child_id), "kind": "lock"},
        headers=login.headers(),
        peer=PARENT_IP,
    )
    assert (sent.status_code, sent.json()["pushed"]) == (202, False)  # nobody connected: stays pending
    beat = {
        "device_id": str(family.device_id), "agent_version": "0.3.1", "policy_version": 0, "state": "ACTIVE",
        "used_today_sec": 0, "budget_used": {}, "outbox_len": 0, "mono_uptime_sec": 60, "wall_clock_skew_sec": 0,
        "flags": [],
    }  # fmt: skip
    headers = {"Authorization": f"Bearer {await agent._token()}"}
    [item] = (await call("POST", "/api/v1/heartbeat", json=beat, headers=headers)).json()["pending_commands"]
    await agent.intake.handle(SignedEnvelope.model_validate(item))
    row = await _acked(db, sent.json()["cmd_id"])
    assert (row.status, row.result) == ("acked", "done")
    assert [e.kind for e in agent.received] == ["lock"]
