"""``DELETE /api/v1/devices/{did}/profiles/{cid}`` over HTTP (F4.1; spec T-094 "Unbinding").

Owner: SV-Server · Task: T-094
"""

from __future__ import annotations

import uuid
from typing import TYPE_CHECKING, Any

import pytest
from ogk_server.api.problems import PROBLEM_JSON
from ogk_server.infra.db import Database
from ogk_server.infra.models import AuditLog, Device, DeviceProfile, DeviceRemoval
from ogk_server.infra.ws_hub import AgentConnection
from sqlalchemy import func, select

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    import httpx
    from conftest import AddSibling, Family, OpenSession, ParentLogin, Seed
    from fastapi import FastAPI
    from ogk_core.protocol.messages import SignedEnvelope
    from ogk_server.infra.clock import FixedClock

    Call = Callable[..., Awaitable[httpx.Response]]

PARENT_IP = "198.51.100.60"


class RecordingPusher:
    def __init__(self) -> None:
        self.sent: list[tuple[uuid.UUID, SignedEnvelope]] = []

    def push(self, device_id: uuid.UUID, envelope: SignedEnvelope) -> bool:
        self.sent.append((device_id, envelope))
        return True


class BrokenPusher:
    def push(self, device_id: uuid.UUID, envelope: SignedEnvelope) -> bool:
        raise ConnectionResetError


class IdleSocket:
    async def send_text(self, data: str) -> None:
        return None

    async def close(self, code: int = 1000) -> None:
        return None


@pytest.fixture
def pusher(app: FastAPI) -> RecordingPusher:
    recording = RecordingPusher()
    app.state.command_pusher = recording
    return recording


@pytest.fixture
async def login(family: Family, open_session: OpenSession) -> ParentLogin:
    return await open_session(family.parent_id)


def _path(device_id: uuid.UUID | str, child_id: uuid.UUID | str) -> str:
    return f"/api/v1/devices/{device_id}/profiles/{child_id}"


async def _unbind(
    call: Call, login: ParentLogin, device_id: uuid.UUID, child_id: uuid.UUID, **headers: Any
) -> httpx.Response:
    return await call("DELETE", _path(device_id, child_id), headers=login.headers(**headers), peer=PARENT_IP)


async def _count(db: Database, model: type) -> int:
    async with db.sessions() as session:
        return await session.scalar(select(func.count()).select_from(model)) or 0


def _assert_problem(response: httpx.Response, status: int, code: str) -> None:
    assert response.status_code == status, response.text
    assert response.headers["content-type"] == PROBLEM_JSON
    assert response.json()["code"] == code


async def test_f4_1_unbind_records_removal_and_pushes(
    app: FastAPI,
    call: Call,
    family: Family,
    login: ParentLogin,
    db: Database,
    pusher: RecordingPusher,
    add_sibling: AddSibling,
) -> None:
    sibling = await add_sibling(family)
    app.state.command_hub.register(AgentConnection(family.device_id, (family.child_id, sibling), IdleSocket()))
    response = await _unbind(call, login, family.device_id, sibling)
    assert (response.status_code, response.content) == (204, b"")
    async with db.sessions() as session:
        bound = set((await session.scalars(select(DeviceProfile.child_id))).all())
        removal = (await session.execute(select(DeviceRemoval))).scalar_one()
        audit = (await session.execute(select(AuditLog))).scalar_one()
    assert bound == {family.child_id}  # the sibling's binding only
    assert (removal.device_id, removal.child_id, removal.done_at) == (family.device_id, sibling, None)
    assert (audit.action, audit.target) == ("device.profile_unbound", f"child:{sibling}")
    ((device_id, envelope),) = pusher.sent
    assert (device_id, envelope.body["kind"], envelope.body["cmd_id"]) == (
        family.device_id, "deprovision", str(removal.last_cmd_id),
    )  # fmt: skip
    assert app.state.command_hub.devices_of(sibling) == []
    assert app.state.command_hub.devices_of(family.child_id) == [family.device_id]


async def test_f4_1_unbind_foreign_or_unbound_is_404(
    call: Call, family: Family, login: ParentLogin, seed: Seed, db: Database, pusher: RecordingPusher
) -> None:
    other = await seed()
    async with db.sessions() as session, session.begin():
        revoked = Device(parent_id=family.parent_id, fingerprint_hash="f" * 64, agent_pubkey=b"k" * 32)
        revoked.status = "revoked"
        session.add(revoked)
    for device_id, child_id in [
        (other.device_id, other.child_id),  # someone else's device
        (family.device_id, other.child_id),  # my device, a child that is not bound to it
        (uuid.uuid4(), family.child_id),  # unknown device
        (revoked.id, family.child_id),  # my revoked device
    ]:
        _assert_problem(await _unbind(call, login, device_id, child_id), 404, "not_found")
    assert (await _count(db, DeviceRemoval), await _count(db, AuditLog), pusher.sent) == (0, 0, [])
    assert (await _unbind(call, login, family.device_id, family.child_id)).status_code == 204
    _assert_problem(await _unbind(call, login, family.device_id, family.child_id), 404, "not_found")  # again
    assert (await _count(db, DeviceRemoval), await _count(db, AuditLog), len(pusher.sent)) == (1, 1, 1)


async def test_f4_1_unbind_requires_session_and_csrf(
    call: Call, family: Family, login: ParentLogin, db: Database
) -> None:
    path = _path(family.device_id, family.child_id)
    _assert_problem(await call("DELETE", path, peer=PARENT_IP), 401, "not_authenticated")
    for headers in ({"csrf": "wrong"}, {"csrf": None}, {"origin": "https://evil.example"}):
        _assert_problem(await _unbind(call, login, family.device_id, family.child_id, **headers), 403, "csrf_failed")
    assert (await _count(db, DeviceProfile), await _count(db, DeviceRemoval)) == (1, 0)


async def test_f4_1_unbind_malformed_id_is_422(call: Call, family: Family, login: ParentLogin) -> None:
    response = await call("DELETE", _path("not-a-uuid", family.child_id), headers=login.headers(), peer=PARENT_IP)
    _assert_problem(response, 422, "invalid_request")


async def test_f4_1_unbind_rate_limited_per_ip(call: Call, family: Family) -> None:
    path = _path(family.device_id, family.child_id)
    for _ in range(300):
        assert (await call("DELETE", path, peer=PARENT_IP)).status_code == 401
    _assert_problem(await call("DELETE", path, peer=PARENT_IP), 429, "rate_limited")


async def test_f4_1_unbind_push_failure_still_204(
    app: FastAPI, call: Call, family: Family, login: ParentLogin, db: Database
) -> None:
    """The commit is what counts: a push that raises is logged and the heartbeat delivers the command."""
    app.state.command_pusher = BrokenPusher()
    app.state.command_hub.register(AgentConnection(family.device_id, (family.child_id,), IdleSocket()))
    assert (await _unbind(call, login, family.device_id, family.child_id)).status_code == 204
    assert await _count(db, DeviceRemoval) == 1
    assert app.state.command_hub.devices_of(family.child_id) == []  # forgotten even though the push raised


async def test_f4_1_last_unbind_makes_device_idle_end_to_end(
    app: FastAPI, call: Call, family: Family, login: ParentLogin, clock: FixedClock, pusher: RecordingPusher
) -> None:
    """Idle PC: empty policy map + its deprovision, no policy, events refused, no command can be sent."""
    assert (await _unbind(call, login, family.device_id, family.child_id)).status_code == 204
    bearer = {"Authorization": f"Bearer {app.state.tokens.issue_access(family.device_id)}"}
    beat = await call("POST", "/api/v1/heartbeat", json=_heartbeat(family), headers=bearer)
    assert beat.status_code == 200, beat.text
    assert beat.json()["latest_policy_versions"] == {}
    assert [c["body"]["kind"] for c in beat.json()["pending_commands"]] == ["deprovision"]
    policy = await call("GET", f"/api/v1/policy?child_id={family.child_id}", headers=bearer)
    assert policy.status_code == 404
    event = _event(family, clock)
    events = await call("POST", "/api/v1/events:batch", json={"events": [event]}, headers=bearer)
    assert (events.status_code, events.json()["rejected"]) == (200, [event["eid"]])
    lock = {"child_id": str(family.child_id), "kind": "lock"}
    sent = await call(
        "POST", f"/api/v1/devices/{family.device_id}/commands", json=lock, headers=login.headers(), peer=PARENT_IP
    )
    _assert_problem(sent, 404, "not_found")


def _heartbeat(family: Family) -> dict[str, Any]:
    return {
        "device_id": str(family.device_id),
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


def _event(family: Family, clock: FixedClock) -> dict[str, Any]:
    return {
        "eid": str(uuid.uuid4()),
        "ts": clock.wall().isoformat(),
        "device_id": str(family.device_id),
        "child_id": str(family.child_id),
        "type": "app_start",
        "subject": "notepad.exe",
        "duration_sec": 0,
        "policy_id": str(uuid.uuid4()),
    }


async def test_f4_1_unbind_heartbeat_ack_revokes_end_to_end(
    app: FastAPI, call: Call, family: Family, login: ParentLogin, pusher: RecordingPusher
) -> None:
    """Unbind → the heartbeat carries the command → ack ``done`` → the PC's next request is 401, socket 4403."""
    conn = AgentConnection(family.device_id, (family.child_id,), IdleSocket())
    app.state.command_hub.register(conn)
    assert (await _unbind(call, login, family.device_id, family.child_id)).status_code == 204
    bearer = {"Authorization": f"Bearer {app.state.tokens.issue_access(family.device_id)}"}
    beat = await call("POST", "/api/v1/heartbeat", json=_heartbeat(family), headers=bearer)
    (command,) = beat.json()["pending_commands"]
    ack = {"result": "done", "code": ""}
    acked = await call("POST", f"/api/v1/commands/{command['body']['cmd_id']}/ack", json=ack, headers=bearer)
    assert acked.status_code == 204
    assert (await call("POST", "/api/v1/heartbeat", json=_heartbeat(family), headers=bearer)).status_code == 401
    assert conn.closing and not app.state.command_hub.is_connected(family.device_id)
