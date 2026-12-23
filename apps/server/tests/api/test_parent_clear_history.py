"""``DELETE /api/v1/children/{cid}/data`` over HTTP: "Delete all my child's data" (F3.4, spec T-046).

Owner: SV-Server · Task: T-046
"""

from __future__ import annotations

import uuid
from typing import TYPE_CHECKING, Any

import pytest
from ogk_server.api.problems import PROBLEM_JSON
from ogk_server.infra.db import Database
from ogk_server.infra.models import AuditLog, HistoryPurge, UsageEvent
from sqlalchemy import func, select

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    import httpx
    from conftest import AddHistory, Family, OpenSession, ParentLogin, Seed
    from fastapi import FastAPI
    from ogk_core.protocol.messages import SignedEnvelope
    from ogk_server.infra.clock import FixedClock

    Call = Callable[..., Awaitable[httpx.Response]]

PARENT_IP = "198.51.100.61"


class RecordingPusher:
    def __init__(self) -> None:
        self.sent: list[tuple[uuid.UUID, SignedEnvelope]] = []

    def push(self, device_id: uuid.UUID, envelope: SignedEnvelope) -> bool:
        self.sent.append((device_id, envelope))
        return True


class BrokenPusher:
    def push(self, device_id: uuid.UUID, envelope: SignedEnvelope) -> bool:
        raise ConnectionResetError


@pytest.fixture
def pusher(app: FastAPI) -> RecordingPusher:
    recording = RecordingPusher()
    app.state.command_pusher = recording
    return recording


@pytest.fixture
async def login(family: Family, open_session: OpenSession) -> ParentLogin:
    return await open_session(family.parent_id)


def _path(child_id: uuid.UUID | str) -> str:
    return f"/api/v1/children/{child_id}/data"


async def _clear(call: Call, login: ParentLogin, child_id: uuid.UUID | str, **headers: Any) -> httpx.Response:
    return await call("DELETE", _path(child_id), headers=login.headers(**headers), peer=PARENT_IP)


async def _count(db: Database, model: type) -> int:
    async with db.sessions() as session:
        return await session.scalar(select(func.count()).select_from(model)) or 0


def _assert_problem(response: httpx.Response, status: int, code: str) -> None:
    assert response.status_code == status, response.text
    assert response.headers["content-type"] == PROBLEM_JSON
    assert response.json()["code"] == code


async def test_f3_4_clear_route_deletes_and_pushes(
    call: Call,
    family: Family,
    login: ParentLogin,
    db: Database,
    clock: FixedClock,
    pusher: RecordingPusher,
    add_history: AddHistory,
) -> None:
    await add_history(family, at=clock.wall(), events=2)
    response = await _clear(call, login, family.child_id)
    assert (response.status_code, response.json()) == (202, {"devices": 1})
    assert await _count(db, UsageEvent) == 0
    async with db.sessions() as session:
        purge = (await session.execute(select(HistoryPurge))).scalar_one()
        audit = (await session.execute(select(AuditLog))).scalar_one()
    assert (audit.action, audit.target, audit.ip) == ("child.history_deleted", f"child:{family.child_id}", PARENT_IP)
    ((device_id, envelope),) = pusher.sent
    assert (device_id, envelope.body["kind"], envelope.body["cmd_id"]) == (
        family.device_id, "purge", str(purge.last_cmd_id),
    )  # fmt: skip


async def test_f3_4_clear_other_family_404(
    call: Call, family: Family, login: ParentLogin, seed: Seed, db: Database, clock: FixedClock,
    add_history: AddHistory, pusher: RecordingPusher,
) -> None:  # fmt: skip
    other = await seed()
    await add_history(other, at=clock.wall())
    for child_id in (other.child_id, uuid.uuid4()):
        _assert_problem(await _clear(call, login, child_id), 404, "not_found")
    assert (await _count(db, UsageEvent), await _count(db, HistoryPurge), await _count(db, AuditLog)) == (1, 0, 0)
    assert pusher.sent == []


async def test_f3_4_clear_needs_csrf_and_origin(
    call: Call, family: Family, login: ParentLogin, db: Database, clock: FixedClock, add_history: AddHistory
) -> None:
    await add_history(family, at=clock.wall())
    _assert_problem(await call("DELETE", _path(family.child_id), peer=PARENT_IP), 401, "not_authenticated")
    for headers in ({"csrf": "wrong"}, {"csrf": None}, {"origin": "https://evil.example"}, {"origin": None}):
        _assert_problem(await _clear(call, login, family.child_id, **headers), 403, "csrf_failed")
    assert (await _count(db, UsageEvent), await _count(db, HistoryPurge)) == (1, 0)


async def test_f3_4_clear_malformed_id_is_422(call: Call, login: ParentLogin) -> None:
    _assert_problem(await _clear(call, login, "not-a-uuid"), 422, "invalid_request")


async def test_f3_4_clear_twice_is_202_again(
    call: Call, family: Family, login: ParentLogin, db: Database, pusher: RecordingPusher
) -> None:
    assert (await _clear(call, login, family.child_id)).status_code == 202
    assert (await _clear(call, login, family.child_id)).status_code == 202
    assert (await _count(db, HistoryPurge), await _count(db, AuditLog), len(pusher.sent)) == (1, 2, 2)
    assert pusher.sent[0][1].body["cmd_id"] != pusher.sent[1][1].body["cmd_id"]


async def test_f3_4_clear_push_failure_still_202(
    app: FastAPI, call: Call, family: Family, login: ParentLogin, db: Database
) -> None:
    app.state.command_pusher = BrokenPusher()
    response = await _clear(call, login, family.child_id)
    assert (response.status_code, response.json()) == (202, {"devices": 1})
    assert await _count(db, HistoryPurge) == 1  # the heartbeat delivers it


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


async def test_f3_4_clear_heartbeat_ack_reopens_uploads_end_to_end(
    app: FastAPI, call: Call, family: Family, login: ParentLogin, clock: FixedClock, db: Database,
    pusher: RecordingPusher,
) -> None:  # fmt: skip
    """Clear → uploads refused → the heartbeat carries the purge → ack ``done`` → uploads accepted again."""
    assert (await _clear(call, login, family.child_id)).status_code == 202
    bearer = {"Authorization": f"Bearer {app.state.tokens.issue_access(family.device_id)}"}
    old = _event(family, clock)  # still in the PC's outbox
    refused = await call("POST", "/api/v1/events:batch", json={"events": [old]}, headers=bearer)
    assert (refused.status_code, refused.json()["rejected"]) == (200, [old["eid"]])
    beat = await call("POST", "/api/v1/heartbeat", json=_heartbeat(family), headers=bearer)
    (command,) = beat.json()["pending_commands"]
    assert command == pusher.sent[0][1].model_dump(mode="json")  # the same bytes as the push
    ack = {"result": "done", "code": ""}
    acked = await call("POST", f"/api/v1/commands/{command['body']['cmd_id']}/ack", json=ack, headers=bearer)
    assert acked.status_code == 204
    assert await _count(db, HistoryPurge) == 0
    new = _event(family, clock)
    accepted = await call("POST", "/api/v1/events:batch", json={"events": [new]}, headers=bearer)
    assert accepted.json()["accepted"] == [new["eid"]]
    assert (await call("POST", "/api/v1/heartbeat", json=_heartbeat(family), headers=bearer)).json()[
        "pending_commands"
    ] == []
