"""``POST /api/v1/devices/{did}/commands`` over HTTP (F4.2; spec T-044 §2 "Send").

Owner: SV-Server · Task: T-044
"""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import TYPE_CHECKING, Any

import pytest
from ogk_server.api.problems import PROBLEM_JSON
from ogk_server.infra.db import Database
from ogk_server.infra.models import AuditLog, Command
from sqlalchemy import func, select

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    import httpx
    from conftest import Family, OpenSession, ParentLogin, Seed
    from fastapi import FastAPI
    from ogk_core.protocol.messages import SignedEnvelope
    from ogk_server.infra.clock import FixedClock

    Call = Callable[..., Awaitable[httpx.Response]]

PARENT_IP = "198.51.100.60"


class RecordingPusher:
    def __init__(self) -> None:
        self.sent: list[tuple[uuid.UUID, SignedEnvelope]] = []
        self.result = True

    def push(self, device_id: uuid.UUID, envelope: SignedEnvelope) -> bool:
        self.sent.append((device_id, envelope))
        return self.result


@pytest.fixture
def pusher(app: FastAPI) -> RecordingPusher:
    recording = RecordingPusher()
    app.state.command_pusher = recording
    return recording


@pytest.fixture
async def login(family: Family, open_session: OpenSession) -> ParentLogin:
    return await open_session(family.parent_id)


def _path(device_id: uuid.UUID) -> str:
    return f"/api/v1/devices/{device_id}/commands"


async def _send(
    call: Call, login: ParentLogin, family: Family, body: dict[str, Any] | None = None, **headers: Any
) -> httpx.Response:
    payload = {"child_id": str(family.child_id), "kind": "lock"} if body is None else body
    return await call("POST", _path(family.device_id), json=payload, headers=login.headers(**headers), peer=PARENT_IP)


async def _count(db: Database, model: type) -> int:
    async with db.sessions() as session:
        return await session.scalar(select(func.count()).select_from(model)) or 0


def _assert_problem(response: httpx.Response, status: int, code: str) -> None:
    assert response.status_code == status, response.text
    assert response.headers["content-type"] == PROBLEM_JSON
    assert response.json()["code"] == code


async def test_f4_2_send_command_202_row_and_audit(
    call: Call, family: Family, login: ParentLogin, db: Database, pusher: RecordingPusher, clock: FixedClock
) -> None:
    response = await _send(call, login, family)
    assert response.status_code == 202, response.text
    body = response.json()
    assert set(body) == {"cmd_id", "not_after", "pushed"} and body["pushed"] is True
    assert body["not_after"] == (clock.wall() + timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    async with db.sessions() as session:
        row = (await session.execute(select(Command))).scalar_one()
        audit = (await session.execute(select(AuditLog))).scalar_one()
    assert (str(row.id), row.status, row.child_id, row.created_by) == (
        body["cmd_id"], "pending", family.child_id, family.parent_id,
    )  # fmt: skip
    assert (audit.action, audit.target) == ("command.issued", f"child:{family.child_id}")
    assert pusher.sent[0][0] == family.device_id and pusher.sent[0][1].body["cmd_id"] == body["cmd_id"]


async def test_f4_2_send_command_offline_device_is_still_202(
    call: Call, family: Family, login: ParentLogin, pusher: RecordingPusher
) -> None:
    pusher.result = False
    response = await _send(call, login, family)
    assert (response.status_code, response.json()["pushed"]) == (202, False)


async def test_f4_2_send_command_idor_404(
    call: Call, family: Family, login: ParentLogin, seed: Seed, db: Database, pusher: RecordingPusher
) -> None:
    other = await seed()
    revoked = await seed(device_status="revoked")
    mine_unbound = {"child_id": str(other.child_id), "kind": "lock"}
    for path, body in [
        (_path(other.device_id), {"child_id": str(other.child_id), "kind": "lock"}),  # someone else's device
        (_path(family.device_id), mine_unbound),  # my device, a child that is not bound to it
        (_path(uuid.uuid4()), {"child_id": str(family.child_id), "kind": "lock"}),
        (_path(revoked.device_id), {"child_id": str(revoked.child_id), "kind": "lock"}),
    ]:
        _assert_problem(await call("POST", path, json=body, headers=login.headers(), peer=PARENT_IP), 404, "not_found")
    assert (await _count(db, Command), await _count(db, AuditLog), pusher.sent) == (0, 0, [])


@pytest.mark.parametrize(
    "body",
    [
        {"kind": "add_minutes"},
        {"kind": "add_minutes", "minutes": 0},
        {"kind": "add_minutes", "minutes": 241},
        {"kind": "add_minutes", "minutes": "15"},
        {"kind": "add_minutes", "minutes": True},
        {"kind": "add_minutes", "minutes": 15.0},
        {"kind": "lock", "minutes": 15},
        {"kind": "unlock", "minutes": 0},
        {"kind": "purge"},
        {"kind": "refresh_policy"},
        {"kind": "reboot"},
        {"kind": "lock", "actor_display": "Bố"},  # the name never comes from the body
        {"kind": "lock", "extra": 1},
        {"kind": "lock", "child_id": "not-a-uuid"},
        {},
    ],
)
async def test_f4_2_send_command_validation(
    call: Call, family: Family, login: ParentLogin, db: Database, pusher: RecordingPusher, body: dict[str, Any]
) -> None:
    response = await _send(call, login, family, {"child_id": str(family.child_id), **body})
    assert response.status_code == 422, response.text
    assert (await _count(db, Command), pusher.sent) == (0, [])


@pytest.mark.parametrize(
    ("body", "args"),
    [
        ({"kind": "unlock"}, {}),
        ({"kind": "unlock", "minutes": 30}, {"minutes": 30}),
        ({"kind": "add_minutes", "minutes": 240}, {"minutes": 240}),
        ({"kind": "lock"}, {}),
    ],
)
async def test_f4_2_send_command_args_are_signed(
    call: Call, family: Family, login: ParentLogin, pusher: RecordingPusher, body: dict[str, Any], args: dict[str, int]
) -> None:
    response = await _send(call, login, family, {"child_id": str(family.child_id), **body})
    assert response.status_code == 202, response.text
    assert pusher.sent[0][1].body["args"] == args


async def test_f4_2_send_command_requires_csrf(call: Call, family: Family, login: ParentLogin, db: Database) -> None:
    body = {"child_id": str(family.child_id), "kind": "lock"}
    _assert_problem(await call("POST", _path(family.device_id), json=body, peer=PARENT_IP), 401, "not_authenticated")
    _assert_problem(await _send(call, login, family, csrf="wrong"), 403, "csrf_failed")
    _assert_problem(await _send(call, login, family, csrf=None), 403, "csrf_failed")
    _assert_problem(await _send(call, login, family, origin="https://evil.example"), 403, "csrf_failed")
    assert await _count(db, Command) == 0


async def test_f4_2_send_command_rate_limited_per_device(
    call: Call, family: Family, login: ParentLogin, pusher: RecordingPusher, clock: FixedClock
) -> None:
    for _ in range(5):
        assert (await _send(call, login, family)).status_code == 202
    response = await _send(call, login, family)
    _assert_problem(response, 429, "rate_limited")
    assert 1 <= int(response.headers["retry-after"]) <= 30
    clock.advance(timedelta(seconds=31))
    assert (await _send(call, login, family)).status_code == 202


# ---- GET /devices/{did}/commands/{cmd_id} -----------------------------------------------------
async def _status(call: Call, login: ParentLogin, device_id: uuid.UUID, cmd_id: str) -> httpx.Response:
    return await call("GET", f"/api/v1/devices/{device_id}/commands/{cmd_id}", headers=login.headers(), peer=PARENT_IP)


async def test_f4_2_command_status(
    app: FastAPI, call: Call, family: Family, login: ParentLogin, pusher: RecordingPusher, clock: FixedClock
) -> None:
    sent = (await _send(call, login, family, {"child_id": str(family.child_id), "kind": "unlock"})).json()
    body = (await _status(call, login, family.device_id, sent["cmd_id"])).json()
    created = clock.wall().strftime("%Y-%m-%dT%H:%M:%SZ")
    assert body == {
        "cmd_id": sent["cmd_id"], "kind": "unlock", "status": "pending", "result": None, "code": None,
        "created_at": created, "acked_at": None, "not_after": sent["not_after"],
    }  # fmt: skip
    device_token = {"Authorization": f"Bearer {app.state.tokens.issue_access(family.device_id)}"}
    ack = {"result": "rejected", "code": "gate_closed"}
    assert (
        await call("POST", f"/api/v1/commands/{sent['cmd_id']}/ack", json=ack, headers=device_token)
    ).status_code == 204
    done = (await _status(call, login, family.device_id, sent["cmd_id"])).json()
    assert (done["status"], done["result"], done["code"], done["acked_at"]) == (
        "acked",
        "rejected",
        "gate_closed",
        created,
    )


async def test_f4_2_command_status_expired_is_computed(
    call: Call, family: Family, login: ParentLogin, pusher: RecordingPusher, clock: FixedClock
) -> None:
    sent = (await _send(call, login, family)).json()
    clock.advance(timedelta(minutes=5))
    assert (await _status(call, login, family.device_id, sent["cmd_id"])).json()["status"] == "expired"


async def test_f4_2_command_status_other_parent_404(
    call: Call, family: Family, login: ParentLogin, seed: Seed, open_session: OpenSession, pusher: RecordingPusher
) -> None:
    sent = (await _send(call, login, family)).json()
    other = await seed()
    other_login = await open_session(other.parent_id)
    _assert_problem(await _status(call, other_login, family.device_id, sent["cmd_id"]), 404, "not_found")
    _assert_problem(
        await _status(call, other_login, other.device_id, sent["cmd_id"]), 404, "not_found"
    )  # right owner, wrong device
    _assert_problem(await _status(call, login, family.device_id, str(uuid.uuid4())), 404, "not_found")
    assert (
        await call("GET", f"/api/v1/devices/{family.device_id}/commands/{sent['cmd_id']}", peer=PARENT_IP)
    ).status_code == 401


async def test_f4_2_send_command_foreign_404_does_not_consume_bucket(
    call: Call, family: Family, login: ParentLogin, seed: Seed, open_session: OpenSession, pusher: RecordingPusher
) -> None:
    """Another parent's refused requests must not use up the real parent's per-device tokens."""
    stranger = await seed()
    stranger_login = await open_session(stranger.parent_id)
    body = {"child_id": str(stranger.child_id), "kind": "lock"}
    for _ in range(8):
        response = await call(
            "POST", _path(family.device_id), json=body, headers=stranger_login.headers(), peer=PARENT_IP
        )
        _assert_problem(response, 404, "not_found")
    assert (await _send(call, login, family)).status_code == 202
