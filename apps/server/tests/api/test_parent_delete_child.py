"""``DELETE /api/v1/children/{cid}`` over HTTP: delete a child's profile (F4.1, spec T-111).

Owner: SV-Server · Task: T-111
"""

from __future__ import annotations

import re
import uuid
from typing import TYPE_CHECKING, Any

import pytest
from ogk_server.api.problems import PROBLEM_JSON
from ogk_server.application.children import MAX_CHILDREN
from ogk_server.infra.db import Database
from ogk_server.infra.models import AuditLog, Child, DeviceProfile, DeviceRemoval
from ogk_server.infra.retention_repos import SqlHistoryRepo
from ogk_server.infra.ws_hub import AgentConnection
from sqlalchemy import func, select

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    import httpx
    from conftest import AddSibling, Family, OpenSession, ParentLogin, Seed
    from fastapi import FastAPI
    from ogk_core.protocol.messages import SignedEnvelope

    Call = Callable[..., Awaitable[httpx.Response]]

PARENT_IP = "198.51.100.62"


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


def _path(child_id: uuid.UUID | str) -> str:
    return f"/api/v1/children/{child_id}"


async def _delete(call: Call, login: ParentLogin, child_id: uuid.UUID | str, **headers: Any) -> httpx.Response:
    return await call("DELETE", _path(child_id), headers=login.headers(**headers), peer=PARENT_IP)


async def _count(db: Database, model: type) -> int:
    async with db.sessions() as session:
        return await session.scalar(select(func.count()).select_from(model)) or 0


def _assert_problem(response: httpx.Response, status: int, code: str) -> None:
    assert response.status_code == status, response.text
    assert response.headers["content-type"] == PROBLEM_JSON
    assert response.json()["code"] == code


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


async def test_f4_1_delete_child_removes_the_profile(
    app: FastAPI, call: Call, family: Family, login: ParentLogin, add_sibling: AddSibling, pusher: RecordingPusher
) -> None:
    sibling = await add_sibling(family)
    app.state.command_hub.register(AgentConnection(family.device_id, (family.child_id, sibling), IdleSocket()))
    response = await _delete(call, login, family.child_id)
    assert (response.status_code, response.json()) == (202, {"devices": 1})
    page = await call("GET", "/children", headers=login.headers(), peer=PARENT_IP)
    assert re.findall(r'data-child-card data-child-id="([^"]+)"', page.text) == [str(sibling)]
    assert "Hồ sơ đã xóa, gỡ lúc" in page.text
    ((device_id, envelope),) = pusher.sent
    assert (device_id, envelope.body["kind"], envelope.body["child_id"]) == (
        family.device_id, "deprovision", str(family.child_id),
    )  # fmt: skip
    assert app.state.command_hub.devices_of(family.child_id) == []
    assert app.state.command_hub.devices_of(sibling) == [family.device_id]


async def test_f4_1_delete_foreign_child_is_404(
    call: Call, family: Family, login: ParentLogin, seed: Seed, db: Database, pusher: RecordingPusher
) -> None:
    other = await seed()
    for child_id in (other.child_id, uuid.uuid4()):
        _assert_problem(await _delete(call, login, child_id), 404, "not_found")
    assert (await _count(db, Child), await _count(db, DeviceProfile), await _count(db, AuditLog)) == (2, 2, 0)
    assert pusher.sent == []
    assert (await _delete(call, login, family.child_id)).status_code == 202
    _assert_problem(await _delete(call, login, family.child_id), 404, "not_found")  # a repeat: already gone


async def test_f5_delete_child_needs_session_and_csrf(
    call: Call, family: Family, login: ParentLogin, db: Database
) -> None:
    _assert_problem(await call("DELETE", _path(family.child_id), peer=PARENT_IP), 401, "not_authenticated")
    for headers in ({"csrf": "wrong"}, {"csrf": None}, {"origin": "https://evil.example"}, {"origin": None}):
        _assert_problem(await _delete(call, login, family.child_id, **headers), 403, "csrf_failed")
    assert (await _delete(call, login, "not-a-uuid")).status_code == 422
    assert (await _count(db, Child), await _count(db, DeviceRemoval)) == (1, 0)


async def test_f4_1_delete_child_push_failure_still_202(
    app: FastAPI, call: Call, family: Family, login: ParentLogin, db: Database
) -> None:
    app.state.command_pusher = BrokenPusher()
    assert (await _delete(call, login, family.child_id)).status_code == 202
    assert (await _count(db, Child), await _count(db, DeviceRemoval)) == (0, 1)  # the heartbeat delivers it


async def test_f4_1_delete_only_child_makes_the_pc_idle(
    app: FastAPI, call: Call, family: Family, login: ParentLogin, pusher: RecordingPusher
) -> None:
    """Delete → the next heartbeat carries the command → ack ``done`` → the PC is revoked (T-094)."""
    assert (await _delete(call, login, family.child_id)).status_code == 202
    bearer = {"Authorization": f"Bearer {app.state.tokens.issue_access(family.device_id)}"}
    beat = await call("POST", "/api/v1/heartbeat", json=_heartbeat(family), headers=bearer)
    assert beat.json()["latest_policy_versions"] == {}
    (command,) = beat.json()["pending_commands"]
    assert command["body"]["kind"] == "deprovision"
    ack = {"result": "done", "code": ""}
    acked = await call("POST", f"/api/v1/commands/{command['body']['cmd_id']}/ack", json=ack, headers=bearer)
    assert acked.status_code == 204
    assert (await call("POST", "/api/v1/heartbeat", json=_heartbeat(family), headers=bearer)).status_code == 401
    page = await call("GET", "/children", headers=login.headers(), peer=PARENT_IP)
    assert re.findall(r'data-child-card data-child-id="([^"]+)"', page.text) == []
    assert "Đang chờ máy dọn dữ liệu" not in page.text


async def test_f4_5_delete_child_voids_its_codes(
    app: FastAPI, call: Call, family: Family, login: ParentLogin, add_sibling: AddSibling, pusher: RecordingPusher
) -> None:
    await add_sibling(family)  # keeps the PC paired, so only the code can be the reason
    html = (await call("GET", "/children", headers=login.headers(), peer=PARENT_IP)).text
    match = re.search(r'data-consent-version="([^"]+)"', html)
    assert match is not None
    consent = match.group(1)
    body = {"child_id": str(family.child_id), "consent_version": consent, "child_consent_confirmed": True}
    issued = await call("POST", "/api/v1/enroll-codes", json=body, headers=login.headers(), peer=PARENT_IP)
    assert issued.status_code == 201, issued.text
    assert (await _delete(call, login, family.child_id)).status_code == 202
    bearer = {"Authorization": f"Bearer {app.state.tokens.issue_access(family.device_id)}"}
    bound = await call(
        "POST", f"/api/v1/devices/{family.device_id}/profiles", json={"code": issued.json()["code"]}, headers=bearer
    )
    _assert_problem(bound, 404, "enroll_code_not_found")


async def test_f4_1_delete_child_frees_a_slot(
    call: Call, family: Family, login: ParentLogin, add_sibling: AddSibling, db: Database, pusher: RecordingPusher
) -> None:
    for _ in range(MAX_CHILDREN - 1):
        await add_sibling(family)
    new = {"display_name": "An", "birth_year": 2016, "child_consent_confirmed": True}
    full = await call("POST", "/api/v1/children", json=new, headers=login.headers(), peer=PARENT_IP)
    _assert_problem(full, 409, "child_limit")
    assert (await _delete(call, login, family.child_id)).status_code == 202
    created = await call("POST", "/api/v1/children", json=new, headers=login.headers(), peer=PARENT_IP)
    assert created.status_code == 201, created.text


async def test_f4_1_unfinished_deletion_is_not_a_success(
    call: Call, family: Family, login: ParentLogin, db: Database, monkeypatch: pytest.MonkeyPatch,
    pusher: RecordingPusher,
) -> None:  # fmt: skip
    async def broken(*_args: object) -> int:
        raise ConnectionResetError

    with monkeypatch.context() as patch:
        patch.setattr(SqlHistoryRepo, "delete_cleared_events", broken)
        with pytest.raises(ConnectionResetError):  # the test transport re-raises what Uvicorn answers as a 500
            await _delete(call, login, family.child_id)
    assert (await _count(db, Child), len(pusher.sent)) == (1, 1)  # the PC was told: that part is committed
    assert (await _delete(call, login, family.child_id)).status_code == 202
    assert await _count(db, Child) == 0
