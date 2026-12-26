"""``POST /api/v1/devices/{did}/profiles`` over HTTP: one more child on a paired PC (F4.1, F4.5; spec T-110).

Owner: SV-Server · Task: T-110
"""

from __future__ import annotations

import asyncio
import json
import uuid
from dataclasses import replace
from datetime import timedelta
from typing import TYPE_CHECKING, Any

import pytest
from ogk_core.domain.schedule import Schedule
from ogk_core.protocol.messages import ProfileBindResponse, SignedEnvelope
from ogk_server.api.problems import PROBLEM_JSON
from ogk_server.infra.models import AuditLog, DeviceProfile, DeviceRemoval
from sqlalchemy import select
from websockets.asyncio.client import connect

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    import httpx
    from conftest import AddPolicy, AddSibling, Family, OpenSession, ParentLogin, Seed
    from fastapi import FastAPI
    from ogk_server.infra.clock import FixedClock
    from ogk_server.infra.db import Database

    Call = Callable[..., Awaitable[httpx.Response]]
    IssueCode = Callable[[Family], Awaitable[str]]

PARENT_IP = "198.51.100.60"


@pytest.fixture
async def login(family: Family, open_session: OpenSession) -> ParentLogin:
    return await open_session(family.parent_id)


@pytest.fixture
async def minh(db: Database, family: Family, add_sibling: AddSibling) -> Family:
    """The same family seen through a second child who is not bound to the PC yet."""
    child = await add_sibling(family)
    await _drop_binding(db, family.device_id, child)
    return replace(family, child_id=child)


async def _drop_binding(db: Database, device_id: uuid.UUID, child_id: uuid.UUID) -> None:
    async with db.sessions() as session, session.begin():
        await session.delete(await session.get(DeviceProfile, (device_id, child_id)))


def _bearer(app: FastAPI, device_id: uuid.UUID) -> dict[str, str]:
    return {"Authorization": f"Bearer {app.state.tokens.issue_access(device_id)}"}


async def _bind(
    call: Call, app: FastAPI, device_id: uuid.UUID, body: Any, path_id: uuid.UUID | str | None = None
) -> httpx.Response:
    raw = body if isinstance(body, bytes) else json.dumps(body).encode()
    headers = {**_bearer(app, device_id), "Content-Type": "application/json"}
    return await call("POST", f"/api/v1/devices/{path_id or device_id}/profiles", content=raw, headers=headers)


def _assert_problem(response: httpx.Response, status: int, code: str) -> None:
    assert response.status_code == status, response.text
    assert response.headers["content-type"] == PROBLEM_JSON
    assert response.json()["code"] == code


async def test_f4_1_bind_201_then_200_then_policy(
    app: FastAPI, call: Call, family: Family, minh: Family, issue_code: IssueCode, add_policy: AddPolicy
) -> None:
    await add_policy(minh.child_id, 1)
    policy = f"/api/v1/policy?child_id={minh.child_id}"
    assert (await call("GET", policy, headers=_bearer(app, family.device_id))).status_code == 404
    code = await issue_code(minh)
    first = await _bind(call, app, family.device_id, {"code": code.lower()})
    assert (first.status_code, first.headers["cache-control"]) == (201, "no-store")
    assert ProfileBindResponse.model_validate(first.json()).child_id == minh.child_id
    again = await _bind(call, app, family.device_id, {"code": code})
    assert (again.status_code, again.json()) == (200, first.json())
    assert (await call("GET", policy, headers=_bearer(app, family.device_id))).status_code == 200


async def test_f4_1_bind_refusals_are_problem_json(
    app: FastAPI, call: Call, family: Family, minh: Family, seed: Seed, issue_code: IssueCode,
    clock: FixedClock, db: Database,
) -> None:  # fmt: skip
    other = await seed()
    code, foreign = await issue_code(minh), await issue_code(other)
    _assert_problem(await _bind(call, app, family.device_id, {"code": foreign}), 404, "enroll_code_not_found")
    wrong_pc = await _bind(call, app, family.device_id, {"code": code}, path_id=other.device_id)
    _assert_problem(wrong_pc, 404, "not_found")
    clock.advance(timedelta(minutes=10))
    _assert_problem(await _bind(call, app, family.device_id, {"code": code}), 410, "enroll_code_expired")
    fresh = await issue_code(minh)
    assert (await _bind(call, app, family.device_id, {"code": fresh})).status_code == 201
    await _drop_binding(db, family.device_id, minh.child_id)
    clock.advance(timedelta(minutes=1))
    _assert_problem(await _bind(call, app, family.device_id, {"code": fresh}), 409, "enroll_code_used")


async def test_f4_1_bind_full_and_idle_pc(
    app: FastAPI, call: Call, family: Family, minh: Family, add_sibling: AddSibling, issue_code: IssueCode, db: Database
) -> None:
    siblings = [await add_sibling(family), await add_sibling(family)]
    code = await issue_code(minh)
    full = await _bind(call, app, family.device_id, {"code": code})
    _assert_problem(full, 409, "profile_limit")
    assert full.json()["limit"] == 3
    for child in (family.child_id, *siblings):
        await _drop_binding(db, family.device_id, child)
    _assert_problem(await _bind(call, app, family.device_id, {"code": code}), 409, "device_idle")


async def test_f4_5_bind_never_logs_the_code(
    app: FastAPI, call: Call, family: Family, minh: Family, issue_code: IssueCode, db: Database,
    capsys: pytest.CaptureFixture[str],
) -> None:  # fmt: skip
    """Not in a log line, an audit row or an error body, whether the bind works or the input is refused."""
    code = await issue_code(minh)
    typed = code.replace("-", "")
    bad = await _bind(call, app, family.device_id, {"code": code, "account": "minh"})
    _assert_problem(bad, 422, "invalid_request")
    assert (await _bind(call, app, family.device_id, {"code": code})).status_code == 201
    logged = capsys.readouterr().out
    async with db.sessions() as session:
        audited = str([(r.target, r.new_value) for r in await session.scalars(select(AuditLog))])
    assert "profile_bound" in logged
    for text in (bad.text, logged, audited):
        assert code not in text and typed not in text


async def test_f4_1_bind_needs_an_active_device_token(
    app: FastAPI, call: Call, family: Family, minh: Family, issue_code: IssueCode, seed: Seed, login: ParentLogin
) -> None:
    body = {"code": await issue_code(minh)}
    path = f"/api/v1/devices/{family.device_id}/profiles"
    _assert_problem(await call("POST", path, json=body), 401, "invalid_token")
    _assert_problem(await call("POST", path, json=body, headers=login.headers()), 401, "invalid_token")  # a cookie
    revoked = await seed(device_status="revoked")
    _assert_problem(await _bind(call, app, revoked.device_id, body), 401, "invalid_token")


async def test_f4_1_bind_malformed_device_id_is_422(app: FastAPI, call: Call, family: Family) -> None:
    response = await _bind(call, app, family.device_id, {"code": "K7QM2XPA"}, path_id="not-a-uuid")
    _assert_problem(response, 422, "invalid_request")


async def test_f4_5_bind_rate_limit(
    app: FastAPI, call: Call, family: Family, minh: Family, seed: Seed, issue_code: IssueCode
) -> None:
    """5 tries a minute per PC, malformed bodies included; another PC behind the same address is not slowed (D1)."""
    code = await issue_code(minh)
    assert [(await _bind(call, app, family.device_id, b"{")).status_code for _ in range(5)] == [422] * 5
    limited = await _bind(call, app, family.device_id, {"code": code})
    _assert_problem(limited, 429, "rate_limited")
    assert int(limited.headers["Retry-After"]) == 12
    other = await seed()
    again = await _bind(call, app, other.device_id, {"code": await issue_code(other)})
    assert (again.status_code, again.json()) == (200, {"child_id": str(other.child_id)})


async def test_f4_1_unbind_then_bind_again_sends_no_deprovision(
    app: FastAPI, call: Call, family: Family, minh: Family, issue_code: IssueCode, login: ParentLogin, db: Database
) -> None:
    """The parent changes their mind before the PC cleaned up; a later unbinding works as the first did."""
    assert (await _bind(call, app, family.device_id, {"code": await issue_code(minh)})).status_code == 201
    unbind = f"/api/v1/devices/{family.device_id}/profiles/{minh.child_id}"
    assert (await call("DELETE", unbind, headers=login.headers(), peer=PARENT_IP)).status_code == 204
    assert (await _bind(call, app, family.device_id, {"code": await issue_code(minh)})).status_code == 201
    beat = await _heartbeat(call, app, family, minh)
    assert (beat["pending_commands"], set(beat["latest_policy_versions"])) == (
        [], {str(family.child_id), str(minh.child_id)},
    )  # fmt: skip
    assert (await call("DELETE", unbind, headers=login.headers(), peer=PARENT_IP)).status_code == 204
    async with db.sessions() as session:
        assert [r.child_id for r in await session.scalars(select(DeviceRemoval))] == [minh.child_id]


async def _heartbeat(call: Call, app: FastAPI, family: Family, minh: Family) -> dict[str, Any]:
    body = {
        "device_id": str(family.device_id), "agent_version": "0.3.1", "policy_version": 0, "state": "ACTIVE",
        "used_today_sec": 0, "budget_used": {}, "outbox_len": 0, "mono_uptime_sec": 60, "wall_clock_skew_sec": 0,
        "flags": [], "active_child_id": str(family.child_id),
        "policy_versions": {str(family.child_id): 0, str(minh.child_id): 0},
    }  # fmt: skip
    response = await call("POST", "/api/v1/heartbeat", json=body, headers=_bearer(app, family.device_id))
    assert response.status_code == 200, response.text
    beat: dict[str, Any] = response.json()
    return beat


async def test_f4_2_nudge_reaches_a_child_bound_while_connected(
    app: FastAPI, base_url: str, call: Call, family: Family, minh: Family, issue_code: IssueCode, login: ParentLogin
) -> None:
    """The socket was opened for An only; Minh's first rule change must still arrive at once."""
    ws = await connect(base_url, additional_headers=_bearer(app, family.device_id), open_timeout=3)
    for _ in range(100):  # the hub registers right after accept()
        if app.state.command_hub.is_connected(family.device_id):
            break
        await asyncio.sleep(0.01)
    assert (await _bind(call, app, family.device_id, {"code": await issue_code(minh)})).status_code == 201
    night = Schedule.night_lock().to_b64()
    rules = {
        "base_version": 0,
        "quota_min": {"weekday": 90, "weekend": 150},
        "schedule": {"weekday": night, "weekend": night},
    }
    saved = await call(
        "PUT", f"/api/v1/children/{minh.child_id}/policy", json=rules, headers=login.headers(), peer=PARENT_IP
    )
    assert saved.status_code == 200, saved.text
    nudge = SignedEnvelope.model_validate_json(await asyncio.wait_for(ws.recv(), 3)).body
    assert (nudge["kind"], nudge["child_id"]) == ("refresh_policy", str(minh.child_id))
    await ws.close()


async def test_f4_1_bind_hub_failure_still_201(
    app: FastAPI, call: Call, family: Family, minh: Family, issue_code: IssueCode, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The commit is what counts: the heartbeat tells the PC about new versions anyway."""

    def broken(*_args: object) -> None:
        raise RuntimeError

    monkeypatch.setattr(app.state.command_hub, "remember_child", broken)
    assert (await _bind(call, app, family.device_id, {"code": await issue_code(minh)})).status_code == 201
