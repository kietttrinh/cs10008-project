"""POST /api/v1/heartbeat end to end: token → device, snapshot stored, 403/401/422/429 (F4.6).

Owner: SV-Server · Task: T-012
"""

from __future__ import annotations

import base64
import json
import re
import uuid
from datetime import timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest
from fastapi import FastAPI
from ogk_core.protocol.messages import HeartbeatResponse
from ogk_server.api.problems import PROBLEM_JSON
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import AuditLog, Device, DeviceProfile
from sqlalchemy import select
from structlog.testing import capture_logs

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    import httpx
    from conftest import AddPolicy, Family, Seed

    Call = Callable[..., Awaitable[httpx.Response]]

CLIENT_FIXTURE = Path(__file__).resolve().parents[4] / "packages/ogk_core/tests/fixtures/heartbeat_t014.json"
UTC_Z = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?Z$")


def _body(device_id: uuid.UUID | str, /, **overrides: Any) -> dict[str, Any]:
    """A heartbeat as the agent's SyncClient sends it (T-014)."""
    return {
        "device_id": str(device_id),
        "agent_version": "0.3.1",
        "policy_version": 1,
        "state": "ACTIVE",
        "used_today_sec": 3600,
        "budget_used": {"game": 1200},
        "outbox_len": 0,
        "mono_uptime_sec": 7200,
        "wall_clock_skew_sec": -3,
        "flags": [],
    } | overrides


def _bearer(app: FastAPI, device_id: uuid.UUID) -> dict[str, str]:
    return {"Authorization": f"Bearer {app.state.tokens.issue_access(device_id)}"}


async def _beat(call: Call, app: FastAPI, device_id: uuid.UUID, /, **overrides: Any) -> httpx.Response:
    return await call("POST", "/api/v1/heartbeat", json=_body(device_id, **overrides), headers=_bearer(app, device_id))


async def _row(db: Database, device_id: uuid.UUID) -> Device:
    async with db.sessions() as session:
        return await session.get_one(Device, device_id)


def _assert_problem(response: httpx.Response, status: int, code: str) -> None:
    assert response.status_code == status, response.text
    assert response.headers["content-type"] == PROBLEM_JSON
    assert response.json()["code"] == code


# --- 200 -------------------------------------------------------------------------------------


async def test_f4_6_heartbeat_200(
    app: FastAPI, call: Call, db: Database, clock: FixedClock, family: Family, add_policy: AddPolicy
) -> None:
    await add_policy(family.child_id, 3)
    response = await _beat(call, app, family.device_id, flags=["tray_unavailable"])
    assert response.status_code == 200, response.text
    assert response.headers["content-type"] == "application/json"
    assert response.json() == {
        "server_time": response.json()["server_time"],
        "latest_policy_version": 3,
        "pending_commands": [],
        "contract": 2,  # every response carries it (T-084 §3.2); an older agent ignores it
    }  # no next_heartbeat_sec: the agent keeps its own 55 ± 5 s jitter
    row = await _row(db, family.device_id)
    assert (row.agent_version, row.last_flags) == ("0.3.1", ["tray_unavailable"])
    async with db.sessions() as session:
        stored = await session.scalar(
            select(DeviceProfile.last_policy_version).where(DeviceProfile.device_id == family.device_id)
        )
    assert stored == 1  # on the binding (T-094)


async def test_f4_6_server_time_is_fresh_utc_z(app: FastAPI, call: Call, clock: FixedClock, family: Family) -> None:
    for _ in range(2):
        clock.advance(timedelta(seconds=55))
        response = await _beat(call, app, family.device_id)
        server_time = response.json()["server_time"]
        assert UTC_Z.match(server_time)
        assert HeartbeatResponse.model_validate_json(response.content).server_time == clock.wall()  # never cached


@pytest.mark.parametrize("flag", ["policy_invalid", "policy_cache_error", "state_corrupt", "state_tampered"])
async def test_f4_6_heartbeat_with_client_flags_is_200(app: FastAPI, call: Call, family: Family, flag: str) -> None:
    """The agent raises these today but filters them out (`_WIRE_FLAGS`) until this server is deployed."""
    assert (await _beat(call, app, family.device_id, flags=[flag])).status_code == 200


async def test_f1_5_clock_tamper_over_http_is_audited(app: FastAPI, call: Call, db: Database, family: Family) -> None:
    for _ in range(2):
        assert (await _beat(call, app, family.device_id, flags=["clock_tamper"])).status_code == 200
    async with db.sessions() as session:
        rows = (await session.scalars(select(AuditLog).where(AuditLog.action == "device.clock_tamper_detected"))).all()
    assert [row.target for row in rows] == [f"device:{family.device_id}"]


async def test_f4_6_client_t014_heartbeat_fixture_is_200(app: FastAPI, call: Call, family: Family) -> None:
    """The exact bytes the Client's SyncClient (PR #59) sends, with this device's id: the server accepts them."""
    sent = json.loads(CLIENT_FIXTURE.read_text(encoding="utf-8"))
    sent["device_id"] = str(family.device_id)  # the agent sends its own id, the one in its token
    response = await call("POST", "/api/v1/heartbeat", json=sent, headers=_bearer(app, family.device_id))
    assert response.status_code == 200, response.text


# --- 401 / 403 -------------------------------------------------------------------------------


async def test_f4_6_heartbeat_naming_another_device_is_403(
    app: FastAPI, call: Call, db: Database, family: Family, seed: Seed
) -> None:
    other = await seed()
    response = await call(
        "POST", "/api/v1/heartbeat", json=_body(other.device_id), headers=_bearer(app, family.device_id)
    )
    _assert_problem(response, 403, "device_mismatch")
    for device_id in (family.device_id, other.device_id):
        assert (await _row(db, device_id)).last_seen is None


async def test_f4_6_heartbeat_without_a_token_is_401(call: Call, family: Family) -> None:
    response = await call("POST", "/api/v1/heartbeat", json=_body(family.device_id))
    _assert_problem(response, 401, "invalid_token")
    assert response.headers["WWW-Authenticate"] == 'Bearer error="invalid_token"'


async def test_f4_6_heartbeat_of_a_revoked_device_is_401(app: FastAPI, call: Call, seed: Seed) -> None:
    family = await seed(device_status="revoked")
    _assert_problem(await _beat(call, app, family.device_id), 401, "invalid_token")


async def test_f4_6_revoked_device_rejected_immediately_despite_cache(
    app: FastAPI, call: Call, issue_code: Any, family: Family
) -> None:
    """Pair, beat (now cached), then a thief replays the old refresh token: the next beat is refused."""
    pairing = {
        "code": await issue_code(family),
        "fingerprint_hash": "f" * 64,
        "agent_pubkey": base64.b64encode(b"k" * 32).decode(),
    }
    paired = (await call("POST", "/api/v1/enroll", json=pairing)).json()
    device_id = uuid.UUID(paired["device_id"])
    headers = {"Authorization": f"Bearer {paired['access_token']}"}
    beat = {"json": _body(device_id), "headers": headers}
    assert (await call("POST", "/api/v1/heartbeat", **beat)).status_code == 200
    refresh = {"json": {"refresh_token": paired["refresh_token"]}}
    assert (await call("POST", "/api/v1/token/refresh", **refresh)).status_code == 200
    assert (await call("POST", "/api/v1/token/refresh", **refresh)).status_code == 401  # reuse: device revoked
    _assert_problem(await call("POST", "/api/v1/heartbeat", **beat), 401, "invalid_token")


# --- 422 -------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "overrides",
    [
        {"screenshot": "x"},
        {"flags": ["dns_port_taken"]},
        {"flags": ["clock_tamper", "clock_tamper"]},
        {"flags": ["clock_tamper"] * 17},
        {"budget_used": {f"cat_{i}": 1 for i in range(65)}},
        {"budget_used": {"Game": 1}},
        {"budget_used": {"game": 86_401}},
        {"used_today_sec": -1},
        {"policy_version": 2**31},
        {"wall_clock_skew_sec": 2**31},
        {"agent_version": "1.0 beta"},
        {"device_id": "not-a-uuid"},
    ],
    ids=[
        "unknown field",
        "unknown flag",
        "duplicate flag",
        "17 flags",
        "65 budgets",
        "bad category",
        "budget over a day",
        "negative time",
        "policy_version over int32",
        "skew over int32",
        "bad agent_version",
        "bad device_id",
    ],
)
async def test_f4_6_heartbeat_rejects_unbounded_fields(
    app: FastAPI, call: Call, db: Database, family: Family, overrides: dict[str, Any]
) -> None:
    _assert_problem(await _beat(call, app, family.device_id, **overrides), 422, "invalid_request")
    assert (await _row(db, family.device_id)).last_seen is None


# --- 429 -------------------------------------------------------------------------------------


async def test_f4_6_heartbeat_rate_limited_per_device(
    app: FastAPI, call: Call, clock: FixedClock, family: Family, seed: Seed
) -> None:
    """Bucket of 12/min, burst 6 (§8 Q4): the agent's 10 s retry while the WebSocket is down still fits."""
    for _ in range(6):
        assert (await _beat(call, app, family.device_id)).status_code == 200
    limited = await _beat(call, app, family.device_id)
    _assert_problem(limited, 429, "rate_limited")
    assert limited.headers["Retry-After"] == "5"
    other = await seed()
    assert (await _beat(call, app, other.device_id)).status_code == 200  # same IP, another device
    clock.advance(timedelta(seconds=5))
    assert (await _beat(call, app, family.device_id)).status_code == 200


async def test_f4_6_agent_retrying_every_10_s_is_never_limited(
    app: FastAPI, call: Call, clock: FixedClock, family: Family
) -> None:
    for _ in range(30):
        assert (await _beat(call, app, family.device_id)).status_code == 200
        clock.advance(timedelta(seconds=10))


async def test_f4_6_invalid_heartbeats_count_towards_the_limit(app: FastAPI, call: Call, family: Family) -> None:
    for _ in range(6):
        assert (await _beat(call, app, family.device_id, flags=["nope"])).status_code == 422
    assert (await _beat(call, app, family.device_id)).status_code == 429


async def test_f4_6_malformed_json_counts_towards_the_limit(app: FastAPI, call: Call, family: Family) -> None:
    """The token is checked and the bucket used before the body is read (review T-012 sec #2)."""
    garbage = {"content": "{not json", "headers": _bearer(app, family.device_id) | {"content-type": "application/json"}}
    for _ in range(6):
        assert (await call("POST", "/api/v1/heartbeat", **garbage)).status_code == 422
    assert (await _beat(call, app, family.device_id)).status_code == 429


@pytest.mark.parametrize(
    "authorization", [None, "Bearer not.a.jwt", "Basic dXNlcjpwYXNz"], ids=["no token", "bad token", "basic"]
)
async def test_f4_6_heartbeat_unauthenticated_malformed_json_is_401(call: Call, authorization: str | None) -> None:
    """An unauthenticated client never gets its body parsed: 401 before 422."""
    headers = {"content-type": "application/json"} | ({"Authorization": authorization} if authorization else {})
    response = await call("POST", "/api/v1/heartbeat", content="{not json", headers=headers)
    _assert_problem(response, 401, "invalid_token")
    assert response.headers["WWW-Authenticate"] == 'Bearer error="invalid_token"'


# --- Logs ------------------------------------------------------------------------------------


@pytest.mark.parametrize("log_level", ["DEBUG"])
async def test_f4_6_heartbeat_logs_ids_only(
    app: FastAPI, call: Call, family: Family, caplog: pytest.LogCaptureFixture
) -> None:
    """1 440 heartbeats a day per device: DEBUG only, and never the usage it reports."""
    with capture_logs() as events:
        await _beat(call, app, family.device_id, budget_used={"secret_category": 1234})
    assert [(e["event"], e["log_level"]) for e in events] == [("heartbeat_recorded", "debug")]
    assert events[0]["device_id"] == str(family.device_id)
    assert "secret_category" not in repr(events) + caplog.text


async def test_f4_6_heartbeat_writes_no_log_at_the_default_level(app: FastAPI, call: Call, family: Family) -> None:
    """At ``OGK_LOG_LEVEL=INFO`` (the default) the DEBUG line per heartbeat is not written (T-050)."""
    with capture_logs() as events:
        await _beat(call, app, family.device_id)
    assert events == []


# --- Revision 2: several profiles (spec T-012 §2, T-084 §3.2) -------------------------------


async def test_f4_6_single_profile_heartbeat_over_http_has_no_map(
    app: FastAPI, call: Call, family: Family, add_policy: AddPolicy
) -> None:
    """The body the agent on main sends gets today's three keys plus ``contract``, which it ignores; no map."""
    await add_policy(family.child_id, 2)
    sent = json.loads(CLIENT_FIXTURE.read_text(encoding="utf-8")) | {"device_id": str(family.device_id)}
    response = await call("POST", "/api/v1/heartbeat", json=sent, headers=_bearer(app, family.device_id))
    assert response.status_code == 200, response.text
    assert set(response.json()) == {"server_time", "latest_policy_version", "pending_commands", "contract"}
    assert response.json()["latest_policy_version"] == 2


async def test_f4_6_heartbeat_map_lists_bound_children_over_http(
    app: FastAPI, call: Call, family: Family, add_policy: AddPolicy
) -> None:
    """With the shim the one bound child is the paired one; a child the request names but is not bound is ignored."""
    await add_policy(family.child_id, 4)
    stranger = str(uuid.uuid4())
    response = await _beat(
        call,
        app,
        family.device_id,
        active_child_id=str(family.child_id),
        policy_versions={str(family.child_id): 1, stranger: 9},
    )
    assert response.status_code == 200, response.text
    assert response.json()["latest_policy_versions"] == {str(family.child_id): 4}
    assert response.json()["latest_policy_version"] == 4


async def test_f4_6_active_child_null_with_the_map_gives_version_0(
    app: FastAPI, call: Call, family: Family, add_policy: AddPolicy
) -> None:
    await add_policy(family.child_id, 4)
    response = await _beat(call, app, family.device_id, active_child_id=None, policy_versions={str(family.child_id): 4})
    assert response.json()["latest_policy_version"] == 0
    assert response.json()["latest_policy_versions"] == {str(family.child_id): 4}


@pytest.mark.parametrize(
    "changes",
    [
        {"policy_versions": {str(uuid.uuid4()): 1, str(uuid.uuid4()): 1, str(uuid.uuid4()): 1, str(uuid.uuid4()): 1}},
        {"policy_versions": {"not-a-uuid": 1}},
        {"policy_versions": {str(uuid.uuid4()): "5"}},
        {"policy_versions": {str(uuid.uuid4()): -1}},
        {"active_child_id": "nope"},
    ],
    ids=["over-cap", "key-not-uuid", "string-version", "negative", "active-not-uuid"],
)
async def test_f4_6_heartbeat_map_bounds(app: FastAPI, call: Call, db: Database, family: Family, changes: Any) -> None:
    response = await _beat(call, app, family.device_id, policy_version=7, **changes)
    assert response.status_code == 422
    assert (await _row(db, family.device_id)).agent_version is None  # nothing was written
