"""GET /api/v1/notices end to end: what the child's PC gets, and nothing more (NT5, T-108).

Owner: SV-Server · Task: T-108
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

import pytest
from fastapi import FastAPI
from ogk_core.protocol.messages import ChildNoticesPage
from ogk_server.api.problems import PROBLEM_JSON
from ogk_server.application.heartbeat import CLOCK_TAMPER_AUDIT
from ogk_server.application.ingest_events import EVENT_QUOTA_AUDIT
from ogk_server.application.ports import Actor
from ogk_server.application.profiles import PROFILE_UNBOUND
from ogk_server.infra.audit import SqlAuditRepo
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import AuditLog, Device, DeviceProfile
from sqlalchemy import delete, func, select, update
from structlog.testing import capture_logs

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    import httpx
    from conftest import AddSibling, Family, HoldWriteLock, Seed

    Call = Callable[..., Awaitable[httpx.Response]]

URL = "/api/v1/notices"
PARENT_IP = "198.51.100.23"


def _bearer(app: FastAPI, device_id: uuid.UUID) -> dict[str, str]:
    return {"Authorization": f"Bearer {app.state.tokens.issue_access(device_id)}"}


async def _get(call: Call, app: FastAPI, device_id: uuid.UUID, query: str = "") -> httpx.Response:
    return await call("GET", f"{URL}{query}", headers=_bearer(app, device_id))


def _assert_problem(response: httpx.Response, status: int, code: str) -> None:
    assert response.status_code == status, response.text
    assert response.headers["content-type"] == PROBLEM_JSON
    assert response.json()["code"] == code


@pytest.fixture
async def bound(db: Database, clock: FixedClock, family: Family) -> Family:
    """The family, its binding stamped with the test clock (the seeder uses the real time)."""
    async with db.sessions() as session, session.begin():
        await session.execute(update(DeviceProfile).values(created_at=clock.wall()))
    return family


async def _append(db: Database, clock: FixedClock, actor: Actor, target: str, action: str, **new: Any) -> None:
    ip = PARENT_IP if actor.role == "parent" else None
    async with db.sessions() as session, session.begin():
        await SqlAuditRepo(session, clock).append(actor, ip, action, target, None, new or None)
    clock.advance(timedelta(seconds=1))


async def _three_notices(db: Database, clock: FixedClock, family: Family) -> None:
    parent, pc = Actor.parent(family.parent_id), f"device:{family.device_id}"
    await _append(db, clock, Actor.system(), pc, CLOCK_TAMPER_AUDIT)
    await _append(db, clock, Actor.system(), pc, EVENT_QUOTA_AUDIT)
    removed = {"device_id": str(uuid.uuid4()), "device_idle": False}
    await _append(db, clock, parent, f"child:{family.child_id}", PROFILE_UNBOUND, **removed)


async def test_nt5_notices_200_newest_first_with_a_time_and_a_code_only(
    app: FastAPI, call: Call, db: Database, clock: FixedClock, bound: Family
) -> None:
    """The exact body: no seq, IP, account, name, target, device id or stored value."""
    await _three_notices(db, clock, bound)
    response = await _get(call, app, bound.device_id, f"?child_id={bound.child_id}&limit=50")
    assert response.status_code == 200, response.text
    assert response.headers["Cache-Control"] == "no-store"
    assert response.json() == {
        "entries": [
            {"ts": "2026-11-29T09:15:04Z", "action_code": "device.profile_unbound"},
            {"ts": "2026-11-29T09:15:03Z", "action_code": "device.event_quota_exceeded"},
            {"ts": "2026-11-29T09:15:02Z", "action_code": "device.clock_tamper_detected"},
        ]
    }
    page = ChildNoticesPage.model_validate_json(response.content)  # what the agent parses
    assert page.entries[-1].ts == datetime(2026, 11, 29, 9, 15, 2, tzinfo=UTC)


async def test_nt5_a_reported_clock_change_becomes_a_notice(app: FastAPI, call: Call, bound: Family) -> None:
    """Through the real heartbeat, so the code the server writes is the code this route selects."""
    beat = {
        "device_id": str(bound.device_id),
        "agent_version": "0.3.1",
        "policy_version": 0,
        "state": "ACTIVE",
        "used_today_sec": 0,
        "outbox_len": 0,
        "mono_uptime_sec": 1,
        "wall_clock_skew_sec": 0,
        "flags": ["clock_tamper"],
    }
    sent = await call("POST", "/api/v1/heartbeat", json=beat, headers=_bearer(app, bound.device_id))
    assert sent.status_code == 200, sent.text
    entries = (await _get(call, app, bound.device_id)).json()["entries"]
    assert [entry["action_code"] for entry in entries] == ["device.clock_tamper_detected"]


async def test_nt5_no_notice_is_an_empty_list(app: FastAPI, call: Call, bound: Family) -> None:
    """``entries`` is always there: the agent refuses ``{}``."""
    response = await _get(call, app, bound.device_id)
    assert (response.status_code, response.json()) == (200, {"entries": []})


async def test_nt5_notices_limit_keeps_the_newest(
    app: FastAPI, call: Call, db: Database, clock: FixedClock, bound: Family
) -> None:
    await _three_notices(db, clock, bound)
    entries = (await _get(call, app, bound.device_id, "?limit=1")).json()["entries"]
    assert [entry["action_code"] for entry in entries] == [PROFILE_UNBOUND]


async def test_nt5_notices_of_a_child_not_bound_here_are_one_404(
    app: FastAPI, call: Call, bound: Family, seed: Seed
) -> None:
    other = await seed()
    answers = [await _get(call, app, bound.device_id, f"?child_id={cid}") for cid in (other.child_id, uuid.uuid4())]
    for answer in answers:
        _assert_problem(answer, 404, "child_not_bound")
    assert answers[0].content == answers[1].content


async def test_nt5_notices_need_a_binding_not_just_the_same_family(
    app: FastAPI, call: Call, db: Database, clock: FixedClock, bound: Family, add_sibling: AddSibling
) -> None:
    """A sibling who only uses another PC, and a child removed from a PC a sibling still uses: the same 404."""
    async with db.sessions() as session, session.begin():
        pc = Device(parent_id=bound.parent_id, fingerprint_hash=uuid.uuid4().hex * 2, agent_pubkey=b"k" * 32)
        session.add(pc)
        await session.flush()
        second_pc = pc.id
    elsewhere = await add_sibling(bound, second_pc)
    await add_sibling(bound)  # stays on the first PC, so it is not idle
    for child in (elsewhere, bound.child_id):
        await _append(db, clock, Actor.system(), f"child:{child}", PROFILE_UNBOUND)
    async with db.sessions() as session, session.begin():
        pair = (DeviceProfile.device_id == bound.device_id, DeviceProfile.child_id == bound.child_id)
        await session.execute(delete(DeviceProfile).where(*pair))
    asked = (elsewhere, bound.child_id, uuid.uuid4())
    answers = [await _get(call, app, bound.device_id, f"?child_id={child}") for child in asked]
    for answer in answers:
        _assert_problem(answer, 404, "child_not_bound")
    assert len({answer.content for answer in answers}) == 1


async def test_nt5_notices_name_the_child_on_a_shared_pc(
    app: FastAPI, call: Call, bound: Family, add_sibling: AddSibling
) -> None:
    sibling = await add_sibling(bound)
    _assert_problem(await _get(call, app, bound.device_id), 400, "child_id_required")
    assert (await _get(call, app, bound.device_id, f"?child_id={sibling}")).status_code == 200


@pytest.mark.parametrize(
    "query",
    [
        "limit=0",
        "limit=51",
        "limit=x",
        "limit=5&limit=6",
        "child_id=",
        "child_id=not-a-uuid",
        "child_id={cid}&child_id={cid}",
        "child_id={cid}&before_seq=1",
    ],
)
async def test_nt5_notices_refuse_any_other_query(app: FastAPI, call: Call, bound: Family, query: str) -> None:
    response = await _get(call, app, bound.device_id, f"?{query.format(cid=bound.child_id)}")
    _assert_problem(response, 422, "invalid_request")
    assert "before_seq" not in response.text  # the client's own key is never echoed


async def test_nt5_notices_need_the_token_of_an_active_pc(app: FastAPI, call: Call, seed: Seed) -> None:
    _assert_problem(await call("GET", URL), 401, "invalid_token")
    _assert_problem(await call("GET", URL, headers={"Authorization": "Bearer x.y.z"}), 401, "invalid_token")
    revoked = await seed(device_status="revoked")
    _assert_problem(await _get(call, app, revoked.device_id), 401, "invalid_token")


async def test_nt5_notices_are_rate_limited_per_pc(
    app: FastAPI, call: Call, clock: FixedClock, bound: Family, seed: Seed
) -> None:
    """Burst 3, then one per 10 s; malformed queries count, and the policy bucket is another one."""
    other = await seed()
    assert (await _get(call, app, bound.device_id, "?limit=0")).status_code == 422
    for _ in range(2):
        assert (await _get(call, app, bound.device_id)).status_code == 200
    limited = await _get(call, app, bound.device_id)
    _assert_problem(limited, 429, "rate_limited")
    assert limited.headers["Retry-After"] == "10"
    assert (await _get(call, app, other.device_id)).status_code == 200
    policy = await call("GET", "/api/v1/policy", headers=_bearer(app, bound.device_id))
    _assert_problem(policy, 404, "no_policy")  # not 429
    clock.advance(timedelta(seconds=10))
    assert (await _get(call, app, bound.device_id)).status_code == 200


async def test_nt5_reading_notices_writes_nothing_and_never_waits(
    app: FastAPI, call: Call, db: Database, clock: FixedClock, bound: Family, hold_write_lock: HoldWriteLock
) -> None:
    await _three_notices(db, clock, bound)
    async with hold_write_lock():
        assert (await asyncio.wait_for(_get(call, app, bound.device_id), 2.0)).status_code == 200
    async with db.sessions() as session:
        assert await session.scalar(select(func.count()).select_from(AuditLog)) == 3


@pytest.mark.parametrize("log_level", ["DEBUG"])
async def test_nt5_notices_log_the_pc_and_a_count_only(
    app: FastAPI, call: Call, db: Database, clock: FixedClock, bound: Family
) -> None:
    await _three_notices(db, clock, bound)
    with capture_logs() as events:
        await _get(call, app, bound.device_id, f"?child_id={bound.child_id}")
    assert events == [
        {"event": "notices_served", "log_level": "debug", "device_id": str(bound.device_id), "rows": 3},
    ]
