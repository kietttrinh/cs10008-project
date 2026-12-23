"""``GET /api/v1/children/{cid}/audit`` over HTTP (F4.4, spec T-047 §2.4).

Owner: SV-Server · Task: T-047
"""

from __future__ import annotations

import uuid
from typing import TYPE_CHECKING

import pytest
from ogk_server.api.problems import PROBLEM_JSON
from ogk_server.application.ports import Actor
from ogk_server.infra.audit import SqlAuditRepo
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    import httpx
    from conftest import Family, OpenSession, ParentLogin, Seed

    Call = Callable[..., Awaitable[httpx.Response]]

PARENT_IP = "198.51.100.50"


@pytest.fixture
async def login(family: Family, open_session: OpenSession) -> ParentLogin:
    return await open_session(family.parent_id)


def _path(child_id: uuid.UUID, query: str = "") -> str:
    return f"/api/v1/children/{child_id}/audit{query}"


async def _rows(db: Database, clock: FixedClock, family: Family, count: int) -> None:
    for _ in range(count):
        async with db.sessions() as session, session.begin():
            await SqlAuditRepo(session, clock).append(
                Actor.parent(family.parent_id), "203.0.113.7", "policy.quota_updated", f"child:{family.child_id}"
            )


def _assert_problem(response: httpx.Response, status: int, code: str) -> None:
    assert response.status_code == status, response.text
    assert response.headers["content-type"] == PROBLEM_JSON
    assert response.json()["code"] == code


async def test_f4_4_audit_route_ok(
    call: Call, family: Family, login: ParentLogin, db: Database, clock: FixedClock
) -> None:
    await _rows(db, clock, family, 3)
    response = await call("GET", _path(family.child_id, "?limit=2"), headers=login.headers(csrf=None), peer=PARENT_IP)
    assert response.status_code == 200, response.text
    assert response.headers["content-type"].startswith("application/json")
    assert response.headers["cache-control"] == "no-store"  # a family's change log is never cached
    body = response.json()
    assert set(body) == {"child_id", "entries", "chain_valid", "next_before_seq"}
    assert body["child_id"] == str(family.child_id) and body["chain_valid"] is True
    assert [e["seq"] for e in body["entries"]] == [3, 2] and body["next_before_seq"] == 2
    assert body["entries"][0]["action_code"] == "policy.quota_updated" and body["entries"][0]["ip"] == "203.0.113.7"
    older = await call("GET", _path(family.child_id, "?before_seq=2"), headers=login.headers(csrf=None), peer=PARENT_IP)
    assert [e["seq"] for e in older.json()["entries"]] == [1] and older.json()["next_before_seq"] is None


async def test_f4_4_audit_route_needs_no_csrf_token(call: Call, family: Family, login: ParentLogin) -> None:
    """GET is a safe method (04 §5.6): the session cookie is enough."""
    response = await call("GET", _path(family.child_id), headers={"Cookie": login.headers()["Cookie"]}, peer=PARENT_IP)
    assert response.status_code == 200


async def test_f4_4_audit_route_errors(call: Call, family: Family, login: ParentLogin, seed: Seed) -> None:
    stranger = await seed()
    headers = login.headers(csrf=None)
    _assert_problem(await call("GET", _path(family.child_id), peer=PARENT_IP), 401, "not_authenticated")
    _assert_problem(await call("GET", _path(stranger.child_id), headers=headers, peer=PARENT_IP), 404, "not_found")
    _assert_problem(await call("GET", _path(uuid.uuid4()), headers=headers, peer=PARENT_IP), 404, "not_found")
    for query in ("?limit=0", "?limit=101", "?limit=x", "?before_seq=0", "?before_seq=-3", "?foo=1"):
        response = await call("GET", _path(family.child_id, query), headers=headers, peer=PARENT_IP)
        _assert_problem(response, 422, "invalid_request")
    not_a_uuid = await call("GET", "/api/v1/children/not-a-uuid/audit", headers=headers, peer=PARENT_IP)
    _assert_problem(not_a_uuid, 422, "invalid_request")


async def test_f4_4_audit_route_is_limited_per_session(call: Call, family: Family, login: ParentLogin) -> None:
    for _ in range(60):
        assert (await call("GET", _path(family.child_id), headers=login.headers(), peer=PARENT_IP)).status_code == 200
    limited = await call("GET", _path(family.child_id), headers=login.headers(), peer=PARENT_IP)
    _assert_problem(limited, 429, "rate_limited")
    assert int(limited.headers["Retry-After"]) >= 1
