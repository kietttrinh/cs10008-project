"""Parent routes of child requests (NT3, spec T-048 §3.5): the pending list with ETag, and the decision.

Owner: SV-Server · Task: T-048
"""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import TYPE_CHECKING, Any

import pytest
from ogk_server.api.problems import PROBLEM_JSON
from ogk_server.infra.models import ChildRequest, Command

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    import httpx
    from conftest import Family, OpenSession, ParentLogin, Seed
    from fastapi import FastAPI
    from ogk_core.protocol.messages import SignedEnvelope
    from ogk_server.infra.clock import FixedClock
    from ogk_server.infra.db import Database

    Call = Callable[..., Awaitable[httpx.Response]]

PARENT_IP = "198.51.100.61"


class RecordingPusher:
    def __init__(self) -> None:
        self.sent: list[tuple[uuid.UUID, SignedEnvelope]] = []

    def push(self, device_id: uuid.UUID, envelope: SignedEnvelope) -> bool:
        self.sent.append((device_id, envelope))
        return True


@pytest.fixture
def pusher(app: FastAPI) -> RecordingPusher:
    recording = RecordingPusher()
    app.state.command_pusher = recording
    return recording


@pytest.fixture
async def login(family: Family, open_session: OpenSession) -> ParentLogin:
    return await open_session(family.parent_id)


async def _request(db: Database, family: Family, clock: FixedClock, kind: str = "more_time", age: int = 0) -> uuid.UUID:
    eid = uuid.uuid4()
    fields: dict[str, Any] = {"minutes": 15, "reason": "homework"} if kind == "more_time" else {"subject": "a.example"}
    async with db.sessions() as session, session.begin():
        session.add(
            ChildRequest(
                eid=eid,
                child_id=family.child_id,
                device_id=family.device_id,
                kind=kind,
                created_at=clock.wall() - timedelta(minutes=age),
                **fields,
            )
        )
    return eid


def _list_path(child_id: uuid.UUID) -> str:
    return f"/api/v1/children/{child_id}/requests"


def _decision_path(child_id: uuid.UUID, request_id: uuid.UUID) -> str:
    return f"/api/v1/children/{child_id}/requests/{request_id}/decision"


async def _decide(
    call: Call, login: ParentLogin, family: Family, eid: uuid.UUID, decision: str = "approved", **headers: Any
) -> httpx.Response:
    return await call(
        "POST",
        _decision_path(family.child_id, eid),
        json={"decision": decision},
        headers=login.headers(**headers),
        peer=PARENT_IP,
    )


def _assert_problem(response: httpx.Response, status: int, code: str) -> None:
    assert response.status_code == status, response.text
    assert response.headers["content-type"] == PROBLEM_JSON
    assert response.json()["code"] == code


# ---- list ------------------------------------------------------------------------------------
async def test_nt3_parent_lists_pending_requests(
    call: Call, family: Family, login: ParentLogin, db: Database, clock: FixedClock
) -> None:
    old = await _request(db, family, clock, "wrong_block", age=5)
    new = await _request(db, family, clock)
    response = await call("GET", _list_path(family.child_id), headers=login.headers(), peer=PARENT_IP)
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    items = response.json()["items"]
    assert [i["id"] for i in items] == [str(old), str(new)]
    assert items[1] == {
        "id": str(new),
        "kind": "more_time",
        "subject": None,
        "minutes": 15,
        "reason": "homework",
        "created_at": items[1]["created_at"],
        "status": "pending",
    }


async def test_nt3_pending_list_etag_304(
    call: Call, family: Family, login: ParentLogin, db: Database, clock: FixedClock
) -> None:
    await _request(db, family, clock)
    first = await call("GET", _list_path(family.child_id), headers=login.headers(), peer=PARENT_IP)
    tag = first.headers["etag"]
    again = await call(
        "GET", _list_path(family.child_id), headers={**login.headers(), "If-None-Match": tag}, peer=PARENT_IP
    )
    assert (again.status_code, again.content, again.headers["etag"]) == (304, b"", tag)
    await _request(db, family, clock, "wrong_block")
    changed = await call(
        "GET", _list_path(family.child_id), headers={**login.headers(), "If-None-Match": tag}, peer=PARENT_IP
    )
    assert changed.status_code == 200 and changed.headers["etag"] != tag


async def test_nt3_pending_list_idor_404(call: Call, family: Family, seed: Seed, open_session: OpenSession) -> None:
    other = await seed()
    stranger = await open_session(other.parent_id)
    mine = await call("GET", _list_path(family.child_id), headers=stranger.headers(), peer=PARENT_IP)
    unknown = await call("GET", _list_path(uuid.uuid4()), headers=stranger.headers(), peer=PARENT_IP)
    _assert_problem(mine, 404, "not_found")
    assert mine.json() == unknown.json()
    assert (await call("GET", _list_path(family.child_id), peer=PARENT_IP)).status_code == 401


# ---- decision --------------------------------------------------------------------------------
async def test_nt3_decision_approve_200(
    call: Call, family: Family, login: ParentLogin, db: Database, clock: FixedClock, pusher: RecordingPusher
) -> None:
    eid = await _request(db, family, clock)
    response = await _decide(call, login, family, eid)
    assert response.status_code == 200, response.text
    body = response.json()
    assert (body["status"], body["pushed"]) == ("approved", True)
    async with db.sessions() as session:
        command = await session.get_one(Command, uuid.UUID(body["cmd_id"]))
    assert (command.kind, command.args) == ("add_minutes", {"minutes": 15, "request_id": str(eid)})
    assert [d for d, _ in pusher.sent] == [family.device_id]
    again = await _decide(call, login, family, eid)
    assert again.json() == {**body, "pushed": False}


async def test_nt3_decision_problems(
    call: Call, family: Family, login: ParentLogin, db: Database, clock: FixedClock, pusher: RecordingPusher
) -> None:
    eid = await _request(db, family, clock)
    await _decide(call, login, family, eid, "rejected")
    closed = await _decide(call, login, family, eid, "approved")
    _assert_problem(closed, 409, "request_closed")
    assert closed.json()["request_status"] == "rejected"
    bad = await call(
        "POST",
        _decision_path(family.child_id, eid),
        json={"decision": "maybe"},
        headers=login.headers(),
        peer=PARENT_IP,
    )
    _assert_problem(bad, 422, "invalid_request")
    _assert_problem(await _decide(call, login, family, uuid.uuid4()), 404, "not_found")


async def test_nt3_decision_requires_csrf(
    call: Call, family: Family, login: ParentLogin, db: Database, clock: FixedClock, pusher: RecordingPusher
) -> None:
    eid = await _request(db, family, clock)
    _assert_problem(await _decide(call, login, family, eid, csrf=None), 403, "csrf_failed")
    _assert_problem(await _decide(call, login, family, eid, origin="https://evil.example"), 403, "csrf_failed")
    assert pusher.sent == []


async def test_nt3_decision_idor_404(
    call: Call, family: Family, seed: Seed, open_session: OpenSession, db: Database, clock: FixedClock
) -> None:
    eid = await _request(db, family, clock)
    other = await seed()
    stranger = await open_session(other.parent_id)
    _assert_problem(await _decide(call, stranger, family, eid), 404, "not_found")
    as_own_child = await call(
        "POST",
        _decision_path(other.child_id, eid),
        json={"decision": "approved"},
        headers=stranger.headers(),
        peer=PARENT_IP,
    )
    _assert_problem(as_own_child, 404, "not_found")
