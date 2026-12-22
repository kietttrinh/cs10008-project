"""A child's request from the agent to the parent and back as a signed command over the WebSocket (spec T-048 §6).

Real Uvicorn on loopback and the ``websockets`` client for the push; the agent's ``POST /requests`` and the
parent's routes go through the same app in-process. Each test follows one outcome: approved, rejected,
expired.

Owner: SV-Server · Task: T-048
"""

from __future__ import annotations

import asyncio
import base64
import uuid
from collections.abc import AsyncIterator
from datetime import timedelta
from typing import TYPE_CHECKING, Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from ogk_core.crypto.signing import verify
from ogk_core.protocol.messages import CommandBody, SignedEnvelope
from ogk_server.application.expire_requests import ExpireRequests
from ogk_server.infra.models import AuditLog
from ogk_server.infra.uow import SqlUnitOfWork
from sqlalchemy import select
from structlog.testing import capture_logs
from websockets.asyncio.client import ClientConnection, connect

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    import httpx
    from conftest import Family, OpenSession, ParentLogin
    from fastapi import FastAPI
    from ogk_server.infra.clock import FixedClock
    from ogk_server.infra.db import Database

    Call = Callable[..., Awaitable[httpx.Response]]

PARENT_IP = "198.51.100.61"


def _agent_headers(app: FastAPI, family: Family) -> dict[str, str]:
    return {"Authorization": f"Bearer {app.state.tokens.issue_access(family.device_id)}"}


@pytest.fixture
async def ws(app: FastAPI, base_url: str, family: Family) -> AsyncIterator[ClientConnection]:
    connection = await connect(base_url, additional_headers=_agent_headers(app, family), open_timeout=3)
    for _ in range(100):  # the hub registers right after accept()
        if app.state.command_hub.is_connected(family.device_id):
            break
        await asyncio.sleep(0.01)
    else:
        raise AssertionError("the hub never saw the connection")
    yield connection
    await connection.close()


@pytest.fixture
async def login(family: Family, open_session: OpenSession) -> ParentLogin:
    return await open_session(family.parent_id)


async def _ask(call: Call, app: FastAPI, family: Family, eid: str, **body: Any) -> httpx.Response:
    payload = {"eid": eid, "child_id": str(family.child_id), **body}
    return await call("POST", "/api/v1/requests", json=payload, headers=_agent_headers(app, family))


async def _received(app: FastAPI, ws: ClientConnection) -> CommandBody:
    envelope = SignedEnvelope.model_validate_json(await asyncio.wait_for(ws.recv(), 3))
    pinned = {app.state.policy_kid: Ed25519PublicKey.from_public_bytes(base64.b64decode(app.state.server_pubkey))}
    return CommandBody.model_validate(verify(pinned, envelope))


async def _decide(call: Call, login: ParentLogin, family: Family, eid: str, decision: str) -> httpx.Response:
    path = f"/api/v1/children/{family.child_id}/requests/{eid}/decision"
    return await call("POST", path, json={"decision": decision}, headers=login.headers(), peer=PARENT_IP)


async def _pending_ids(call: Call, login: ParentLogin, family: Family) -> list[str]:
    response = await call(
        "GET", f"/api/v1/children/{family.child_id}/requests", headers=login.headers(), peer=PARENT_IP
    )
    assert response.status_code == 200
    return [item["id"] for item in response.json()["items"]]


async def test_nt3_end_to_end_more_time_approved(
    app: FastAPI, call: Call, family: Family, login: ParentLogin, ws: ClientConnection
) -> None:
    eid = str(uuid.uuid4())
    asked = await _ask(call, app, family, eid, kind="more_time", minutes=15, reason="homework")
    assert (asked.status_code, asked.json()) == (201, {"status": "pending"})
    assert await _pending_ids(call, login, family) == [eid]
    decided = await _decide(call, login, family, eid, "approved")
    assert (decided.status_code, decided.json()["status"], decided.json()["pushed"]) == (200, "approved", True)
    body = await _received(app, ws)
    assert (body.cmd_id, body.kind, body.child_id) == (decided.json()["cmd_id"], "add_minutes", str(family.child_id))
    assert (body.args.minutes, body.args.request_id) == (15, eid)
    again = await _ask(call, app, family, eid, kind="more_time", minutes=15, reason="homework")
    assert (again.status_code, again.json()) == (200, {"status": "approved", "minutes": 15})
    assert await _pending_ids(call, login, family) == []


async def test_nt3_end_to_end_wrong_block_rejected(
    app: FastAPI, call: Call, family: Family, login: ParentLogin, ws: ClientConnection
) -> None:
    eid = str(uuid.uuid4())
    asked = await _ask(call, app, family, eid, kind="wrong_block", subject="homework.example")
    assert asked.status_code == 201
    decided = await _decide(call, login, family, eid, "rejected")
    assert (decided.status_code, decided.json()["pushed"]) == (200, True)
    body = await _received(app, ws)
    assert (body.kind, body.args.request_id) == ("request_decided", eid)
    assert (body.args.decision, body.args.reason_code) == ("rejected", "by_parent")
    again = await _ask(call, app, family, eid, kind="wrong_block", subject="homework.example")
    assert again.json() == {"status": "rejected", "reason_code": "by_parent"}


async def test_nt3_end_to_end_more_time_expired(
    app: FastAPI, call: Call, family: Family, login: ParentLogin, ws: ClientConnection, db: Database, clock: FixedClock
) -> None:
    eid = str(uuid.uuid4())
    assert (await _ask(call, app, family, eid, kind="more_time", minutes=10, reason="other")).status_code == 201
    clock.advance(timedelta(minutes=30))
    state = app.state
    sweep = ExpireRequests(
        SqlUnitOfWork(db.sessions, clock),
        state.command_signer,
        state.command_pusher,
        state.field_cipher,
        clock,
    )
    assert (await sweep()).expired == 1
    body = await _received(app, ws)
    assert (body.kind, body.args.request_id) == ("request_decided", eid)
    assert (body.args.decision, body.args.reason_code) == ("rejected", "expired")
    again = await _ask(call, app, family, eid, kind="more_time", minutes=10, reason="other")
    assert again.json() == {"status": "rejected", "reason_code": "expired"}
    late = await _decide(call, login, family, eid, "approved")
    assert (late.status_code, late.json()["code"], late.json()["request_status"]) == (409, "request_closed", "rejected")


def _beat_body(family: Family) -> dict[str, Any]:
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


async def _pending_kinds(call: Call, app: FastAPI, family: Family) -> list[tuple[str, str]]:
    response = await call("POST", "/api/v1/heartbeat", json=_beat_body(family), headers=_agent_headers(app, family))
    assert response.status_code == 200
    bodies = [SignedEnvelope.model_validate(item).body for item in response.json()["pending_commands"]]
    return [(body["cmd_id"], body["kind"]) for body in bodies]


async def test_nt3_request_decided_redelivered_by_heartbeat_until_acked(
    app: FastAPI, call: Call, family: Family, login: ParentLogin
) -> None:
    """Review #142: with no WebSocket the answer rides every heartbeat until the agent acks it."""
    eid = str(uuid.uuid4())
    assert (await _ask(call, app, family, eid, kind="wrong_block", subject="homework.example")).status_code == 201
    decided = await _decide(call, login, family, eid, "rejected")
    assert (decided.status_code, decided.json()["pushed"]) == (200, False)
    cmd_id = decided.json()["cmd_id"]
    for _ in range(2):  # the same command each time, not a new one
        assert await _pending_kinds(call, app, family) == [(cmd_id, "request_decided")]
    ack = {"result": "rejected", "code": "unknown_kind"}  # what today's agent answers (spec T-048 D6)
    acked = await call("POST", f"/api/v1/commands/{cmd_id}/ack", json=ack, headers=_agent_headers(app, family))
    assert acked.status_code == 204
    assert await _pending_kinds(call, app, family) == []


async def test_nt3_subject_never_in_logs_audit_or_problems(
    app: FastAPI, call: Call, family: Family, login: ParentLogin, db: Database, clock: FixedClock
) -> None:
    """Review #142: the reported host is in the request row and the rule rows only (PRIVACY section 4)."""
    reported = "reported-host.example"
    with capture_logs() as logs:
        eids = [str(uuid.uuid4()) for _ in range(3)]
        for eid in eids:
            assert (await _ask(call, app, family, eid, kind="wrong_block", subject=reported)).status_code == 201
        clash = await _ask(call, app, family, eids[0], kind="wrong_block", subject="other-" + reported)
        assert clash.status_code == 409
        approved = await _decide(call, login, family, eids[0], "approved")
        rejected = await _decide(call, login, family, eids[1], "rejected")
        late = await _decide(call, login, family, eids[1], "approved")  # 409 request_closed
        clock.advance(timedelta(hours=24))
        state = app.state
        sweep = ExpireRequests(
            SqlUnitOfWork(db.sessions, clock), state.command_signer, state.command_pusher, state.field_cipher, clock
        )
        assert (await sweep()).expired == 1
    assert (approved.status_code, rejected.status_code, late.status_code) == (200, 200, 409)
    for response in (clash, approved, rejected, late):
        assert "reported-host" not in response.text
    assert "reported-host" not in repr(logs)
    async with db.read_sessions() as session:
        rows = (await session.execute(select(AuditLog).where(AuditLog.action.like("request.%")))).scalars().all()
    assert sorted(row.action for row in rows) == ["request.approved", "request.rejected"]
    assert all("reported-host" not in repr((row.target, row.old_value, row.new_value)) for row in rows)
