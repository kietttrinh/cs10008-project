"""``POST /api/v1/commands/{cmd_id}/ack``: always 204, only the caller's own row changes, first answer wins.

Owner: SV-Server · Task: T-044
"""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import TYPE_CHECKING, Any

import pytest
from ogk_server.api.problems import PROBLEM_JSON
from ogk_server.infra.models import Command
from sqlalchemy import select

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    import httpx
    from conftest import Family, Seed
    from fastapi import FastAPI
    from ogk_server.infra.clock import FixedClock
    from ogk_server.infra.db import Database

    Call = Callable[..., Awaitable[httpx.Response]]


async def _command(
    db: Database, family: Family, clock: FixedClock, *, age: int = 0, status: str = "pending"
) -> uuid.UUID:
    created = clock.wall() - timedelta(seconds=age)
    row = Command(
        device_id=family.device_id,
        child_id=family.child_id,
        kind="lock",
        created_by=family.parent_id,
        created_at=created,
        not_after=created + timedelta(minutes=5),
        status=status,
    )
    async with db.sessions() as session, session.begin():
        session.add(row)
        await session.flush()
        return row.id


async def _row(db: Database, cmd_id: uuid.UUID) -> Command:
    async with db.sessions() as session:
        return (await session.execute(select(Command).where(Command.id == cmd_id))).scalar_one()


async def _ack(
    call: Call, app: FastAPI, device_id: uuid.UUID, cmd_id: uuid.UUID | str, body: dict[str, Any] | None = None
) -> httpx.Response:
    headers = {"Authorization": f"Bearer {app.state.tokens.issue_access(device_id)}"}
    payload = {"result": "done", "code": ""} if body is None else body
    return await call("POST", f"/api/v1/commands/{cmd_id}/ack", json=payload, headers=headers)


async def test_f4_2_ack_done_first_wins(
    app: FastAPI, call: Call, db: Database, family: Family, clock: FixedClock
) -> None:
    cmd = await _command(db, family, clock)
    response = await _ack(call, app, family.device_id, cmd)
    assert (response.status_code, response.content) == (204, b"")
    row = await _row(db, cmd)
    assert (row.status, row.result, row.code, row.acked_at) == ("acked", "done", "", clock.wall())
    clock.advance(timedelta(seconds=3))
    assert (
        await _ack(call, app, family.device_id, cmd, {"result": "rejected", "code": "gate_closed"})
    ).status_code == 204
    row = await _row(db, cmd)
    assert (row.result, row.code) == ("done", "")  # the first answer stays


async def test_f4_2_ack_rejected_code(
    app: FastAPI, call: Call, db: Database, family: Family, clock: FixedClock
) -> None:
    cmd = await _command(db, family, clock)
    await _ack(call, app, family.device_id, cmd, {"result": "rejected", "code": "gate_closed"})
    row = await _row(db, cmd)
    assert (row.status, row.result, row.code) == ("acked", "rejected", "gate_closed")


async def test_f4_2_ack_other_device_untouched(
    app: FastAPI, call: Call, db: Database, family: Family, seed: Seed, clock: FixedClock
) -> None:
    other = await seed()
    cmd = await _command(db, family, clock)
    assert (await _ack(call, app, other.device_id, cmd)).status_code == 204  # same answer as a match
    assert (await _ack(call, app, family.device_id, uuid.uuid4())).status_code == 204  # unknown id too
    row = await _row(db, cmd)
    assert (row.status, row.result, row.acked_at) == ("pending", None, None)


async def test_f4_2_ack_after_expiry_recorded(
    app: FastAPI, call: Call, db: Database, family: Family, clock: FixedClock
) -> None:
    cmd = await _command(db, family, clock, age=900)  # long past not_after, still stored as pending
    assert (await _ack(call, app, family.device_id, cmd)).status_code == 204
    row = await _row(db, cmd)
    assert (row.status, row.result) == ("acked", "done")


@pytest.mark.parametrize(
    "body",
    [
        {"result": "done", "code": "", "extra": 1},
        {"result": "ok", "code": ""},
        {"result": "rejected", "code": "Gate-Closed"},
        {"result": "rejected", "code": "a" * 33},
        {"result": "done"},
        {"code": ""},
        {},
    ],
)
async def test_f4_2_ack_validation(
    app: FastAPI, call: Call, db: Database, family: Family, clock: FixedClock, body: dict[str, Any]
) -> None:
    cmd = await _command(db, family, clock)
    response = await _ack(call, app, family.device_id, cmd, body)
    assert response.status_code == 422, response.text
    assert response.headers["content-type"] == PROBLEM_JSON
    assert (await _row(db, cmd)).status == "pending"


async def test_f4_2_ack_needs_a_device_token(
    app: FastAPI, call: Call, db: Database, family: Family, clock: FixedClock
) -> None:
    cmd = await _command(db, family, clock)
    body = {"result": "done", "code": ""}
    assert (await call("POST", f"/api/v1/commands/{cmd}/ack", json=body)).status_code == 401
    bad = {"Authorization": "Bearer not.a.token"}
    assert (await call("POST", f"/api/v1/commands/{cmd}/ack", json=body, headers=bad)).status_code == 401
    assert (await _row(db, cmd)).status == "pending"


async def test_f4_2_ack_rate_limited_per_device(app: FastAPI, call: Call, family: Family, clock: FixedClock) -> None:
    unknown = uuid.uuid4()
    for _ in range(10):
        assert (await _ack(call, app, family.device_id, unknown)).status_code == 204
    response = await _ack(call, app, family.device_id, unknown)
    assert response.status_code == 429 and int(response.headers["retry-after"]) >= 1
    clock.advance(timedelta(seconds=3))
    assert (await _ack(call, app, family.device_id, unknown)).status_code == 204
