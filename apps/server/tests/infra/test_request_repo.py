"""SqlRequestRepo: idempotent insert, one pending `more_time` per child, ownership, conditional decision.

Owner: SV-Server · Task: T-048
"""

from __future__ import annotations

import asyncio
import uuid
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

import pytest
from ogk_server.application.ports import (
    Actor,
    DeviceRecord,
    NewCommand,
    NewRequest,
    NotFound,
    RequestPending,
    StoredRequest,
)
from ogk_server.infra.db import Database
from ogk_server.infra.models import DeviceProfile
from ogk_server.infra.repositories import SqlCommandRepo, SqlRequestRepo
from sqlalchemy import delete

if TYPE_CHECKING:  # conftest is not importable at runtime under --import-mode=importlib
    from conftest import Family, Seed

NOW = datetime(2026, 12, 22, 10, 0, 0, tzinfo=UTC)


def _device(family: Family) -> DeviceRecord:
    return DeviceRecord(id=family.device_id, parent_id=family.parent_id, status="active")


def _more_time(family: Family, *, eid: uuid.UUID | None = None, age_min: int = 0) -> NewRequest:
    return NewRequest(
        eid=eid or uuid.uuid4(),
        child_id=family.child_id,
        kind="more_time",
        subject=None,
        minutes=15,
        reason="homework",
        created_at=NOW - timedelta(minutes=age_min),
    )


def _report(family: Family, *, age_min: int = 0, subject: str = "games.example") -> NewRequest:
    return NewRequest(
        eid=uuid.uuid4(),
        child_id=family.child_id,
        kind="wrong_block",
        subject=subject,
        minutes=None,
        reason=None,
        created_at=NOW - timedelta(minutes=age_min),
    )


async def _add(db: Database, family: Family, request: NewRequest) -> tuple[bool, StoredRequest]:
    async with db.sessions() as session, session.begin():
        return await SqlRequestRepo(session).add(_device(family), request)


async def _command(db: Database, family: Family, *, kind: str = "add_minutes", life: int = 300) -> uuid.UUID:
    cmd_id = uuid.uuid4()
    async with db.sessions() as session, session.begin():
        await SqlCommandRepo(session).add(
            _device(family),
            NewCommand(
                id=cmd_id,
                child_id=family.child_id,
                kind=kind,
                args={"minutes": 15} if kind == "add_minutes" else {},
                created_by=None,
                actor_display_enc=None,
                created_at=NOW,
                not_after=NOW + timedelta(seconds=life),
            ),
        )
    return cmd_id


async def _decide(db: Database, eid: uuid.UUID, status: str, code: str, cmd_id: uuid.UUID | None) -> bool:
    async with db.sessions() as session, session.begin():
        return await SqlRequestRepo(session).decide(eid, status, code, cmd_id, NOW + timedelta(minutes=1))


# ---- add -------------------------------------------------------------------------------------
async def test_nt3_add_stores_a_pending_request(db: Database, seed: Seed) -> None:
    family = await seed()
    request = _more_time(family)
    created, row = await _add(db, family, request)
    assert created
    assert (row.eid, row.device_id, row.child_id, row.status, row.decision_code) == (
        request.eid,
        family.device_id,
        family.child_id,
        "pending",
        None,
    )
    assert (row.kind, row.minutes, row.reason, row.subject, row.created_at) == ("more_time", 15, "homework", None, NOW)


async def test_nt3_add_same_eid_returns_the_stored_row(db: Database, seed: Seed) -> None:
    family, other = await seed(), await seed()
    request = _more_time(family)
    await _add(db, family, request)
    created, row = await _add(db, family, request)
    assert not created and row.eid == request.eid
    created, row = await _add(db, other, replace(_report(other), eid=request.eid))
    assert not created and row.device_id == family.device_id  # the caller compares and answers 409


async def test_nt3_one_pending_more_time_per_child(db: Database, seed: Seed) -> None:
    family = await seed()
    first = _more_time(family)
    await _add(db, family, first)
    with pytest.raises(RequestPending):
        await _add(db, family, _more_time(family))
    assert (await _add(db, family, _report(family)))[0]  # a report is not limited by it
    await _decide(db, first.eid, "rejected", "by_parent", None)
    assert (await _add(db, family, _more_time(family)))[0]


async def test_nt3_concurrent_more_time_one_row(db: Database, seed: Seed) -> None:
    family = await seed()
    results = await asyncio.gather(
        _add(db, family, _more_time(family)), _add(db, family, _more_time(family)), return_exceptions=True
    )
    assert sorted(type(r).__name__ for r in results) == ["RequestPending", "tuple"]


async def test_nt3_count_pending(db: Database, seed: Seed) -> None:
    family = await seed()
    for i in range(3):
        await _add(db, family, _report(family, subject=f"s{i}.example"))
    await _add(db, family, _more_time(family))
    async with db.sessions() as session:
        repo = SqlRequestRepo(session)
        assert await repo.count_pending(family.child_id, "wrong_block") == 3
        assert await repo.count_pending(family.child_id, "more_time") == 1


# ---- get_owned ---------------------------------------------------------------------------------
async def test_nt3_get_owned_checks_parent_and_child(db: Database, seed: Seed) -> None:
    family, other = await seed(), await seed()
    _, row = await _add(db, family, _more_time(family))
    async with db.sessions() as session:
        repo = SqlRequestRepo(session)
        assert (await repo.get_owned(family.child_id, row.eid, Actor.parent(family.parent_id))).eid == row.eid
        for child_id, actor in (
            (family.child_id, Actor.parent(other.parent_id)),
            (other.child_id, Actor.parent(other.parent_id)),
            (other.child_id, Actor.parent(family.parent_id)),
            (family.child_id, Actor.system()),
            (family.child_id, Actor.child_view(family.child_id)),
        ):
            with pytest.raises(NotFound):
                await repo.get_owned(child_id, row.eid, actor)
        with pytest.raises(NotFound):
            await repo.get_owned(family.child_id, uuid.uuid4(), Actor.parent(family.parent_id))


# ---- decide ------------------------------------------------------------------------------------
async def test_nt3_decide_is_conditional_on_pending(db: Database, seed: Seed) -> None:
    family = await seed()
    _, row = await _add(db, family, _more_time(family))
    cmd = await _command(db, family)
    assert await _decide(db, row.eid, "approved", "by_parent", cmd)
    assert not await _decide(db, row.eid, "rejected", "by_parent", None)
    async with db.sessions() as session:
        stored = await SqlRequestRepo(session).get_owned(family.child_id, row.eid, Actor.parent(family.parent_id))
    assert (stored.status, stored.decision_code, stored.cmd_id) == ("approved", "by_parent", cmd)
    assert stored.decided_at == NOW + timedelta(minutes=1)


async def test_nt3_concurrent_decisions_one_wins(db: Database, seed: Seed) -> None:
    family = await seed()
    _, row = await _add(db, family, _more_time(family))
    results = await asyncio.gather(
        _decide(db, row.eid, "approved", "by_parent", None), _decide(db, row.eid, "rejected", "by_parent", None)
    )
    assert sorted(results) == [False, True]


# ---- system reads ------------------------------------------------------------------------------
async def test_nt3_due_for_expiry_per_kind(db: Database, seed: Seed) -> None:
    family = await seed()
    old_time = (await _add(db, family, _more_time(family, age_min=31)))[1]
    await _add(db, family, _report(family, age_min=60, subject="young.example"))
    old_report = (await _add(db, family, _report(family, age_min=24 * 60 + 1, subject="old.example")))[1]
    async with db.sessions() as session:
        repo = SqlRequestRepo(session)
        due = await repo.due_for_expiry(
            Actor.system(), NOW - timedelta(minutes=30), NOW - timedelta(hours=24), limit=10
        )
        assert {r.eid for r in due} == {old_time.eid, old_report.eid}
        assert len(await repo.due_for_expiry(Actor.system(), NOW, NOW, limit=1)) == 1
        with pytest.raises(NotFound):
            await repo.due_for_expiry(Actor.parent(family.parent_id), NOW, NOW, limit=10)


async def test_nt3_undelivered_approvals_and_notice_once(db: Database, seed: Seed) -> None:
    family = await seed()
    _, late = await _add(db, family, _report(family, subject="x.example"))
    _, row = await _add(db, family, _more_time(family))
    cmd = await _command(db, family)  # not_after = NOW + 5 min, never acked
    await _decide(db, row.eid, "approved", "by_parent", cmd)
    await _decide(db, late.eid, "approved", "by_parent", await _command(db, family, kind="request_decided"))
    notice, second = (
        await _command(db, family, kind="request_decided"),
        await _command(db, family, kind="request_decided"),
    )
    async with db.sessions() as session, session.begin():
        repo = SqlRequestRepo(session)
        assert await repo.undelivered_approvals(Actor.system(), NOW + timedelta(minutes=4), 10) == []
        found = await repo.undelivered_approvals(Actor.system(), NOW + timedelta(minutes=6), 10)
        assert [r.eid for r in found] == [row.eid]  # only an `add_minutes` approval, never a report
        assert await repo.mark_notice(row.eid, notice) is True
        assert await repo.mark_notice(row.eid, second) is False
        assert await repo.undelivered_approvals(Actor.system(), NOW + timedelta(minutes=6), 10) == []
        with pytest.raises(NotFound):
            await repo.undelivered_approvals(Actor.parent(family.parent_id), NOW, 10)


async def test_nt3_acked_approval_is_not_undelivered(db: Database, seed: Seed) -> None:
    family = await seed()
    _, row = await _add(db, family, _more_time(family))
    cmd = await _command(db, family)
    await _decide(db, row.eid, "approved", "by_parent", cmd)
    async with db.sessions() as session, session.begin():
        await SqlCommandRepo(session).ack(cmd, family.device_id, "done", "", NOW + timedelta(minutes=10))
    async with db.sessions() as session:
        assert await SqlRequestRepo(session).undelivered_approvals(Actor.system(), NOW + timedelta(hours=1), 10) == []


async def test_nt3_approval_for_an_unbound_child_is_not_undelivered(db: Database, seed: Seed) -> None:
    """Review #142: a child unbound from a still-active PC is not rescanned every minute (it would fill the batch)."""
    family = await seed()
    _, row = await _add(db, family, _more_time(family))
    await _decide(db, row.eid, "approved", "by_parent", await _command(db, family))
    async with db.sessions() as session, session.begin():
        await session.execute(delete(DeviceProfile).where(DeviceProfile.device_id == family.device_id))
    async with db.sessions() as session:
        assert await SqlRequestRepo(session).undelivered_approvals(Actor.system(), NOW + timedelta(hours=1), 10) == []
