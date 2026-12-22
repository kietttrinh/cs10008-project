"""EventRepo: idempotent insert of usage events, scoped to a child-view actor (T-040, F3.1).

Owner: SV-Server · Task: T-040
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING

import pytest
from ogk_server.application.ports import Actor, EventRow, NotFound
from ogk_server.infra.db import Database
from ogk_server.infra.models import UsageEvent
from ogk_server.infra.repositories import SqlEventRepo
from sqlalchemy import func, select
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import IntegrityError

if TYPE_CHECKING:  # conftest is not importable at runtime under --import-mode=importlib
    from conftest import Family, Seed

TS = datetime(2026, 11, 29, 9, 0, tzinfo=UTC)


def _row(family: Family, eid: uuid.UUID | None = None, *, child_id: uuid.UUID | None = None) -> EventRow:
    return EventRow(
        eid=eid or uuid.uuid4(),
        ts=TS,
        device_id=family.device_id,
        child_id=child_id or family.child_id,
        type="app_start",
        subject="notepad.exe",
        duration_sec=0,
        policy_id=uuid.uuid4(),
    )


async def _add(db: Database, rows: list[EventRow], actor: Actor) -> set[uuid.UUID]:
    async with db.sessions() as session, session.begin():
        return await SqlEventRepo(session).add_new(rows, actor)


async def _count(db: Database) -> int:
    async with db.sessions() as session:
        return (await session.execute(select(func.count()).select_from(UsageEvent))).scalar_one()


async def test_f3_1_add_new_returns_inserted_eids(db: Database, seed: Seed) -> None:
    family = await seed()
    rows = [_row(family) for _ in range(3)]
    assert await _add(db, rows, Actor.child_view(family.child_id)) == {r.eid for r in rows}
    assert await _count(db) == 3


async def test_f3_1_add_new_skips_existing_eids(db: Database, seed: Seed) -> None:
    family = await seed()
    actor = Actor.child_view(family.child_id)
    first, second = _row(family), _row(family)
    await _add(db, [first], actor)
    assert await _add(db, [first, second], actor) == {second.eid}
    assert await _count(db) == 2


async def test_f3_1_add_new_keeps_the_stored_row_unchanged(db: Database, seed: Seed) -> None:
    family = await seed()
    actor = Actor.child_view(family.child_id)
    original = _row(family)
    await _add(db, [original], actor)
    changed = EventRow(**{**original.__dict__, "subject": "other.exe", "duration_sec": 99})
    await _add(db, [changed], actor)
    async with db.sessions() as session:
        stored = (await session.execute(select(UsageEvent.subject, UsageEvent.duration_sec))).one()
    assert (stored.subject, stored.duration_sec) == ("notepad.exe", 0)


async def test_f3_1_add_new_empty_is_a_noop(db: Database, seed: Seed) -> None:
    family = await seed()
    assert await _add(db, [], Actor.child_view(family.child_id)) == set()


async def test_f3_1_add_new_500_rows_in_one_call(db: Database, seed: Seed) -> None:
    family = await seed()
    rows = [_row(family) for _ in range(500)]
    assert len(await _add(db, rows, Actor.child_view(family.child_id))) == 500
    assert await _count(db) == 500


async def test_f3_1_add_new_stores_the_seven_fields(db: Database, seed: Seed) -> None:
    family = await seed()
    row = _row(family)
    await _add(db, [row], Actor.child_view(family.child_id))
    async with db.sessions() as session:
        stored = (await session.execute(select(UsageEvent))).scalar_one()
    assert (stored.eid, stored.ts, stored.device_id, stored.child_id) == (row.eid, row.ts, row.device_id, row.child_id)
    assert (stored.type, stored.subject, stored.duration_sec, stored.policy_id) == (
        row.type,
        row.subject,
        row.duration_sec,
        row.policy_id,
    )


async def test_f3_1_add_new_refuses_a_row_of_another_child(db: Database, seed: Seed) -> None:
    """Anti-IDOR (04 §5.5): the actor's child is the only one it may write for; nothing is written."""
    family, other = await seed(), await seed()
    actor = Actor.child_view(family.child_id)
    with pytest.raises(NotFound):
        await _add(db, [_row(family), _row(family, child_id=other.child_id)], actor)
    assert await _count(db) == 0


@pytest.mark.parametrize("role", ["parent", "system"])
async def test_f3_1_add_new_only_for_a_child_view_actor(db: Database, seed: Seed, role: str) -> None:
    family = await seed()
    actor = {
        "parent": Actor.parent(family.parent_id),
        "system": Actor.system(),
    }[role]
    with pytest.raises(NotFound):
        await _add(db, [_row(family)], actor)
    assert await _count(db) == 0


def test_f3_1_postgresql_statement_is_on_conflict_do_nothing_returning() -> None:
    """No PostgreSQL server in CI: compile the statement the repository builds for that dialect."""
    stmt = SqlEventRepo.insert_statement(postgresql.dialect(), [{"eid": uuid.uuid4()}])
    sql = str(stmt.compile(dialect=postgresql.dialect()))
    assert "ON CONFLICT (eid) DO NOTHING RETURNING" in sql.replace("\n", " ")


async def test_f3_1_failed_insert_never_puts_event_values_in_the_error(db: Database, seed: Seed) -> None:
    """A database error is logged with its traceback: it must not carry subject/child_id (CLAUDE.md, ARCH §9)."""
    family = await seed()
    bad = EventRow(**{**_row(family).__dict__, "device_id": uuid.uuid4(), "subject": "secret-site.example"})
    with pytest.raises(IntegrityError) as caught:
        await _add(db, [bad], Actor.child_view(family.child_id))  # unknown device: foreign key fails
    text = str(caught.value)
    assert "secret-site.example" not in text and str(family.child_id) not in text and str(bad.eid) not in text


async def test_f3_1_existing_lists_only_stored_eids(db: Database, seed: Seed) -> None:
    family = await seed()
    stored, unknown = _row(family), uuid.uuid4()
    await _add(db, [stored], Actor.child_view(family.child_id))
    async with db.sessions() as session:
        assert await SqlEventRepo(session).existing([stored.eid, unknown]) == {stored.eid}
        assert await SqlEventRepo(session).existing([]) == set()
