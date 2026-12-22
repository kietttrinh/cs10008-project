"""Audit log append: hash chain SHA256(prev_hash || JCS(row)), genesis = 32 zero bytes (05 §3.4).

Owner: SV-Server · Task: T-011, T-012
"""

from __future__ import annotations

import asyncio
import hashlib
import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta

import pytest
from ogk_core.protocol.canonical import jcs
from ogk_server.application.ports import Actor
from ogk_server.infra.audit import SqlAuditRepo, row_content, row_hash
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import AuditLog
from ogk_server.infra.uow import SqlUnitOfWork
from sqlalchemy import Executable, delete, select, text, update
from sqlalchemy.exc import IntegrityError

START = datetime(2026, 11, 29, 9, 15, 2, 123456, tzinfo=UTC)
PARENT = Actor.parent(uuid.UUID("0192f0c4-0000-7000-8000-00000000000a"))
GENESIS = b"\0" * 32


@pytest.fixture
def clock() -> FixedClock:
    return FixedClock(START)


async def _append(db: Database, clock: FixedClock, actor: Actor = PARENT, **kwargs: object) -> None:
    fields: dict[str, object] = {"ip": "203.0.113.7", "action": "consent_recorded", "target": "child:x"} | kwargs
    async with db.sessions() as session, session.begin():
        await SqlAuditRepo(session, clock).append(actor, **fields)  # type: ignore[arg-type]


async def _rows(db: Database) -> list[AuditLog]:
    async with db.sessions() as session:
        return list((await session.scalars(select(AuditLog).order_by(AuditLog.seq))).all())


async def test_f4_4_first_row_hashes_the_genesis_and_its_content(db: Database, clock: FixedClock) -> None:
    """Recomputed by hand from 05 §3.4, independently of the code under test."""
    await _append(db, clock, new={"device_id": "d1"})
    (row,) = await _rows(db)
    expected_content = {
        "ts": "2026-11-29T09:15:02.123456+00:00",
        "actor_id": str(PARENT.id),
        "actor_role": "parent",
        "ip": "203.0.113.7",
        "action": "consent_recorded",
        "target": "child:x",
        "old_value": None,
        "new_value": {"device_id": "d1"},
    }
    assert row.prev_hash == GENESIS
    assert row.hash == hashlib.sha256(GENESIS + jcs(expected_content)).digest()


async def test_f4_4_each_row_links_to_the_previous_hash(db: Database, clock: FixedClock) -> None:
    for _ in range(3):
        await _append(db, clock)
        clock.advance(timedelta(seconds=1))
    first, second, third = await _rows(db)
    assert (second.prev_hash, third.prev_hash) == (first.hash, second.hash)
    assert len({first.hash, second.hash, third.hash}) == 3


async def test_f4_4_stored_rows_recompute_to_their_hash(db: Database, clock: FixedClock) -> None:
    """What T-047's verify_chain() will do: the row read back from the DB hashes to `hash`."""
    await _append(db, clock, old={"minutes": 90}, new={"minutes": 120})
    await _append(db, clock, actor=Actor.system(), ip=None, action="token_reuse_detected")
    for row in await _rows(db):
        assert row_hash(row.prev_hash, row_content(row)) == row.hash


async def test_f4_4_editing_a_stored_row_breaks_the_chain(
    db: Database, clock: FixedClock, tamper_audit: Callable[[Database, Executable], Awaitable[None]]
) -> None:
    """Integrity: someone with DB access rewrites who did what → detectable.

    The append-only triggers (T-047) are dropped first: the chain is the second line of defence.
    """
    await _append(db, clock)
    await tamper_audit(db, update(AuditLog).values(target="child:someone-else"))
    (row,) = await _rows(db)
    assert row_hash(row.prev_hash, row_content(row)) != row.hash


async def test_f4_4_time_comes_from_the_injected_clock(db: Database, clock: FixedClock) -> None:
    clock.advance(timedelta(minutes=5))
    await _append(db, clock)
    (row,) = await _rows(db)
    assert row.ts == START + timedelta(minutes=5)


async def test_f4_4_system_actor_has_no_account_id(db: Database, clock: FixedClock) -> None:
    await _append(db, clock, actor=Actor.system(), ip=None, action="token_reuse_detected")
    (row,) = await _rows(db)
    assert (row.actor_role, row.actor_id, row.ip) == ("system", None, None)


async def test_f4_4_child_view_cannot_write_the_audit_log(db: Database, clock: FixedClock) -> None:
    """The child only reads the log (NT5); audit rows record parents and the system."""
    with pytest.raises(ValueError, match="child-view"):
        await _append(db, clock, actor=Actor.child_view(uuid.uuid4()))
    assert await _rows(db) == []


async def test_f4_4_floats_are_refused(db: Database, clock: FixedClock) -> None:
    """JCS here forbids floats (number formatting would make hashes unstable)."""
    with pytest.raises(TypeError):
        await _append(db, clock, new={"minutes": 1.5})
    assert await _rows(db) == []


async def test_f4_4_concurrent_appends_keep_one_linear_chain(db: Database, clock: FixedClock) -> None:
    """Parallel requests each auditing in their own transaction: no error, no fork in the chain."""

    async def one(i: int) -> None:
        async with SqlUnitOfWork(db.sessions, clock) as uow:
            await uow.audit.append(Actor.system(), None, "concurrent", f"n:{i}")
            await uow.commit()

    await asyncio.gather(*(one(i) for i in range(10)))
    rows = await _rows(db)
    assert len(rows) == 10
    assert rows[0].prev_hash == GENESIS
    assert all(rows[i].prev_hash == rows[i - 1].hash for i in range(1, 10))


# --- exists_since (T-012: throttle the clock_tamper audit) -------------------------------------


async def _exists_since(db: Database, clock: FixedClock, action: str, target: str, since: datetime) -> bool:
    async with db.sessions() as session:
        return await SqlAuditRepo(session, clock).exists_since(action, target, since)


async def test_f1_5_exists_since_finds_a_recent_row_of_that_action_and_target(db: Database, clock: FixedClock) -> None:
    await _append(db, clock, actor=Actor.system(), ip=None, action="device.clock_tamper_detected", target="device:a")
    assert await _exists_since(db, clock, "device.clock_tamper_detected", "device:a", START - timedelta(hours=1))
    assert await _exists_since(db, clock, "device.clock_tamper_detected", "device:a", START)  # boundary included
    assert not await _exists_since(db, clock, "device.clock_tamper_detected", "device:b", START - timedelta(hours=1))
    assert not await _exists_since(db, clock, "consent_recorded", "device:a", START - timedelta(hours=1))


async def test_f1_5_exists_since_ignores_older_rows(db: Database, clock: FixedClock) -> None:
    await _append(db, clock, actor=Actor.system(), ip=None, action="device.clock_tamper_detected", target="device:a")
    clock.advance(timedelta(hours=2))
    assert not await _exists_since(
        db, clock, "device.clock_tamper_detected", "device:a", clock.wall() - timedelta(hours=1)
    )


# --- append-only triggers (T-047, D1) ------------------------------------------------------------


async def test_f4_4_audit_update_refused(db: Database, clock: FixedClock) -> None:
    await _append(db, clock)
    with pytest.raises(IntegrityError, match="audit_log is append-only"):
        async with db.sessions() as session, session.begin():
            await session.execute(update(AuditLog).values(target="child:someone-else"))
    (row,) = await _rows(db)
    assert row.target == "child:x"


async def test_f4_4_audit_delete_refused(db: Database, clock: FixedClock) -> None:
    await _append(db, clock)
    with pytest.raises(IntegrityError, match="audit_log is append-only"):
        async with db.sessions() as session, session.begin():
            await session.execute(delete(AuditLog))
    assert len(await _rows(db)) == 1


async def test_f4_4_audit_raw_sql_refused(db: Database, clock: FixedClock) -> None:
    """The same through plain SQL (what a stray statement or an injection would run)."""
    await _append(db, clock)
    for sql in ("UPDATE audit_log SET ip = NULL", "DELETE FROM audit_log WHERE seq = 1"):
        with pytest.raises(IntegrityError, match="audit_log is append-only"):
            async with db.sessions() as session, session.begin():
                await session.execute(text(sql))
    assert len(await _rows(db)) == 1


async def test_f4_4_audit_insert_still_allowed(db: Database, clock: FixedClock) -> None:
    await _append(db, clock)
    await _append(db, clock, action="child.created")
    assert [r.action for r in await _rows(db)] == ["consent_recorded", "child.created"]


async def test_f4_4_audit_replace_refused(db: Database, clock: FixedClock) -> None:
    """SQLite's ``INSERT OR REPLACE`` deletes the old row without a DELETE trigger unless recursive
    triggers are on (security review of T-047). A conflict on any unique column must be refused: the
    same ``seq``, or a new ``seq`` reusing the ``hash`` or the ``prev_hash`` (review #138 item 7)."""
    await _append(db, clock)
    (row,) = await _rows(db)
    fresh = "X'" + "07" * 32 + "'"
    for seq, prev_hash, hash_ in (
        ("seq", "prev_hash", fresh),  # the same primary key
        ("seq + 1", fresh, "hash"),  # a new row with the stored hash
        ("seq + 1", "prev_hash", fresh),  # a new row with the stored prev_hash
    ):
        with pytest.raises(IntegrityError, match="audit_log is append-only"):
            async with db.sessions() as session, session.begin():
                await session.execute(
                    text(
                        "INSERT OR REPLACE INTO audit_log "
                        "(seq, ts, actor_id, actor_role, action, target, prev_hash, hash) "
                        f"SELECT {seq}, ts, actor_id, actor_role, 'FORGED', target, {prev_hash}, {hash_} "
                        f"FROM audit_log WHERE seq = {row.seq}"
                    )
                )
    (after,) = await _rows(db)
    assert after.action == "consent_recorded"


async def test_f4_4_audit_page_repo_hides_ip_from_child_view(db: Database, clock: FixedClock) -> None:
    """Defence in depth: the repository itself never hands the parent's IP to the child's view."""
    from ogk_server.infra.models import Child, Parent

    pid, cid = uuid.uuid4(), uuid.uuid4()
    async with db.sessions() as session, session.begin():
        session.add(Parent(id=pid, email_enc="e", email_hash="h" * 64, pw_hash="x", account_name_enc="n"))
        await session.flush()
        session.add(Child(id=cid, parent_id=pid, display_name_enc="c", birth_year_enc="y"))
    await _append(db, clock, target=f"child:{cid}")
    async with db.sessions() as session:
        repo = SqlAuditRepo(session, clock)
        page = await repo.page_for_child(Actor.child_view(cid), cid)
    assert [r.ip for r in page.rows] == [None]
