"""The 1-year audit retention: oldest rows pruned, a chained anchor, the relaxed trigger (F4.4, spec T-046 D3).

Rows older than 364 days by the **database** clock are the only ones the trigger lets go, so old rows
are written with a clock about 400 days back and the round runs at about today (``START``).

Owner: SV-Server · Task: T-046
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

import pytest
from ogk_server.application.ports import RETENTION_PRUNED, Actor, ChainReport
from ogk_server.application.retention import STEPS, ApplyRetention
from ogk_server.infra.audit import GENESIS_HASH, SqlAuditRepo
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import AuditLog
from ogk_server.infra.uow import SqlUnitOfWork
from sqlalchemy import delete, select, text, update
from structlog.testing import capture_logs

if TYPE_CHECKING:
    from conftest import Seed, TamperAudit

START = datetime(2026, 12, 23, 9, 0, tzinfo=UTC)
OLD = START - timedelta(days=400)
AUDIT_STEP = (("audit", dict(STEPS)["audit"]),)


async def _append(db: Database, at: datetime, target: str = "system:test", count: int = 1) -> None:
    clock = FixedClock(at)
    for _ in range(count):
        async with db.sessions() as session, session.begin():
            await SqlAuditRepo(session, clock).append(Actor.system(), None, "test.row", target)
        clock.advance(timedelta(seconds=1))


async def _rows(db: Database) -> list[AuditLog]:
    async with db.sessions() as session:
        return list((await session.scalars(select(AuditLog).order_by(AuditLog.seq))).all())


async def _prune(db: Database, at: datetime = START, batch: int = 5_000) -> int:
    clock = FixedClock(at)
    report = await ApplyRetention(SqlUnitOfWork(db.sessions, clock), clock, steps=AUDIT_STEP, batch=batch)()
    return report.counts["audit"]


async def _verify(db: Database) -> ChainReport:
    async with db.sessions() as session:
        return await SqlAuditRepo(session, FixedClock(START)).verify_chain()


async def test_f4_4_prune_oldest_first_with_an_anchor(db: Database) -> None:
    await _append(db, OLD, count=3)
    await _append(db, START - timedelta(days=10), count=2)
    before = await _rows(db)
    assert await _prune(db) == 3
    rows = await _rows(db)
    assert [r.seq for r in rows[:2]] == [before[3].seq, before[4].seq]
    anchor = rows[-1]
    assert (anchor.action, anchor.target, anchor.actor_role) == (RETENTION_PRUNED, "system:audit", "system")
    assert anchor.new_value == {"through_seq": before[2].seq, "through_hash": before[2].hash.hex(), "rows": 3}
    report = await _verify(db)
    assert (report.ok, report.first_seq, report.rows) == (True, before[3].seq, 3)


async def test_f4_4_prune_in_batches_leaves_one_anchor_per_batch(db: Database) -> None:
    await _append(db, OLD, count=5)
    await _append(db, START, count=1)
    assert await _prune(db, batch=2) == 5
    anchors = [r for r in await _rows(db) if r.action == RETENTION_PRUNED]
    assert [a.new_value["rows"] for a in anchors if a.new_value] == [2, 2, 1]
    assert (await _verify(db)).ok


async def test_f4_4_prune_keeps_everything_younger_than_a_year(db: Database) -> None:
    await _append(db, START - timedelta(days=300), count=2)
    assert await _prune(db) == 0
    assert len(await _rows(db)) == 2  # no anchor when nothing went


async def test_f4_4_prune_stops_at_the_first_young_row(db: Database) -> None:
    """Only a prefix goes: an old row after a young one (clock jump) stays, so the chain stays whole."""
    await _append(db, OLD)
    await _append(db, START)
    await _append(db, OLD + timedelta(days=1))
    assert await _prune(db) == 1
    assert (await _verify(db)).ok


async def test_f4_4_prune_never_empties_the_table(db: Database) -> None:
    """Security review L1: an anchor appended to an empty table would link to genesis instead of to the
    pruned rows, and every later verify would report a false break. The newest row always stays."""
    await _append(db, OLD, count=3)
    assert await _prune(db) == 2
    assert (await _verify(db)).ok
    assert await _prune(db) == 1  # next round: the anchor follows it, so the last old row can go
    report = await _verify(db)
    assert (report.ok, report.rows) == (True, 2)  # two anchors


async def test_f4_4_verify_pruned_start_with_a_wrong_prev_hash(db: Database, tamper_audit: TamperAudit) -> None:
    await _append(db, OLD, count=2)
    await _append(db, START, count=2)
    await _prune(db)
    first = (await _rows(db))[0]
    await tamper_audit(db, update(AuditLog).where(AuditLog.seq == first.seq).values(prev_hash=b"\x01" * 32))
    report = await _verify(db)
    assert (report.ok, report.broken_seq, report.reason) == (False, first.seq, "bad_genesis")


async def test_f4_4_verify_cut_start_without_anchor(db: Database, tamper_audit: TamperAudit) -> None:
    await _append(db, START, count=3)
    first = (await _rows(db))[0]
    await tamper_audit(db, delete(AuditLog).where(AuditLog.seq == first.seq))
    report = await _verify(db)
    assert (report.ok, report.reason) == (False, "bad_genesis")


async def test_f4_4_unreadable_anchor_counts_as_none(db: Database, tamper_audit: TamperAudit) -> None:
    await _append(db, OLD, count=2)
    await _append(db, START)
    await _prune(db)
    await tamper_audit(db, update(AuditLog).where(AuditLog.action == RETENTION_PRUNED).values(new_value={"x": 1}))
    assert (await _verify(db)).reason == "bad_genesis"  # fail closed


async def test_f4_4_latest_prune_reads_only_the_system_anchor(db: Database) -> None:
    """Review #150: the query filters on ``target`` so it uses ``ix_audit_log_target_seq``, not a full scan."""
    anchor = {"through_seq": 1, "through_hash": GENESIS_HASH.hex()}
    async with db.sessions() as session, session.begin():
        await SqlAuditRepo(session, FixedClock(START)).append(
            Actor.system(), None, RETENTION_PRUNED, "child:x", new=anchor
        )
    async with db.sessions() as session:
        assert await SqlAuditRepo(session, FixedClock(START)).latest_prune() is None


async def test_f4_4_boolean_through_seq_counts_as_none(db: Database, tamper_audit: TamperAudit) -> None:
    """Review #150: ``True`` is an ``int`` in Python; an anchor that says ``true`` is unreadable."""
    await _append(db, OLD, count=2)
    await _append(db, START)
    await _prune(db)
    async with db.sessions() as session:
        value = (await session.scalars(select(AuditLog.new_value).where(AuditLog.action == RETENTION_PRUNED))).one()
    stmt = update(AuditLog).where(AuditLog.action == RETENTION_PRUNED).values(new_value={**value, "through_seq": True})
    await tamper_audit(db, stmt)
    async with db.sessions() as session:
        assert await SqlAuditRepo(session, FixedClock(START)).latest_prune() is None


async def test_f4_4_trigger_refuses_recent_delete(db: Database) -> None:
    """The ``create_all`` path carries the relaxed trigger too: a row of today never goes, UPDATE never."""
    await _append(db, START)
    with pytest.raises(Exception, match="append-only"):
        async with db.sessions() as session, session.begin():
            await session.execute(text("DELETE FROM audit_log"))
    with pytest.raises(Exception, match="append-only"):
        async with db.sessions() as session, session.begin():
            await session.execute(text("UPDATE audit_log SET action = 'x'"))


async def test_f4_4_retention_step_refused_by_the_trigger_is_isolated(db: Database) -> None:
    """A server clock far ahead of the database's: the trigger refuses, the round logs and goes on."""
    async with db.sessions() as session, session.begin():  # two rows of "now" by the database clock
        prev = GENESIS_HASH
        for _ in range(2):  # the newest row is never a candidate (L1): the first one is
            digest = uuid.uuid4().bytes * 2
            await session.execute(
                text(
                    "INSERT INTO audit_log (ts, actor_role, action, target, prev_hash, hash)"
                    " VALUES (datetime('now'), 'system', 'test.row', 'system:test', :prev, :hash)"
                ),
                {"prev": prev, "hash": digest},
            )
            prev = digest  # prev_hash is unique
    with capture_logs() as logs:
        assert await _prune(db, at=datetime(2099, 1, 1, tzinfo=UTC)) == 0
    failed = [e for e in logs if e["event"] == "retention_step_failed"]
    assert [(e["code"], e["error_class"]) for e in failed] == [("audit", "IntegrityError")]
    assert len(await _rows(db)) == 2


async def test_f4_4_child_page_is_intact_after_pruning(db: Database, seed: Seed) -> None:
    family = await seed()
    target = f"child:{family.child_id}"
    await _append(db, OLD, target=target, count=2)
    await _append(db, START, target=target, count=2)
    await _prune(db)
    async with db.sessions() as session:
        page = await SqlAuditRepo(session, FixedClock(START)).page_for_child(
            Actor.parent(family.parent_id), family.child_id
        )
    assert len(page.rows) == 2 and page.chain_intact
