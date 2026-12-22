"""verify_chain(): walk the audit hash chain and name the first broken row (F4.4, 05 §3.4).

The tamper helper (``tamper_audit``, conftest) drops the append-only triggers first: the chain is the
second line of defence when someone with a shell bypasses them.

Owner: SV-Server · Task: T-047
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta

import pytest
from ogk_server.application.ports import Actor, ChainReport
from ogk_server.infra.audit import GENESIS_HASH, SqlAuditRepo, row_content, row_hash
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import AuditLog
from sqlalchemy import Executable, delete, insert, select, text, update

START = datetime(2026, 12, 22, 9, 0, 0, tzinfo=UTC)
Tamper = Callable[[Database, Executable], Awaitable[None]]
PARENT = Actor.parent(uuid.UUID("0192f0c4-0000-7000-8000-00000000000a"))


@pytest.fixture
def clock() -> FixedClock:
    return FixedClock(START)


async def _fill(db: Database, clock: FixedClock, count: int) -> list[AuditLog]:
    """Append ``count`` rows (alternating parent and system) and return them in ``seq`` order."""
    for i in range(count):
        async with db.sessions() as session, session.begin():
            repo = SqlAuditRepo(session, clock)
            if i % 2:
                await repo.append(Actor.system(), None, "device.clock_tamper_detected", f"device:{i}")
            else:
                await repo.append(PARENT, "203.0.113.7", "policy.quota_updated", "child:x", {"m": i}, {"m": i + 1})
        clock.advance(timedelta(seconds=1))
    return await _rows(db)


async def _rows(db: Database) -> list[AuditLog]:
    async with db.sessions() as session:
        return list((await session.scalars(select(AuditLog).order_by(AuditLog.seq))).all())


async def _verify(db: Database, clock: FixedClock, batch: int = 1000) -> ChainReport:
    async with db.sessions() as session:
        return await SqlAuditRepo(session, clock).verify_chain(batch=batch)


async def test_f4_4_verify_chain_ok(db: Database, clock: FixedClock) -> None:
    rows = await _fill(db, clock, 5)
    report = await _verify(db, clock)
    assert report == ChainReport(
        ok=True,
        rows=5,
        first_seq=rows[0].seq,
        last_seq=rows[-1].seq,
        last_hash=rows[-1].hash,
        broken_seq=None,
        reason=None,
    )


async def test_f4_4_verify_chain_empty(db: Database, clock: FixedClock) -> None:
    report = await _verify(db, clock)
    assert report == ChainReport(
        ok=True, rows=0, first_seq=None, last_seq=None, last_hash=None, broken_seq=None, reason=None
    )


@pytest.mark.parametrize(
    "change",
    [
        {"ts": START + timedelta(days=1)},
        {"actor_id": uuid.UUID("0192f0c4-0000-7000-8000-0000000000ff")},
        {"actor_role": "system", "actor_id": None},
        {"ip": "198.51.100.9"},
        {"action": "policy.schedule_updated"},
        {"target": "child:someone-else"},
        {"old_value": {"m": 99}},
        {"new_value": {"m": 99}},
    ],
    ids=lambda c: next(iter(c)),
)
async def test_audit_chain_detects_edit(
    db: Database, clock: FixedClock, tamper_audit: Tamper, change: dict[str, object]
) -> None:
    """06 F4.4: a changed field of any hashed column is reported at that row, as a hash mismatch."""
    rows = await _fill(db, clock, 4)
    target = rows[2]
    await tamper_audit(db, update(AuditLog).where(AuditLog.seq == target.seq).values(**change))
    report = await _verify(db, clock)
    assert (report.ok, report.broken_seq, report.reason) == (False, target.seq, "hash_mismatch")
    assert report.rows == 2  # the two rows before it are intact
    assert report.last_seq == rows[1].seq
    assert report.last_hash == rows[1].hash


async def test_f4_4_verify_chain_detects_delete(db: Database, clock: FixedClock, tamper_audit: Tamper) -> None:
    rows = await _fill(db, clock, 5)
    await tamper_audit(db, delete(AuditLog).where(AuditLog.seq == rows[2].seq))
    report = await _verify(db, clock)
    assert (report.ok, report.broken_seq, report.reason) == (False, rows[3].seq, "link_broken")


async def test_f4_4_verify_chain_detects_rehash(db: Database, clock: FixedClock, tamper_audit: Tamper) -> None:
    """A changed row with its own hash recomputed is consistent alone, but the next row no longer links."""
    rows = await _fill(db, clock, 5)
    victim = rows[2]
    forged = {"target": "child:someone-else"}
    await tamper_audit(db, update(AuditLog).where(AuditLog.seq == victim.seq).values(**forged))
    edited = (await _rows(db))[2]
    new_hash = row_hash(edited.prev_hash, row_content(edited))
    await tamper_audit(db, update(AuditLog).where(AuditLog.seq == victim.seq).values(hash=new_hash))
    report = await _verify(db, clock)
    assert (report.ok, report.broken_seq, report.reason) == (False, rows[3].seq, "link_broken")


async def test_f4_4_verify_chain_detects_head_cut(db: Database, clock: FixedClock, tamper_audit: Tamper) -> None:
    rows = await _fill(db, clock, 4)
    await tamper_audit(db, delete(AuditLog).where(AuditLog.seq.in_([rows[0].seq, rows[1].seq])))
    report = await _verify(db, clock)
    assert (report.ok, report.broken_seq, report.reason) == (False, rows[2].seq, "bad_genesis")
    assert rows[2].prev_hash != GENESIS_HASH
    assert (report.rows, report.last_hash) == (0, None)


async def test_f4_4_verify_chain_batches(db: Database, clock: FixedClock, tamper_audit: Tamper) -> None:
    """Batch size 2 over 5 rows gives the same report as one big batch, intact or broken."""
    rows = await _fill(db, clock, 5)
    assert await _verify(db, clock, batch=2) == await _verify(db, clock)
    await tamper_audit(db, update(AuditLog).where(AuditLog.seq == rows[3].seq).values(ip="198.51.100.9"))
    small = await _verify(db, clock, batch=2)
    assert small == await _verify(db, clock)
    assert (small.broken_seq, small.reason) == (rows[3].seq, "hash_mismatch")


@pytest.mark.parametrize("seq", [0, -5])
async def test_f4_4_verify_chain_walks_rows_below_one(
    db: Database, clock: FixedClock, tamper_audit: Tamper, seq: int
) -> None:
    """A row slipped in below the first one is walked too, never skipped (review #138 item 4)."""
    await _fill(db, clock, 2)
    prev = b"\x01" * 32  # GENESIS_HASH is taken: ``prev_hash`` is unique
    forged = AuditLog(ts=START, actor_role="system", action="forged", target="child:x", prev_hash=prev)
    values = {"seq": seq, "ts": START, "actor_role": "system", "action": "forged", "target": "child:x"}
    values |= {"prev_hash": prev, "hash": row_hash(prev, row_content(forged))}
    await tamper_audit(db, insert(AuditLog).values(**values))
    for batch in (1, 1000):
        report = await _verify(db, clock, batch)
        assert (report.ok, report.broken_seq, report.reason, report.rows) == (False, seq, "bad_genesis", 0)


UNREADABLE = {
    "float": "UPDATE audit_log SET new_value = '{\"m\": 1.5}' WHERE seq = :s",
    "not_json": "UPDATE audit_log SET new_value = 'not json {' WHERE seq = :s",
    "garbage_ts": "UPDATE audit_log SET ts = 'yesterday-ish' WHERE seq = :s",
}


@pytest.mark.parametrize("sql", UNREADABLE.values(), ids=UNREADABLE.keys())
async def test_f4_4_verify_chain_reports_a_row_it_cannot_read(
    db: Database, clock: FixedClock, tamper_audit: Tamper, sql: str
) -> None:
    """A value ``append`` never writes is an edit: reported at that row, never raised (review #138 item 5)."""
    rows = await _fill(db, clock, 4)
    await tamper_audit(db, text(sql).bindparams(s=rows[2].seq))
    for batch in (1, 2, 1000):
        report = await _verify(db, clock, batch)
        assert (report.ok, report.broken_seq, report.reason) == (False, rows[2].seq, "hash_mismatch")
        assert (report.rows, report.last_seq) == (2, rows[1].seq)


async def test_f4_4_verify_chain_rejects_a_bad_batch_size(db: Database, clock: FixedClock) -> None:
    with pytest.raises(ValueError, match="batch"):
        await _verify(db, clock, batch=0)


async def test_f4_4_missing_triggers_names_a_dropped_trigger(db: Database, clock: FixedClock) -> None:
    async with db.sessions() as session:
        assert await SqlAuditRepo(session, clock).missing_triggers() == ()
    async with db.sessions() as session, session.begin():
        await session.execute(text("DROP TRIGGER audit_log_no_delete"))
    async with db.sessions() as session:
        assert await SqlAuditRepo(session, clock).missing_triggers() == ("audit_log_no_delete",)
