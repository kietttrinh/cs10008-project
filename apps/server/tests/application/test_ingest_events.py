"""IngestEvents: accepted / duplicate / rejected receipt, device from the token, time window (T-040, F3.1).

Owner: SV-Server · Task: T-040, T-046, T-111
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime, timedelta, timezone
from typing import TYPE_CHECKING

import pytest
from ogk_core.domain.events import UsageEvent
from ogk_core.protocol.messages import EventBatch
from ogk_server.application.ingest_events import (
    EVENT_QUOTA_AUDIT,
    FUTURE_SKEW,
    RETENTION,
    EventQuotaExceeded,
    IngestEvents,
)
from ogk_server.application.ports import DeviceRecord
from ogk_server.infra.bindings import SqlProfileBindings
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.event_quota import DailyEventQuota
from ogk_server.infra.models import AuditLog, Child, DeviceProfile
from ogk_server.infra.models import UsageEvent as UsageEventRow
from ogk_server.infra.uow import SqlUnitOfWork
from sqlalchemy import delete, select, update
from structlog.testing import capture_logs

if TYPE_CHECKING:  # conftest is not importable at runtime under --import-mode=importlib
    from conftest import AddSibling, Family, Seed


class _Bindings:
    """A fake ``ProfileBindings`` answering a fixed list of children (several profiles, or none)."""

    def __init__(self, *children: uuid.UUID) -> None:
        self._children = children

    async def bound_children(self, device: DeviceRecord) -> tuple[uuid.UUID, ...]:
        return self._children


@pytest.fixture
async def family(seed: Seed) -> Family:
    return await seed()


@pytest.fixture
def ingest(db: Database, clock: FixedClock) -> IngestEvents:
    return IngestEvents(
        SqlUnitOfWork(db.sessions, clock), clock, SqlProfileBindings(db.read_sessions), DailyEventQuota()
    )


def _device(family: Family) -> DeviceRecord:
    return DeviceRecord(id=family.device_id, parent_id=family.parent_id, status="active")


def _event(
    family: Family,
    *,
    eid: uuid.UUID | None = None,
    ts: datetime | None = None,
    child_id: uuid.UUID | None = None,
    device_id: uuid.UUID | None = None,
    clock: FixedClock | None = None,
) -> UsageEvent:
    base = clock.wall() if clock is not None else datetime(2026, 11, 29, 9, 0, tzinfo=UTC)
    return UsageEvent(
        eid=eid or uuid.uuid4(),
        ts=ts or base - timedelta(minutes=1),
        device_id=device_id or family.device_id,
        child_id=child_id or family.child_id,
        type="app_start",
        subject="notepad.exe",
        duration_sec=0,
        policy_id=uuid.uuid4(),
    )


def _batch(*events: UsageEvent) -> EventBatch:
    return EventBatch(events=list(events))


async def _stored(db: Database) -> list[UsageEventRow]:
    async with db.sessions() as session:
        return list((await session.execute(select(UsageEventRow))).scalars())


async def test_f3_1_batch_stores_new_events(ingest: IngestEvents, db: Database, family: Family) -> None:
    events = [_event(family) for _ in range(3)]
    receipt = await ingest(_device(family), _batch(*events))
    assert (receipt.accepted, receipt.duplicate, receipt.rejected) == ([e.eid for e in events], [], [])
    assert {r.eid for r in await _stored(db)} == {e.eid for e in events}


async def test_f3_1_resend_is_duplicate_not_double_counted(ingest: IngestEvents, db: Database, family: Family) -> None:
    batch = _batch(*[_event(family) for _ in range(3)])
    await ingest(_device(family), batch)
    receipt = await ingest(_device(family), batch)
    assert (receipt.accepted, receipt.duplicate, receipt.rejected) == ([], [e.eid for e in batch.events], [])
    assert len(await _stored(db)) == 3


async def test_f3_1_same_eid_twice_in_one_batch(ingest: IngestEvents, db: Database, family: Family) -> None:
    first = _event(family)
    receipt = await ingest(_device(family), _batch(first, first))
    assert (receipt.accepted, receipt.duplicate) == ([first.eid], [first.eid])
    assert len(await _stored(db)) == 1


async def test_f3_1_empty_batch(ingest: IngestEvents, db: Database, family: Family) -> None:
    receipt = await ingest(_device(family), _batch())
    assert (receipt.accepted, receipt.duplicate, receipt.rejected) == ([], [], [])
    assert await _stored(db) == []


async def test_f3_1_receipt_keeps_request_order(ingest: IngestEvents, db: Database, family: Family) -> None:
    old = _event(family)
    await ingest(_device(family), _batch(old))
    fresh = [_event(family) for _ in range(3)]
    receipt = await ingest(_device(family), _batch(fresh[0], old, fresh[1], fresh[2]))
    assert receipt.accepted == [e.eid for e in fresh]
    assert receipt.duplicate == [old.eid]


async def test_f3_1_device_id_comes_from_the_token(ingest: IngestEvents, db: Database, family: Family) -> None:
    receipt = await ingest(_device(family), _batch(_event(family, device_id=uuid.uuid4())))
    assert len(receipt.accepted) == 1
    assert [r.device_id for r in await _stored(db)] == [family.device_id]


async def test_ingest_rejects_unbound_child_rows_only(ingest: IngestEvents, db: Database, family: Family) -> None:
    mine, minh = _event(family), _event(family, child_id=uuid.uuid4())
    receipt = await ingest(_device(family), _batch(mine, minh))
    assert (receipt.accepted, receipt.duplicate, receipt.rejected) == ([mine.eid], [], [minh.eid])
    assert [r.eid for r in await _stored(db)] == [mine.eid]


async def test_ingest_rejects_another_familys_child_like_an_unknown_one(
    ingest: IngestEvents, db: Database, family: Family, seed: Seed
) -> None:
    other = await seed()
    foreign, unknown = _event(family, child_id=other.child_id), _event(family, child_id=uuid.uuid4())
    receipt = await ingest(_device(family), _batch(foreign, unknown))
    assert receipt.rejected == [foreign.eid, unknown.eid]
    assert await _stored(db) == []


async def test_ingest_idle_device_rejects_everything(db: Database, clock: FixedClock, family: Family) -> None:
    ingest = IngestEvents(SqlUnitOfWork(db.sessions, clock), clock, _Bindings(), DailyEventQuota())
    event = _event(family)
    receipt = await ingest(_device(family), _batch(event))
    assert receipt.rejected == [event.eid]
    assert await _stored(db) == []


async def test_ingest_stores_rows_of_two_bound_children(
    ingest: IngestEvents, db: Database, family: Family, add_sibling: AddSibling
) -> None:
    sibling = await add_sibling(family)
    a, b = _event(family), _event(family, child_id=sibling)
    receipt = await ingest(_device(family), _batch(a, b))
    assert receipt.accepted == [a.eid, b.eid]
    assert {(r.child_id, r.device_id) for r in await _stored(db)} == {
        (family.child_id, family.device_id),
        (sibling, family.device_id),
    }


async def test_f3_1_ts_window_edges(ingest: IngestEvents, db: Database, clock: FixedClock, family: Family) -> None:
    now = clock.wall()
    inside = [_event(family, ts=now + FUTURE_SKEW), _event(family, ts=now - RETENTION)]
    outside = [
        _event(family, ts=now + FUTURE_SKEW + timedelta(seconds=1)),
        _event(family, ts=now - RETENTION - timedelta(seconds=1)),
    ]
    receipt = await ingest(_device(family), _batch(*inside, *outside))
    assert receipt.accepted == [e.eid for e in inside]
    assert receipt.rejected == [e.eid for e in outside]
    assert {r.eid for r in await _stored(db)} == {e.eid for e in inside}


async def test_f3_1_ts_in_another_timezone_is_compared_as_an_instant(
    ingest: IngestEvents, clock: FixedClock, family: Family
) -> None:
    plus7 = timezone(timedelta(hours=7))
    fine = _event(family, ts=clock.wall().astimezone(plus7))
    receipt = await ingest(_device(family), _batch(fine))
    assert receipt.accepted == [fine.eid]


async def test_f3_1_naive_ts_rejected_not_500(ingest: IngestEvents, db: Database, family: Family) -> None:
    naive = _event(family, ts=datetime(2026, 11, 29, 9, 0))
    good = _event(family)
    receipt = await ingest(_device(family), _batch(naive, good))
    assert (receipt.accepted, receipt.rejected) == ([good.eid], [naive.eid])
    assert [r.eid for r in await _stored(db)] == [good.eid]


async def test_f3_1_rejected_row_leaves_no_trace_and_resend_stays_rejected(
    ingest: IngestEvents, db: Database, family: Family
) -> None:
    stranger = _event(family, child_id=uuid.uuid4())
    for _ in range(2):
        assert (await ingest(_device(family), _batch(stranger))).rejected == [stranger.eid]
    assert await _stored(db) == []


async def test_f3_1_concurrent_batches_store_once(db: Database, clock: FixedClock, family: Family) -> None:
    """A retry while the first request still runs: each eid is accepted in exactly one answer."""
    events = [_event(family, clock=clock) for _ in range(50)]
    batch = _batch(*events)
    runs = [
        IngestEvents(SqlUnitOfWork(db.sessions, clock), clock, SqlProfileBindings(db.read_sessions), DailyEventQuota())
        for _ in range(2)
    ]
    first, second = await asyncio.gather(*(run(_device(family), batch) for run in runs))
    expected = sorted(e.eid for e in events)
    assert sorted(first.accepted + second.accepted) == expected
    assert sorted(first.duplicate + second.duplicate) == expected
    assert len(await _stored(db)) == 50


async def test_f3_1_logs_counts_only(db: Database, clock: FixedClock, family: Family) -> None:
    ingest = IngestEvents(
        SqlUnitOfWork(db.sessions, clock), clock, SqlProfileBindings(db.read_sessions), DailyEventQuota()
    )
    stranger = _event(family, child_id=uuid.uuid4())
    stale = _event(family, ts=clock.wall() - RETENTION - timedelta(days=1))
    good = _event(family)
    with capture_logs() as logs:
        await ingest(_device(family), _batch(good, stranger, stale))
    assert [(e["log_level"], e["event"]) for e in logs] == [("info", "events_rejected")]
    assert logs[0]["child_not_bound"] == 1 and logs[0]["ts_out_of_window"] == 1
    assert logs[0]["device_id"] == str(family.device_id)
    text = repr(logs)
    for secret in (good, stranger, stale):
        assert str(secret.eid) not in text and str(secret.child_id) not in text and secret.subject not in text


async def test_f3_1_successful_batch_logs_debug_counts(db: Database, clock: FixedClock, family: Family) -> None:
    ingest = IngestEvents(
        SqlUnitOfWork(db.sessions, clock), clock, SqlProfileBindings(db.read_sessions), DailyEventQuota()
    )
    with capture_logs() as logs:
        await ingest(_device(family), _batch(_event(family), _event(family)))
    assert [(e["log_level"], e["event"]) for e in logs] == [("debug", "events_ingested")]
    assert (logs[0]["accepted"], logs[0]["duplicate"], logs[0]["rejected"]) == (2, 0, 0)


# --- daily quota (security review M1) ---------------------------------------------------------


def _quota_ingest(db: Database, clock: FixedClock, limit: int) -> IngestEvents:
    return IngestEvents(
        SqlUnitOfWork(db.sessions, clock), clock, SqlProfileBindings(db.read_sessions), DailyEventQuota(limit=limit)
    )


async def _audit_rows(db: Database) -> list[tuple[str, str]]:
    async with db.sessions() as session:
        return [(r.action, r.target) for r in (await session.execute(select(AuditLog))).scalars()]


async def test_f3_1_daily_quota_refuses_the_next_batch(db: Database, clock: FixedClock, family: Family) -> None:
    ingest = _quota_ingest(db, clock, limit=3)
    await ingest(_device(family), _batch(*[_event(family) for _ in range(3)]))
    with pytest.raises(EventQuotaExceeded) as caught:
        await ingest(_device(family), _batch(_event(family)))
    assert caught.value.retry_after == 53_098  # 09:15:02 UTC → next UTC midnight
    assert len(await _stored(db)) == 3


async def test_f3_1_daily_quota_counts_only_stored_rows(db: Database, clock: FixedClock, family: Family) -> None:
    """A resent batch (duplicates) and rejected rows never use up the quota of a correct agent."""
    ingest = _quota_ingest(db, clock, limit=3)
    batch = _batch(_event(family), _event(family))
    for _ in range(3):
        await ingest(_device(family), batch)
    await ingest(_device(family), _batch(*[_event(family, child_id=uuid.uuid4()) for _ in range(5)]))
    receipt = await ingest(_device(family), _batch(_event(family)))
    assert len(receipt.accepted) == 1


async def test_f3_1_daily_quota_audits_once_per_day(db: Database, clock: FixedClock, family: Family) -> None:
    ingest = _quota_ingest(db, clock, limit=1)
    await ingest(_device(family), _batch(_event(family)))
    with capture_logs() as logs:
        for _ in range(3):
            with pytest.raises(EventQuotaExceeded):
                await ingest(_device(family), _batch(_event(family)))
    assert await _audit_rows(db) == [(EVENT_QUOTA_AUDIT, f"device:{family.device_id}")]
    assert [(e["log_level"], e["event"]) for e in logs] == [("warning", "event_quota_exceeded")]


async def test_f3_1_daily_quota_reopens_the_next_day(db: Database, clock: FixedClock, family: Family) -> None:
    ingest = _quota_ingest(db, clock, limit=1)
    await ingest(_device(family), _batch(_event(family)))
    with pytest.raises(EventQuotaExceeded):
        await ingest(_device(family), _batch(_event(family)))
    clock.advance(timedelta(seconds=53_098))
    receipt = await ingest(_device(family), _batch(_event(family, clock=clock)))
    assert len(receipt.accepted) == 1


async def test_f3_1_daily_quota_is_per_device(db: Database, clock: FixedClock, family: Family, seed: Seed) -> None:
    ingest = _quota_ingest(db, clock, limit=1)
    other = await seed()
    await ingest(_device(family), _batch(_event(family)))
    receipt = await ingest(_device(other), _batch(_event(other)))
    assert len(receipt.accepted) == 1


# --- review PR #115: quota edge cases and rejected rows ---------------------------------------


async def test_f3_1_pure_resend_at_the_cap_gets_its_receipt_not_429(
    db: Database, clock: FixedClock, family: Family
) -> None:
    """A lost 200 at exactly the cap: the retry holds only known eids, so it is answered, not refused."""
    ingest = _quota_ingest(db, clock, limit=3)
    batch = _batch(*[_event(family, clock=clock) for _ in range(3)])
    first = await ingest(_device(family), batch)
    again = await ingest(_device(family), batch)
    assert again.accepted == [] and again.duplicate == first.accepted
    mixed = _batch(*batch.events, _event(family, clock=clock))
    with pytest.raises(EventQuotaExceeded):  # one genuinely new row past the cap
        await ingest(_device(family), mixed)
    assert len(await _stored(db)) == 3


async def test_f3_1_concurrent_batches_cannot_overshoot_the_quota(
    db: Database, clock: FixedClock, family: Family
) -> None:
    quota = DailyEventQuota(limit=100)
    runs = [
        IngestEvents(SqlUnitOfWork(db.sessions, clock), clock, SqlProfileBindings(db.read_sessions), quota)
        for _ in range(10)
    ]
    results = await asyncio.gather(
        *(run(_device(family), _batch(*[_event(family, clock=clock) for _ in range(50)])) for run in runs),
        return_exceptions=True,
    )
    assert sum(isinstance(r, EventQuotaExceeded) for r in results) == 8
    assert len(await _stored(db)) == 100


async def test_f3_1_failed_write_gives_the_reservation_back(
    db: Database, clock: FixedClock, family: Family, monkeypatch: pytest.MonkeyPatch
) -> None:
    ingest = _quota_ingest(db, clock, limit=2)

    async def boom(*_args: object, **_kwargs: object) -> set[uuid.UUID]:
        raise RuntimeError("disk full")

    with monkeypatch.context() as patch:
        patch.setattr(ingest, "_store", boom)
        with pytest.raises(RuntimeError):
            await ingest(_device(family), _batch(_event(family), _event(family)))
    assert len((await ingest(_device(family), _batch(_event(family), _event(family)))).accepted) == 2


async def test_f3_1_rejected_eid_that_already_exists_leaves_the_stored_row_untouched(
    ingest: IngestEvents, db: Database, clock: FixedClock, family: Family
) -> None:
    """Stored first, later resent with an out-of-window ts: judged on the new copy (rejected), row untouched."""
    stored = _event(family, clock=clock)
    await ingest(_device(family), _batch(stored))
    stale = _event(family, eid=stored.eid, ts=clock.wall() - timedelta(days=200))
    receipt = await ingest(_device(family), _batch(stale))
    assert receipt.rejected == [stored.eid]
    assert [row.ts.replace(tzinfo=UTC) for row in await _stored(db)] == [stored.ts]


async def test_f3_1_same_eid_twice_first_copy_rejected(ingest: IngestEvents, db: Database, family: Family) -> None:
    eid = uuid.uuid4()
    bad = _event(family, eid=eid, child_id=uuid.uuid4())
    good = _event(family, eid=eid)
    receipt = await ingest(_device(family), _batch(bad, good))
    assert receipt.rejected == [eid] and receipt.duplicate == [eid] and receipt.accepted == []
    assert await _stored(db) == []


# --- T-046: no upload of a child while its purge on this PC is open -------------------------------


async def _open_purge(db: Database, device_id: uuid.UUID, child_id: uuid.UUID, clock: FixedClock) -> None:
    async with SqlUnitOfWork(db.sessions, clock) as uow:
        await uow.purges.upsert(device_id, child_id, clock.wall())
        await uow.commit()


async def test_f3_4_gate_rejects_until_done(
    ingest: IngestEvents, db: Database, clock: FixedClock, family: Family
) -> None:
    await _open_purge(db, family.device_id, family.child_id, clock)
    event = _event(family, clock=clock)
    with capture_logs() as logs:
        receipt = await ingest(_device(family), _batch(event))
    assert (receipt.accepted, receipt.duplicate, receipt.rejected) == ([], [], [event.eid])
    assert await _stored(db) == []
    (line,) = [entry for entry in logs if entry["event"] == "events_rejected"]
    assert line["purge_pending"] == 1
    async with SqlUnitOfWork(db.sessions, clock) as uow:  # the PC acked its purge "done"
        await uow.purges.delete(family.device_id, family.child_id)
        await uow.commit()
    again = await ingest(_device(family), _batch(_event(family, clock=clock)))
    assert len(again.accepted) == 1


async def test_f3_4_gate_is_per_child_and_per_device(
    ingest: IngestEvents, db: Database, clock: FixedClock, family: Family, seed: Seed, add_sibling: AddSibling
) -> None:
    sibling = await add_sibling(family)
    other = await seed()
    await _open_purge(db, family.device_id, family.child_id, clock)
    await _open_purge(db, other.device_id, other.child_id, clock)
    gated, free = _event(family, clock=clock), _event(family, clock=clock, child_id=sibling)
    receipt = await ingest(_device(family), _batch(gated, free))
    assert (receipt.accepted, receipt.rejected) == ([free.eid], [gated.eid])


class _PurgeAfterRead:
    """``ProfileBindings`` that lets a purge commit right after the binding read (T-046 race)."""

    def __init__(self, db: Database, clock: FixedClock, family: Family) -> None:
        self._db, self._clock, self._family = db, clock, family

    async def bound_children(self, device: DeviceRecord) -> tuple[uuid.UUID, ...]:
        await _open_purge(self._db, self._family.device_id, self._family.child_id, self._clock)
        return (self._family.child_id,)


async def test_f3_4_gate_checked_in_write_txn(db: Database, clock: FixedClock, family: Family) -> None:
    ingest = IngestEvents(
        SqlUnitOfWork(db.sessions, clock), clock, _PurgeAfterRead(db, clock, family), DailyEventQuota()
    )
    event = _event(family, clock=clock)
    receipt = await ingest(_device(family), _batch(event))
    assert receipt.rejected == [event.eid]
    assert await _stored(db) == []


async def test_f3_4_gate_rejects_while_the_server_still_deletes_events(
    ingest: IngestEvents, db: Database, clock: FixedClock, family: Family
) -> None:
    """Net review I1: the server deletes the events in batches after the gate commits; until the last
    batch, the child's uploads are refused even from a PC that already acked its purge."""
    async with db.sessions() as session, session.begin():
        await session.execute(update(Child).values(history_clearing_since=clock.wall()))
    event = _event(family, clock=clock)
    receipt = await ingest(_device(family), _batch(event))
    assert receipt.rejected == [event.eid] and await _stored(db) == []


# --- T-111: the child leaves the PC between the binding read and the write -------------------------


class _UnbindAfterRead:
    """``ProfileBindings`` that lets a removal commit right after the binding read; ``erase`` deletes the child too."""

    def __init__(self, db: Database, family: Family, erase: bool) -> None:
        self._db, self._family, self._erase = db, family, erase

    async def bound_children(self, device: DeviceRecord) -> tuple[uuid.UUID, ...]:
        async with self._db.sessions() as session, session.begin():
            await session.execute(delete(DeviceProfile).where(DeviceProfile.child_id == self._family.child_id))
            if self._erase:
                await session.execute(delete(Child).where(Child.id == self._family.child_id))
        return (self._family.child_id,)


@pytest.mark.parametrize("erase", [False, True])
async def test_f4_1_upload_during_unbinding_is_rejected(
    db: Database, clock: FixedClock, family: Family, erase: bool
) -> None:
    ingest = IngestEvents(
        SqlUnitOfWork(db.sessions, clock), clock, _UnbindAfterRead(db, family, erase), DailyEventQuota()
    )
    event = _event(family)
    with capture_logs() as logs:
        receipt = await ingest(_device(family), _batch(event))
    assert (receipt.accepted, receipt.duplicate, receipt.rejected) == ([], [], [event.eid])
    assert await _stored(db) == []
    (line,) = [entry for entry in logs if entry["event"] == "events_rejected"]
    assert (line["child_not_bound"], line["purge_pending"]) == (1, 0)
