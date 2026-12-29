"""RollUpUsage: recompute-and-replace of ``daily_rollup`` per child (spec T-041 §3.2).

Owner: SV-Server · Task: T-041, T-046, T-112
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, date, datetime, timedelta
from typing import TYPE_CHECKING

import pytest
from ogk_server.application.command_envelope import CommandSigner
from ogk_server.application.history import ClearChildHistory
from ogk_server.application.policy_edit import DEFAULT_TZ
from ogk_server.application.ports import Actor
from ogk_server.application.rollup import RollupReport, RollUpUsage
from ogk_server.infra.audit import SqlAuditRepo
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import DailyRollup, UsageEvent
from ogk_server.infra.repositories import SqlChildRepo, SqlRollupRepo
from ogk_server.infra.retention_repos import SqlHistoryRepo
from ogk_server.infra.uow import SqlUnitOfWork
from ogk_server.workers.rollup import window_days
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession
from structlog.testing import capture_logs

if TYPE_CHECKING:
    from conftest import AddPolicy, Family, Seed

NOW = datetime(2026, 12, 19, 3, 0, tzinfo=UTC)  # 10:00 on 2026-12-19 in Ho Chi Minh
Rows = dict[tuple[date, str, str], tuple[int, int]]


@pytest.fixture
def now_clock() -> FixedClock:
    return FixedClock(NOW)


@pytest.fixture
def roll_up(db: Database, now_clock: FixedClock) -> RollUpUsage:
    return RollUpUsage(SqlUnitOfWork(db.sessions, now_clock), now_clock)


async def _event(
    db: Database, family: Family, ts: datetime, type_: str = "app_stop", subject: str = "a.exe", sec: int = 30
) -> None:
    async with db.sessions() as session, session.begin():
        session.add(
            UsageEvent(
                eid=uuid.uuid4(),
                ts=ts,
                device_id=family.device_id,
                child_id=family.child_id,
                type=type_,
                subject=subject,
                duration_sec=sec,
                policy_id=uuid.uuid4(),
            )
        )


async def _rows(db: Database, child_id: uuid.UUID) -> Rows:
    async with db.read_sessions() as session:
        stmt = select(DailyRollup).where(DailyRollup.child_id == child_id)
        return {(r.day, r.type, r.subject): (r.total_sec, r.count) for r in await session.scalars(stmt)}


async def test_f3_2_rollup_day_boundary_uses_the_policy_tz(
    db: Database, seed: Seed, add_policy: AddPolicy, roll_up: RollUpUsage
) -> None:
    family = await seed()
    await add_policy(family.child_id, 1, body={"tz": "Asia/Ho_Chi_Minh"})
    await _event(db, family, datetime(2026, 12, 18, 16, 59, 59, tzinfo=UTC), sec=10)
    await _event(db, family, datetime(2026, 12, 18, 17, 0, 0, tzinfo=UTC), sec=20)
    await roll_up(2)
    assert await _rows(db, family.child_id) == {
        (date(2026, 12, 18), "app_stop", "a.exe"): (10, 1),
        (date(2026, 12, 19), "app_stop", "a.exe"): (20, 1),
    }


async def test_f3_2_event_almost_seven_days_old_is_rolled_up(
    db: Database, seed: Seed, add_policy: AddPolicy, roll_up: RollUpUsage
) -> None:
    """At 10:00 an event 6 days 23 hours old is from the eighth local date; the hourly round must reach it."""
    family = await seed()
    await add_policy(family.child_id, 1, body={"tz": "Asia/Ho_Chi_Minh"})
    await _event(db, family, NOW - timedelta(days=6, hours=23), sec=40)
    await roll_up(window_days(12))
    assert await _rows(db, family.child_id) == {(date(2026, 12, 12), "app_stop", "a.exe"): (40, 1)}


@pytest.mark.parametrize(
    ("tz", "start", "end", "first", "last"),
    [  # NOW = 10:00 on 12-19 in Ho Chi Minh (UTC+7), 19:00 on 12-18 in Los Angeles (UTC-8)
        ("Asia/Ho_Chi_Minh", datetime(2026, 12, 17, 17, tzinfo=UTC), datetime(2026, 12, 19, 17, tzinfo=UTC), 18, 19),
        ("America/Los_Angeles", datetime(2026, 12, 17, 8, tzinfo=UTC), datetime(2026, 12, 19, 8, tzinfo=UTC), 17, 18),
    ],
)
async def test_f3_2_rollup_window_edges_are_local_midnights(
    db: Database,
    seed: Seed,
    add_policy: AddPolicy,
    roll_up: RollUpUsage,
    tz: str,
    start: datetime,
    end: datetime,
    first: int,
    last: int,
) -> None:
    """A 2-day window is [local midnight of yesterday, local midnight of tomorrow), not UTC midnights."""
    family = await seed()
    await add_policy(family.child_id, 1, body={"tz": tz})
    second = timedelta(seconds=1)
    await _event(db, family, start - second, subject="before.exe")
    await _event(db, family, start, subject="first.exe")
    await _event(db, family, end - second, subject="last.exe")
    await _event(db, family, end, subject="after.exe")
    await roll_up(2)
    assert await _rows(db, family.child_id) == {
        (date(2026, 12, first), "app_stop", "first.exe"): (30, 1),
        (date(2026, 12, last), "app_stop", "last.exe"): (30, 1),
    }


async def test_f3_2_rollup_sums_and_counts_by_day_type_subject(db: Database, seed: Seed, roll_up: RollUpUsage) -> None:
    family = await seed()
    for minute in (0, 1, 2):
        await _event(db, family, NOW - timedelta(minutes=minute), sec=60)
    await _event(db, family, NOW, "domain_query", "x.example", 3600)
    await _event(db, family, NOW, "blocked_domain", "x.example", 0)
    report = await roll_up(2)
    day = date(2026, 12, 19)
    assert await _rows(db, family.child_id) == {
        (day, "app_stop", "a.exe"): (180, 3),
        (day, "domain_query", "x.example"): (3600, 1),
        (day, "blocked_domain", "x.example"): (0, 1),
    }
    assert report == RollupReport(children=1, failed=0)


async def test_f3_2_rollup_idempotent(db: Database, seed: Seed, roll_up: RollUpUsage) -> None:
    family = await seed()
    await _event(db, family, NOW, sec=45)
    await roll_up(2)
    first = await _rows(db, family.child_id)
    await roll_up(2)
    await roll_up(7)
    assert await _rows(db, family.child_id) == first == {(date(2026, 12, 19), "app_stop", "a.exe"): (45, 1)}


async def test_f3_2_rollup_without_policy_uses_the_default_tz(db: Database, seed: Seed, roll_up: RollUpUsage) -> None:
    assert DEFAULT_TZ == "Asia/Ho_Chi_Minh"
    family = await seed()
    await _event(db, family, datetime(2026, 12, 18, 17, 30, tzinfo=UTC))
    await roll_up(2)
    assert list(await _rows(db, family.child_id)) == [(date(2026, 12, 19), "app_stop", "a.exe")]


async def test_f3_2_late_events_appear_in_the_next_round_of_their_window(
    db: Database, seed: Seed, roll_up: RollUpUsage
) -> None:
    """An offline PC uploads 3 days late: the 2-day round misses it, the 7-day round folds it in."""
    family = await seed()
    await _event(db, family, NOW)  # keeps the child in the 2-day pick-up
    await _event(db, family, NOW - timedelta(days=3), subject="late.exe")
    await roll_up(2)
    assert (date(2026, 12, 16), "app_stop", "late.exe") not in await _rows(db, family.child_id)
    await roll_up(7)
    assert (date(2026, 12, 16), "app_stop", "late.exe") in await _rows(db, family.child_id)


async def test_f3_2_rollup_90_days_after_an_outage(db: Database, seed: Seed, roll_up: RollUpUsage) -> None:
    family = await seed()
    await _event(db, family, NOW - timedelta(days=80))
    await roll_up(2)
    await roll_up(7)
    assert await _rows(db, family.child_id) == {}
    await roll_up(90)
    assert len(await _rows(db, family.child_id)) == 1


async def test_f3_2_rollup_removes_a_day_whose_events_are_gone(db: Database, seed: Seed, roll_up: RollUpUsage) -> None:
    """Recompute means replace: a row with no source event any more must not linger."""
    family = await seed()
    await _event(db, family, NOW)
    await roll_up(2)
    async with db.sessions() as session, session.begin():
        await session.execute(delete(UsageEvent).where(UsageEvent.child_id == family.child_id))  # rollup rows stay
    await _event(db, family, NOW - timedelta(hours=1), subject="b.exe")
    await roll_up(2)
    assert list(await _rows(db, family.child_id)) == [(date(2026, 12, 19), "app_stop", "b.exe")]


async def test_f3_2_one_failing_child_does_not_stop_the_others(
    db: Database, seed: Seed, roll_up: RollUpUsage, monkeypatch: pytest.MonkeyPatch
) -> None:
    bad, good = await seed(), await seed()
    for family in (bad, good):
        await _event(db, family, NOW, subject="secret-subject.exe")
    original = SqlRollupRepo.replace

    async def flaky(self: SqlRollupRepo, child_id: uuid.UUID, *args: object, **kwargs: object) -> None:
        if child_id == bad.child_id:
            raise RuntimeError("boom")
        await original(self, child_id, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(SqlRollupRepo, "replace", flaky)
    with capture_logs() as logs:
        report = await roll_up(2)
    assert report == RollupReport(children=2, failed=1)
    assert await _rows(db, bad.child_id) == {}
    assert len(await _rows(db, good.child_id)) == 1
    failures = [entry for entry in logs if entry["event"] == "rollup_child_failed"]
    assert [(e["child_id"], e["error_class"]) for e in failures] == [(str(bad.child_id), "RuntimeError")]
    assert "secret-subject" not in repr(logs)  # never the subject (CLAUDE.md logging rule)


async def test_f3_2_rollup_crash_midway_rolls_back(
    db: Database, seed: Seed, roll_up: RollUpUsage, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The delete and the inserts are one transaction: a failure after the delete leaves the old rows."""
    family = await seed()
    await _event(db, family, NOW, sec=10)
    await roll_up(2)
    await _event(db, family, NOW, sec=5)
    real_execute = AsyncSession.execute
    calls = {"n": 0}

    async def failing_insert(self: AsyncSession, stmt: object, *args: object, **kwargs: object) -> object:
        calls["n"] += 1
        if "INSERT" in str(stmt).upper() and "daily_rollup" in str(stmt):
            raise RuntimeError("disk full")
        return await real_execute(self, stmt, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(AsyncSession, "execute", failing_insert)
    report = await roll_up(2)
    monkeypatch.undo()
    assert report.failed == 1
    assert await _rows(db, family.child_id) == {(date(2026, 12, 19), "app_stop", "a.exe"): (10, 1)}


async def test_f3_2_rollup_no_events_no_children(roll_up: RollUpUsage) -> None:
    assert await roll_up(2) == RollupReport(children=0, failed=0)


async def test_f3_2_rollup_uses_the_system_actor(
    seed: Seed, roll_up: RollUpUsage, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[Actor] = []
    original = SqlRollupRepo.children_with_events

    async def spy(self: SqlRollupRepo, since: datetime, actor: Actor) -> list[uuid.UUID]:
        seen.append(actor)
        return await original(self, since, actor)

    monkeypatch.setattr(SqlRollupRepo, "children_with_events", spy)
    await roll_up(2)
    assert seen == [Actor.system()]


async def test_f3_2_rollup_clamps_absurd_totals(db: Database, seed: Seed, roll_up: RollUpUsage) -> None:
    """25 000 events of 86 400 s would overflow a 32-bit column and roll back the child's report for good."""
    family = await seed()
    async with db.sessions() as session, session.begin():
        session.add_all(
            UsageEvent(
                eid=uuid.uuid4(),
                ts=NOW,
                device_id=family.device_id,
                child_id=family.child_id,
                type="app_stop",
                subject="a.exe",
                duration_sec=86_400,
                policy_id=uuid.uuid4(),
            )
            for _ in range(25_000)
        )
    assert await roll_up(2) == RollupReport(children=1, failed=0)
    assert await _rows(db, family.child_id) == {(date(2026, 12, 19), "app_stop", "a.exe"): (2**31 - 1, 25_000)}


async def test_f3_2_rollup_reads_with_the_read_unit_of_work(
    db: Database, seed: Seed, now_clock: FixedClock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Reads and grouping happen outside the write transaction; the write unit of work only replaces."""
    family = await seed()
    await _event(db, family, NOW)
    writes, reads = SqlUnitOfWork(db.sessions, now_clock), SqlUnitOfWork(db.read_sessions, now_clock, read_only=True)
    used: list[str] = []
    for name in ("children_with_events", "policy_tz", "events", "replace"):
        original = getattr(SqlRollupRepo, name)

        async def spy(self: SqlRollupRepo, *args: object, _o: object = original, _n: str = name) -> object:
            used.append(_n)
            return await _o(self, *args)  # type: ignore[operator]

        monkeypatch.setattr(SqlRollupRepo, name, spy)
    await RollUpUsage(writes, now_clock, reads)(2)
    assert used == ["children_with_events", "policy_tz", "events", "replace"]
    assert len(await _rows(db, family.child_id)) == 1


async def test_f3_2_rollup_does_not_hold_the_write_lock_while_reading(
    db: Database, seed: Seed, now_clock: FixedClock, hold_write_lock: object
) -> None:
    """With a writer in a transaction, the read phase still runs; only the final replace needs the lock."""
    family = await seed()
    await _event(db, family, NOW)
    reads = SqlUnitOfWork(db.read_sessions, now_clock, read_only=True)
    async with reads as u:  # a read session is not blocked by an open write transaction (WAL)
        async with hold_write_lock():  # type: ignore[operator]
            found = await u.rollups.children_with_events(NOW - timedelta(days=3), Actor.system())
    assert found == [family.child_id]


# --- T-046: "Delete all my child's data" against a stale rollup round (T-041 §8.3 item 1) ----------


class _NoSigner:
    kid = "srv-test"

    def sign(self, body: dict[str, object]) -> bytes:
        return b"s" * 64


def _clear(db: Database, clock: FixedClock) -> ClearChildHistory:
    return ClearChildHistory(SqlUnitOfWork(db.sessions, clock), CommandSigner(_NoSigner(), None), clock)  # type: ignore[arg-type]


class _ClearAfterRead:
    """A read unit of work whose ``exit``-th block end lets the parent clear the history (the race)."""

    def __init__(self, inner: SqlUnitOfWork, clear: Callable[[], Awaitable[object]], exit: int) -> None:
        self._inner, self._clear, self._left = inner, clear, exit

    async def __aenter__(self) -> SqlUnitOfWork:
        return await self._inner.__aenter__()

    async def __aexit__(self, *exc: object) -> None:
        await self._inner.__aexit__(*exc)  # type: ignore[arg-type]
        self._left -= 1
        if self._left == 0:
            await self._clear()


async def test_f3_4_delete_then_rollup_leaves_zero(
    db: Database, seed: Seed, roll_up: RollUpUsage, now_clock: FixedClock
) -> None:
    family = await seed()
    await _event(db, family, NOW - timedelta(hours=1))
    await roll_up(2)
    assert await _rows(db, family.child_id) != {}
    await _clear(db, now_clock)(Actor.parent(family.parent_id), family.child_id, None)
    assert await _rows(db, family.child_id) == {}
    await roll_up(2)
    assert await _rows(db, family.child_id) == {}


async def test_f3_4_stale_rollup_round_writes_nothing_after_delete(
    db: Database, seed: Seed, now_clock: FixedClock
) -> None:
    """The round read An's events before the deletion committed; its write must not bring them back."""
    family = await seed()
    await _event(db, family, NOW - timedelta(hours=1))
    clear = _clear(db, now_clock)
    reader = _ClearAfterRead(
        SqlUnitOfWork(db.read_sessions, now_clock, read_only=True),
        lambda: clear(Actor.parent(family.parent_id), family.child_id, None),
        exit=2,  # 1: the list of children, 2: this child's events
    )
    roll_up = RollUpUsage(SqlUnitOfWork(db.sessions, now_clock), now_clock, reader)  # type: ignore[arg-type]
    report = await roll_up(2)
    assert report.failed == 0
    assert await _rows(db, family.child_id) == {}
    now_clock.advance(timedelta(minutes=5))
    await RollUpUsage(SqlUnitOfWork(db.sessions, now_clock), now_clock)(2)
    assert await _rows(db, family.child_id) == {}


def _spy(monkeypatch: pytest.MonkeyPatch, calls: list[str], cls: type, name: str) -> None:
    original = getattr(cls, name)

    async def spy(self: object, *args: object, **kwargs: object) -> object:
        calls.append(name)
        return await original(self, *args, **kwargs)

    monkeypatch.setattr(cls, name, spy)


async def test_f3_4_clear_and_rollup_lock_the_child_first(
    db: Database, seed: Seed, roll_up: RollUpUsage, now_clock: FixedClock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Security review M1: on PostgreSQL (READ COMMITTED) the rollup's check only sees a committed clear
    if both transactions take the child row first; SQLite already serialises writers."""
    family = await seed()
    await _event(db, family, NOW - timedelta(hours=1))
    calls: list[str] = []
    _spy(monkeypatch, calls, SqlChildRepo, "lock")
    _spy(monkeypatch, calls, SqlAuditRepo, "exists_since")
    _spy(monkeypatch, calls, SqlHistoryRepo, "start_clear")
    await roll_up(2)
    assert calls == ["lock", "exists_since"]
    calls.clear()
    await _clear(db, now_clock)(Actor.parent(family.parent_id), family.child_id, None)
    assert calls == ["lock", "start_clear"]


async def test_f3_4_rollup_skips_a_child_whose_events_are_still_being_deleted(
    db: Database, seed: Seed, roll_up: RollUpUsage, now_clock: FixedClock
) -> None:
    """Net review I1: the rollups are gone at once, the events in later batches; no round rebuilds them."""
    from ogk_server.infra.models import Child
    from sqlalchemy import update

    family = await seed()
    await _event(db, family, NOW - timedelta(hours=1))
    async with db.sessions() as session, session.begin():
        await session.execute(update(Child).values(history_clearing_since=NOW))
    report = await roll_up(2)
    assert report.failed == 0 and await _rows(db, family.child_id) == {}
