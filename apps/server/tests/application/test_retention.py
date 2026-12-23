"""``ApplyRetention``: the hourly round that applies the retention periods of PRIVACY.md (F3.4, spec T-046 §3.4).

Owner: SV-Server · Task: T-046
"""

from __future__ import annotations

import secrets
import uuid
from datetime import date, datetime, timedelta
from typing import TYPE_CHECKING

import pytest
from ogk_server.application.ports import Actor, NotFound
from ogk_server.application.retention import RETENTION_BATCH, STEPS, ApplyRetention, Step
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import (
    ChildRequest,
    Command,
    DailyRollup,
    DeviceRemoval,
    EnrollCode,
    ParentSession,
    Policy,
    RefreshToken,
    UsageEvent,
)
from ogk_server.infra.uow import SqlUnitOfWork
from sqlalchemy import func, insert, select
from structlog.testing import capture_logs

if TYPE_CHECKING:
    from conftest import AddHistory, AddSibling, Seed

DAY = timedelta(days=1)


def _apply(db: Database, clock: FixedClock, **kwargs: object) -> ApplyRetention:
    return ApplyRetention(SqlUnitOfWork(db.sessions, clock), clock, **kwargs)  # type: ignore[arg-type]


async def _count(db: Database, table: type) -> int:
    async with db.sessions() as session:
        return int(await session.scalar(select(func.count()).select_from(table)) or 0)


async def _values(db: Database, column: object) -> set[object]:
    async with db.sessions() as session:
        return set((await session.scalars(select(column))).all())  # type: ignore[call-overload]


async def test_f3_4_retention_events_rollups_requests_at_90_days(
    db: Database, clock: FixedClock, seed: Seed, add_history: AddHistory
) -> None:
    family = await seed()
    now = clock.wall()
    await add_history(family, at=now - 91 * DAY)
    async with db.sessions() as session, session.begin():  # a decided request is deleted by created_at too (D4)
        old = (await session.scalars(select(ChildRequest))).one()
        old.status, old.decided_at, old.decision_code = "approved", now - 2 * DAY, "by_parent"
    await add_history(family, at=now - 89 * DAY)  # after: T-048 allows one pending `more_time` per child
    report = await _apply(db, clock)()
    assert (report.counts["events"], report.counts["rollups"], report.counts["requests"]) == (1, 1, 1)
    assert await _values(db, UsageEvent.ts) == {now - 89 * DAY}
    assert await _values(db, DailyRollup.day) == {(now - 89 * DAY).date()}
    assert await _values(db, ChildRequest.created_at) == {now - 89 * DAY}


async def test_f3_4_retention_rollup_cutoff_is_the_utc_day(db: Database, clock: FixedClock, seed: Seed) -> None:
    family = await seed()
    cutoff = (clock.wall() - 90 * DAY).date()
    async with db.sessions() as session, session.begin():
        for day in (cutoff - DAY, cutoff):
            session.add(DailyRollup(child_id=family.child_id, day=day, type="app_stop", subject="a.exe", total_sec=1))
    await _apply(db, clock)()
    assert await _values(db, DailyRollup.day) == {cutoff}


async def _policy(db: Database, child_id: uuid.UUID, version: int, issued_at: datetime) -> None:
    async with db.sessions() as session, session.begin():
        session.add(
            Policy(
                child_id=child_id,
                version=version,
                body={"version": version},
                signature=bytes([version]) * 64,
                kid="srv-2026-12",
                issued_at=issued_at,
                expires_at=issued_at + 7 * DAY,
                created_by=uuid.uuid4(),
            )
        )


async def test_f3_4_retention_replaced_policies(
    db: Database, clock: FixedClock, seed: Seed, add_sibling: AddSibling
) -> None:
    family = await seed()
    lonely = await add_sibling(family)
    now = clock.wall()
    await _policy(db, family.child_id, 1, now - 200 * DAY)
    await _policy(db, family.child_id, 2, now - 100 * DAY)  # replaced v1 more than 90 days ago
    await _policy(db, family.child_id, 3, now - 10 * DAY)  # replaced v2 only 10 days ago
    await _policy(db, lonely, 1, now - 200 * DAY)  # the only version: never deleted
    report = await _apply(db, clock)()
    assert report.counts["policies"] == 1
    async with db.sessions() as session:
        left = {(row.child_id, row.version) for row in await session.execute(select(Policy.child_id, Policy.version))}
    assert left == {(family.child_id, 2), (family.child_id, 3), (lonely, 1)}


async def test_f3_4_retention_commands_at_30_days(db: Database, clock: FixedClock, seed: Seed) -> None:
    family = await seed()
    now = clock.wall()
    async with db.sessions() as session, session.begin():
        for age in (31, 29):
            created = now - age * DAY
            session.add(
                Command(
                    device_id=family.device_id,
                    child_id=family.child_id,
                    kind="lock",
                    args={},
                    created_at=created,
                    not_after=created + timedelta(minutes=5),
                )
            )
    await _apply(db, clock)()
    assert await _values(db, Command.created_at) == {now - 29 * DAY}


async def test_f3_4_retention_done_removals_only(
    db: Database, clock: FixedClock, seed: Seed, add_sibling: AddSibling
) -> None:
    family = await seed()
    sibling = await add_sibling(family)
    now = clock.wall()
    async with db.sessions() as session, session.begin():
        session.add(DeviceRemoval(device_id=family.device_id, child_id=family.child_id, created_at=now, done_at=now))
        session.add(DeviceRemoval(device_id=family.device_id, child_id=sibling, created_at=now))
    await _apply(db, clock)()
    assert await _values(db, DeviceRemoval.child_id) == {sibling}


async def test_f3_4_retention_sessions_tokens_codes(db: Database, clock: FixedClock, seed: Seed) -> None:
    family = await seed()
    now = clock.wall()
    async with db.sessions() as session, session.begin():
        for name, expires in (("old", now - timedelta(seconds=1)), ("live", now + timedelta(hours=1))):
            session.add(
                ParentSession(
                    id_hash=name[0] * 64, parent_id=family.parent_id, expires_at=expires, csrf_secret="c" * 64
                )
            )
        for name, expires, used in (("x", now, False), ("y", now + DAY, False), ("z", now + DAY, True)):
            session.add(
                RefreshToken(
                    token_hash=name * 64,
                    device_id=family.device_id,
                    family_id=uuid.uuid4(),
                    expires_at=expires,
                    used=used,
                )
            )
        for name, expires in (("a", now - timedelta(hours=25)), ("b", now - timedelta(hours=23))):
            session.add(
                EnrollCode(
                    code_hash=name * 64, child_id=family.child_id, created_at=expires - timedelta(minutes=10),
                    expires_at=expires,
                )
            )  # fmt: skip
    report = await _apply(db, clock)()
    assert (report.counts["sessions"], report.counts["refresh_tokens"], report.counts["enroll_codes"]) == (1, 1, 1)
    assert await _values(db, ParentSession.id_hash) == {"l" * 64}
    assert await _values(db, RefreshToken.token_hash) == {"y" * 64, "z" * 64}  # used tokens stay for reuse detection
    assert await _values(db, EnrollCode.code_hash) == {"b" * 64}


async def test_f3_4_retention_batches(db: Database, clock: FixedClock, seed: Seed) -> None:
    """12 000 old rows, batches of 5 000: three transactions, and the next round has nothing left."""
    family = await seed()
    old = clock.wall() - 100 * DAY
    rows = [
        {
            "eid": uuid.uuid4(),
            "ts": old,
            "device_id": family.device_id,
            "child_id": family.child_id,
            "type": "app_stop",
            "subject": "a.exe",
            "duration_sec": 1,
            "policy_id": uuid.uuid4(),
        }
        for _ in range(12_000)
    ]
    async with db.sessions() as session, session.begin():
        for start in range(0, len(rows), 500):
            await session.execute(insert(UsageEvent), rows[start : start + 500])
    calls: list[int] = []
    events: Step = dict(STEPS)["events"]

    async def counted(u: SqlUnitOfWork, now: datetime, n: int) -> int:  # type: ignore[override]
        calls.append(n)
        return await events(u, now, n)

    report = await _apply(db, clock, steps=(("events", counted),))()
    assert (report.counts["events"], report.more, calls) == (12_000, False, [RETENTION_BATCH] * 3)
    assert await _count(db, UsageEvent) == 0


async def test_f3_4_retention_full_round_asks_for_more(
    db: Database, clock: FixedClock, seed: Seed, monkeypatch: pytest.MonkeyPatch
) -> None:
    family = await seed()
    for _ in range(3):
        async with db.sessions() as session, session.begin():
            session.add(
                ParentSession(
                    id_hash=secrets.token_hex(32),
                    parent_id=family.parent_id,
                    expires_at=clock.wall() - DAY,
                    csrf_secret="c" * 64,
                )
            )
    monkeypatch.setattr("ogk_server.application.retention.MAX_BATCHES", 1)
    report = await _apply(db, clock, batch=2)()
    assert (report.counts["sessions"], report.more) == (2, True)


async def test_f3_4_retention_logs_counts_only(
    db: Database, clock: FixedClock, seed: Seed, add_history: AddHistory
) -> None:
    family = await seed()
    await add_history(family, at=clock.wall() - 100 * DAY)
    with capture_logs() as logs:
        await _apply(db, clock)()
    (line,) = [entry for entry in logs if entry["event"] == "retention_round"]
    assert line["events"] == 1
    assert all(isinstance(value, int) for key, value in line.items() if key not in {"event", "log_level"})


async def test_f3_4_retention_repo_is_system_only(db: Database, clock: FixedClock, seed: Seed) -> None:
    family = await seed()
    async with SqlUnitOfWork(db.sessions, clock) as uow:
        for actor in (Actor.parent(family.parent_id), Actor.child_view(family.child_id)):
            with pytest.raises(NotFound):
                await uow.retention.delete_events_before(clock.wall(), 10, actor)
            with pytest.raises(NotFound):
                await uow.retention.delete_rollups_before(date(2030, 1, 1), 10, actor)


async def test_f3_4_quiet_retention_round_logs_nothing(db: Database, clock: FixedClock) -> None:
    with capture_logs() as logs:
        report = await _apply(db, clock)()
    assert not any(report.counts.values())
    assert logs == []
