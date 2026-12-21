"""SqlRollupRepo: what the rollup worker reads and rewrites; system actor only (spec T-041 §3.6).

Owner: SV-Server · Task: T-041
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, date, datetime, timedelta
from typing import TYPE_CHECKING

import pytest
from ogk_server.application.ports import Actor, NotFound, RollupEvent
from ogk_server.infra import repositories
from ogk_server.infra.db import Database
from ogk_server.infra.models import DailyRollup, UsageEvent
from ogk_server.infra.repositories import SqlRollupRepo
from sqlalchemy import select

if TYPE_CHECKING:  # conftest is not importable at runtime under --import-mode=importlib
    from conftest import AddPolicy, Family, Seed

SYSTEM = Actor.system()
T0 = datetime(2026, 12, 18, 16, 59, 59, tzinfo=UTC)
T1 = datetime(2026, 12, 18, 17, 0, 0, tzinfo=UTC)


async def _event(db: Database, family: Family, ts: datetime, type_: str = "app_stop", subject: str = "a.exe") -> None:
    async with db.sessions() as session, session.begin():
        session.add(
            UsageEvent(
                eid=uuid.uuid4(),
                ts=ts,
                device_id=family.device_id,
                child_id=family.child_id,
                type=type_,
                subject=subject,
                duration_sec=30,
                policy_id=uuid.uuid4(),
            )
        )


async def _rows(db: Database, child_id: uuid.UUID) -> dict[tuple[date, str, str], tuple[int, int]]:
    async with db.read_sessions() as session:
        stmt = select(DailyRollup).where(DailyRollup.child_id == child_id)
        return {(r.day, r.type, r.subject): (r.total_sec, r.count) for r in await session.scalars(stmt)}


async def test_f3_2_children_with_events_since(db: Database, seed: Seed) -> None:
    recent, old, quiet = await seed(), await seed(), await seed()
    await _event(db, recent, T1)
    await _event(db, old, datetime(2026, 12, 1, tzinfo=UTC))
    async with db.read_sessions() as session:
        found = await SqlRollupRepo(session).children_with_events(datetime(2026, 12, 18, tzinfo=UTC), SYSTEM)
    assert found == [recent.child_id]
    assert quiet.child_id not in found


async def test_f3_2_policy_tz_from_latest_version(db: Database, seed: Seed, add_policy: AddPolicy) -> None:
    family, without = await seed(), await seed()
    await add_policy(family.child_id, 1, body={"tz": "UTC"})
    await add_policy(family.child_id, 2, body={"tz": "Europe/Paris"})
    async with db.read_sessions() as session:
        repo = SqlRollupRepo(session)
        assert await repo.policy_tz(family.child_id, SYSTEM) == "Europe/Paris"
        assert await repo.policy_tz(without.child_id, SYSTEM) is None


async def test_f3_2_policy_tz_missing_or_not_text_is_none(db: Database, seed: Seed, add_policy: AddPolicy) -> None:
    family = await seed()
    await add_policy(family.child_id, 1, body={"tz": 7})
    async with db.read_sessions() as session:
        assert await SqlRollupRepo(session).policy_tz(family.child_id, SYSTEM) is None


async def test_f3_2_events_half_open_window_of_one_child(db: Database, seed: Seed) -> None:
    family, other = await seed(), await seed()
    await _event(db, family, T0, subject="in.exe")
    await _event(db, family, T1, subject="edge.exe")  # == end: excluded
    await _event(db, other, T0, subject="leak.exe")
    async with db.read_sessions() as session:
        rows = await SqlRollupRepo(session).events(family.child_id, T0, T1, SYSTEM)
    assert rows == [RollupEvent(T0, "app_stop", "in.exe", 30)]


async def test_f3_2_events_read_in_chunks_keep_every_row_in_order(
    db: Database, seed: Seed, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A long window is read a chunk at a time, yielding to the event loop after each (review #121)."""
    monkeypatch.setattr(repositories, "EVENT_CHUNK", 2)
    yields = 0
    real_sleep = asyncio.sleep

    async def counting_sleep(delay: float) -> None:
        nonlocal yields
        yields += 1
        await real_sleep(delay)

    family = await seed()
    for minute in range(5):
        await _event(db, family, T0 - timedelta(minutes=minute), subject=f"{minute}.exe")
    monkeypatch.setattr(asyncio, "sleep", counting_sleep)
    async with db.read_sessions() as session:
        rows = await SqlRollupRepo(session).events(family.child_id, T0 - timedelta(hours=1), T1, SYSTEM)
    assert [r.subject for r in rows] == ["4.exe", "3.exe", "2.exe", "1.exe", "0.exe"]
    assert yields == 3  # chunks of 2, 2, 1


async def test_f3_2_replace_deletes_only_the_window_of_that_child(db: Database, seed: Seed) -> None:
    family, other = await seed(), await seed()
    d = [date(2026, 12, n) for n in (16, 17, 18, 19)]
    async with db.sessions() as session, session.begin():
        repo = SqlRollupRepo(session)
        await repo.replace(family.child_id, d[0], d[3], {(x, "app_stop", "a.exe"): (60, 2) for x in d}, SYSTEM)
        await repo.replace(other.child_id, d[0], d[3], {(d[1], "app_stop", "a.exe"): (5, 1)}, SYSTEM)
    async with db.sessions() as session, session.begin():
        # second round covers 18..19 only: 16 and 17 stay, 18 is recomputed, 19 disappears (no totals)
        await SqlRollupRepo(session).replace(
            family.child_id, d[2], d[3], {(d[2], "app_stop", "a.exe"): (90, 3)}, SYSTEM
        )
    assert await _rows(db, family.child_id) == {
        (d[0], "app_stop", "a.exe"): (60, 2),
        (d[1], "app_stop", "a.exe"): (60, 2),
        (d[2], "app_stop", "a.exe"): (90, 3),
    }
    assert await _rows(db, other.child_id) == {(d[1], "app_stop", "a.exe"): (5, 1)}


async def test_f3_2_replace_is_idempotent(db: Database, seed: Seed) -> None:
    family = await seed()
    day = date(2026, 12, 18)
    totals = {(day, "domain_query", "x.example"): (120, 4)}
    for _ in range(2):
        async with db.sessions() as session, session.begin():
            await SqlRollupRepo(session).replace(family.child_id, day, day, totals, SYSTEM)
    assert await _rows(db, family.child_id) == totals


async def test_f3_2_replace_rolls_back_with_the_transaction(db: Database, seed: Seed) -> None:
    family = await seed()
    day = date(2026, 12, 18)
    async with db.sessions() as session, session.begin():
        await SqlRollupRepo(session).replace(family.child_id, day, day, {(day, "app_stop", "a.exe"): (1, 1)}, SYSTEM)
    with pytest.raises(RuntimeError):
        async with db.sessions() as session, session.begin():
            await SqlRollupRepo(session).replace(
                family.child_id, day, day, {(day, "app_stop", "b.exe"): (2, 1)}, SYSTEM
            )
            raise RuntimeError("crash midway")
    assert await _rows(db, family.child_id) == {(day, "app_stop", "a.exe"): (1, 1)}


@pytest.mark.parametrize("actor", [Actor.parent(uuid.uuid4()), Actor.child_view(uuid.uuid4())])
async def test_f3_2_rollup_repo_refuses_every_actor_but_system(db: Database, actor: Actor) -> None:
    child, at, day = uuid.uuid4(), datetime(2026, 12, 18, tzinfo=UTC), date(2026, 12, 18)
    async with db.sessions() as session:
        repo = SqlRollupRepo(session)
        calls = (
            lambda: repo.children_with_events(at, actor),
            lambda: repo.policy_tz(child, actor),
            lambda: repo.events(child, at, at, actor),
            lambda: repo.replace(child, day, day, {}, actor),
        )
        for call in calls:
            with pytest.raises(NotFound):
                await call()
