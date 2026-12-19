"""F3.2 acceptance: top 10 and the week chart from 90 days of rollup, each under one second.

06 ``test_report_top10``. A SQLite file database, as in CI; the use cases read only ``daily_rollup``
of one child through its primary key.

Owner: SV-Server · Task: T-041
"""

from __future__ import annotations

import time
import uuid
from datetime import UTC, date, datetime, timedelta
from typing import TYPE_CHECKING

from ogk_server.application.ports import Actor
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import DailyRollup
from ogk_server.infra.uow import SqlUnitOfWork
from ogk_server.web.reports import GetChildToday, GetWeekReport
from sqlalchemy import insert

if TYPE_CHECKING:
    from conftest import Seed

NOW = datetime(2026, 12, 19, 3, 0, tzinfo=UTC)
TODAY = date(2026, 12, 19)
DAYS, APPS, DOMAINS = 90, 60, 150
BUDGET_SEC = 1.0


class PlainCipher:
    def encrypt(self, plaintext: str) -> str:
        return plaintext

    def decrypt(self, stored: str) -> str:
        return stored


def _app_sec(index: int, day: int) -> int:
    return 100 + index + (day % 3)  # every app differs, so today's top 10 is unambiguous


def _domain_sec(index: int) -> int:
    return 1000 + (index * 7) % DOMAINS  # a permutation: all 150 values differ


def _rows(child_id: uuid.UUID, factor: int = 1) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for d in range(DAYS):
        day = TODAY - timedelta(days=d)
        for i in range(APPS):
            rows.append(_row(child_id, day, "app_stop", f"app{i:02}.example", factor * _app_sec(i, d), 1))
        for i in range(DOMAINS):
            rows.append(_row(child_id, day, "domain_query", f"site{i:03}.example", factor * _domain_sec(i), 1))
        for kind, i in (("blocked_app", 0), ("blocked_app", 1), ("blocked_domain", 0), ("blocked_domain", 1)):
            rows.append(_row(child_id, day, kind, f"blocked{i}.example", 0, 3))
    return rows


def _row(child_id: uuid.UUID, day: date, type_: str, subject: str, sec: int, count: int) -> dict[str, object]:
    return {"child_id": child_id, "day": day, "type": type_, "subject": subject, "total_sec": sec, "count": count}


async def test_f3_2_report_top10(db: Database, seed: Seed) -> None:
    mine, other = await seed(), await seed()
    async with db.sessions() as session, session.begin():
        await session.execute(insert(DailyRollup), _rows(mine.child_id) + _rows(other.child_id, factor=10))
    clock = FixedClock(NOW)
    uow = SqlUnitOfWork(db.read_sessions, clock, read_only=True)
    actor = Actor.parent(mine.parent_id)

    started = time.perf_counter()
    today = await GetChildToday(uow, PlainCipher(), clock)(actor, mine.child_id)
    today_sec = time.perf_counter() - started
    started = time.perf_counter()
    week = await GetWeekReport(uow, clock)(actor, mine.child_id)
    week_sec = time.perf_counter() - started

    expected_apps = sorted(range(APPS), key=lambda i: (-_app_sec(i, 0), f"app{i:02}.example"))[:10]
    assert [a.subject for a in today.top_apps] == [f"app{i:02}.example" for i in expected_apps]
    assert [a.seconds for a in today.top_apps] == [_app_sec(i, 0) for i in expected_apps]
    expected_sites = sorted(range(DOMAINS), key=lambda i: -_domain_sec(i))[:10]
    assert [d.subject for d in today.top_domains] == [f"site{i:03}.example" for i in expected_sites]
    assert today.used_sec == sum(_app_sec(i, 0) for i in range(APPS))  # the other child's x10 is not in it
    assert today.blocked_count == 4 * 3
    assert week.seconds_per_day == [sum(_app_sec(i, d) for i in range(APPS)) for d in range(6, -1, -1)]
    assert sum(week.seconds_per_category.values()) == sum(week.seconds_per_day)

    assert today_sec < BUDGET_SEC, f"today took {today_sec:.3f} s"
    assert week_sec < BUDGET_SEC, f"week took {week_sec:.3f} s"
