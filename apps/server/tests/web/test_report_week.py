"""GetWeekReport → WeekVM (spec T-041 §2 "Week report").

Owner: SV-Server · Task: T-041
"""

from __future__ import annotations

import uuid
from datetime import UTC, date, datetime, timedelta
from typing import TYPE_CHECKING, Any

import pytest
from ogk_core.i18n.translator import Translator
from ogk_server.application.ports import Actor, NotFound
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import DailyRollup
from ogk_server.infra.uow import SqlUnitOfWork
from ogk_server.web.report_presenter import present_today, present_week
from ogk_server.web.reports import GetWeekReport
from ogk_server.web.viewmodels import ChildTodayVM, WeekVM, load_week

if TYPE_CHECKING:
    from conftest import AddPolicy, Seed

NOW = datetime(2026, 12, 19, 3, 0, tzinfo=UTC)  # 2026-12-19 in Ho Chi Minh
TODAY = date(2026, 12, 19)
BODY: dict[str, Any] = {
    "tz": "Asia/Ho_Chi_Minh",
    "apps": [{"name": "minecraft.exe", "category": "games"}, {"name": "winword.exe", "category": "education"}],
}


@pytest.fixture
def week(db: Database) -> GetWeekReport:
    clock = FixedClock(NOW)
    return GetWeekReport(SqlUnitOfWork(db.read_sessions, clock, read_only=True), clock)


async def _row(db: Database, child_id: uuid.UUID, day: date, subject: str, sec: int, type_: str = "app_stop") -> None:
    async with db.sessions() as session, session.begin():
        session.add(DailyRollup(child_id=child_id, day=day, type=type_, subject=subject, total_sec=sec, count=1))


async def test_f3_2_week_seven_days_oldest_first_and_totals(
    db: Database, seed: Seed, add_policy: AddPolicy, week: GetWeekReport
) -> None:
    family = await seed()
    await add_policy(family.child_id, 1, body=BODY)
    await _row(db, family.child_id, TODAY, "minecraft.exe", 600)
    await _row(db, family.child_id, TODAY, "winword.exe", 60)
    await _row(db, family.child_id, TODAY - timedelta(days=6), "unknown.exe", 30)  # first day of the window
    await _row(db, family.child_id, TODAY - timedelta(days=7), "old.exe", 999)  # outside
    await _row(db, family.child_id, TODAY, "x.example", 5000, "domain_query")  # not app time (D1)
    vm = await week(Actor.parent(family.parent_id), family.child_id)
    assert vm.child_id == str(family.child_id)
    assert vm.days == [str(TODAY - timedelta(days=n)) for n in range(6, -1, -1)]
    assert vm.seconds_per_day == [30, 0, 0, 0, 0, 0, 660]
    assert vm.seconds_per_category == {
        "education": 60,
        "entertainment": 0,
        "social": 0,
        "games": 600,
        "adult": 0,
        "uncategorized": 30,
    }
    assert vm.has_app_data is True


async def test_f3_2_week_no_rows_has_all_six_keys_and_no_data(db: Database, seed: Seed, week: GetWeekReport) -> None:
    family = await seed()
    vm = await week(Actor.parent(family.parent_id), family.child_id)
    assert vm.seconds_per_day == [0] * 7
    assert set(vm.seconds_per_category) == set(load_week().seconds_per_category)
    assert set(vm.seconds_per_category.values()) == {0}
    assert vm.has_app_data is False


async def test_f3_2_week_category_not_in_the_six_is_uncategorized(
    db: Database, seed: Seed, add_policy: AddPolicy, week: GetWeekReport
) -> None:
    """A policy written by a newer server may carry a category this report does not know."""
    family = await seed()
    await add_policy(family.child_id, 1, body={"apps": [{"name": "a.exe", "category": "newcat"}]})
    await _row(db, family.child_id, TODAY, "a.exe", 40)
    vm = await week(Actor.parent(family.parent_id), family.child_id)
    assert vm.seconds_per_category["uncategorized"] == 40


async def test_f3_2_week_other_parent_and_unknown_child_404(db: Database, seed: Seed, week: GetWeekReport) -> None:
    mine, other = await seed(), await seed()
    await _row(db, mine.child_id, TODAY, "a.exe", 10)
    with pytest.raises(NotFound):
        await week(Actor.parent(other.parent_id), mine.child_id)
    with pytest.raises(NotFound):
        await week(Actor.parent(mine.parent_id), uuid.uuid4())


async def test_f3_2_week_does_not_leak_another_child(db: Database, seed: Seed, week: GetWeekReport) -> None:
    mine, other = await seed(), await seed()
    await _row(db, other.child_id, TODAY, "leak.exe", 77)
    vm = await week(Actor.parent(mine.parent_id), mine.child_id)
    assert vm.seconds_per_day == [0] * 7


# ---------- a chosen week (T-104) ----------
async def test_f3_2_week_page_week_param(db: Database, seed: Seed, week: GetWeekReport) -> None:
    family = await seed()
    actor = Actor.parent(family.parent_id)
    await _row(db, family.child_id, date(2026, 12, 6), "a.exe", 60)  # the Sunday that opens the week
    await _row(db, family.child_id, date(2026, 12, 13), "a.exe", 900)  # the next Sunday: outside
    vm = await week(actor, family.child_id, "2026-12-09")
    assert (vm.days[0], vm.days[-1]) == ("2026-12-06", "2026-12-12")
    assert vm.seconds_per_day == [60, 0, 0, 0, 0, 0, 0]
    assert vm.max_day == "2026-12-19"
    assert (await week(actor, family.child_id, "junk")).days[0] == "2026-12-13"  # the current week


def test_f3_2_week_average_ignores_future_days() -> None:
    days = [f"2026-12-{n}" for n in range(20, 27)]
    vm = WeekVM("c", days, [3600, 1200, 0, 0, 0, 0, 0], {"games": 4800}, max_day="2026-12-21")
    shown = present_week(vm, Translator(locale="en"))
    assert shown.avg_text == "40 min"  # 80 minutes over the 2 days begun
    assert [text for _, text in shown.day_rows] == ["60 min", "20 min"] + [
        "No data"
    ] * 5  # a day to come is not "0 min"


def test_f3_2_no_data_is_not_zero() -> None:
    tr = Translator(locale="en")
    week_vm = WeekVM("c", ["2026-12-20"], [0], {"games": 0}, has_app_data=False)
    assert present_week(week_vm, tr).total_text == "No data"
    today_vm = ChildTodayVM("c", "An", 0, 3600, has_app_data=False)
    assert present_today(today_vm, tr).used_text == "No data"
