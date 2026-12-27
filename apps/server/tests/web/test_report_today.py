"""GetChildToday → ChildTodayVM (spec T-041 §2 "Today report").

Owner: SV-Server · Task: T-041
"""

from __future__ import annotations

import uuid
from datetime import UTC, date, datetime, timedelta
from typing import TYPE_CHECKING, Any

import pytest
from ogk_server.application.ports import Actor, EncryptedColumn, NotFound
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.field_cipher import AesGcmFieldCipher
from ogk_server.infra.models import ChildRequest, DailyRollup, Device, DeviceProfile
from ogk_server.infra.uow import SqlUnitOfWork
from ogk_server.web.reports import ONLINE_WINDOW, GetChildToday
from ogk_server.web.viewmodels import DeviceVM, RequestVM, UsageItem
from sqlalchemy import update

if TYPE_CHECKING:
    from conftest import AddPolicy, Seed

NOW = datetime(2026, 12, 19, 3, 0, tzinfo=UTC)  # Saturday 10:00 in Ho Chi Minh
TODAY = date(2026, 12, 19)
BODY: dict[str, Any] = {
    "tz": "Asia/Ho_Chi_Minh",
    "quota_min": {"weekday": 90, "weekend": 120},
    "apps": [{"name": "minecraft.exe", "category": "games"}],
    "domains": [{"suffix": "learn.test", "category": "education"}],
}


@pytest.fixture
def now_clock() -> FixedClock:
    return FixedClock(NOW)


@pytest.fixture
def today(db: Database, now_clock: FixedClock, field_cipher: AesGcmFieldCipher) -> GetChildToday:
    return GetChildToday(SqlUnitOfWork(db.read_sessions, now_clock, read_only=True), field_cipher, now_clock)


async def _row(
    db: Database, child_id: uuid.UUID, type_: str, subject: str, sec: int, n: int = 1, day: date = TODAY
) -> None:
    async with db.sessions() as session, session.begin():
        session.add(DailyRollup(child_id=child_id, day=day, type=type_, subject=subject, total_sec=sec, count=n))


async def test_f3_2_today_used_quota_and_top_lists(
    db: Database, seed: Seed, add_policy: AddPolicy, today: GetChildToday
) -> None:
    family = await seed()
    await add_policy(family.child_id, 1, body={**BODY, "quota_min": {"weekday": 90, "weekend": 120}})
    for i in range(12):  # 12 apps: only 10 come back
        await _row(db, family.child_id, "app_stop", f"app{i:02}.exe", 100 + i)
    await _row(db, family.child_id, "app_stop", "minecraft.exe", 5000)
    await _row(db, family.child_id, "app_stop", "old.exe", 9999, day=TODAY - timedelta(days=1))  # not today
    await _row(db, family.child_id, "domain_query", "x.learn.test", 600)
    await _row(db, family.child_id, "domain_query", "other.example", 600)  # tie: by subject
    vm = await today(Actor.parent(family.parent_id), family.child_id)
    assert vm.child_id == str(family.child_id)
    assert vm.name == "enc"  # decrypted with the child-name column and the child id (T-051)
    assert vm.quota_sec == 120 * 60  # Saturday → weekend quota
    assert vm.used_sec == 5000 + sum(100 + i for i in range(12))  # app_stop only (D1)
    assert len(vm.top_apps) == 10
    assert vm.top_apps[0] == UsageItem("minecraft.exe", "games", 5000)
    assert [a.seconds for a in vm.top_apps[1:]] == sorted((100 + i for i in range(12)), reverse=True)[:9]
    assert vm.top_domains == [
        UsageItem("other.example", "uncategorized", 600),
        UsageItem("x.learn.test", "education", 600),
    ]
    assert (vm.has_app_data, vm.has_web_data) == (True, True)


async def test_f3_2_today_weekday_quota(
    db: Database, seed: Seed, add_policy: AddPolicy, field_cipher: AesGcmFieldCipher
) -> None:
    family = await seed()
    await add_policy(family.child_id, 1, body=BODY)
    friday = FixedClock(NOW - timedelta(days=1))
    use_case = GetChildToday(SqlUnitOfWork(db.read_sessions, friday, read_only=True), field_cipher, friday)
    assert (await use_case(Actor.parent(family.parent_id), family.child_id)).quota_sec == 90 * 60


async def test_f3_2_today_blocked_count_and_no_data_flags(
    db: Database, seed: Seed, add_policy: AddPolicy, today: GetChildToday
) -> None:
    family = await seed()
    await add_policy(family.child_id, 1, body=BODY)
    await _row(db, family.child_id, "blocked_app", "a.exe", 0, 3)
    await _row(db, family.child_id, "blocked_domain", "x.test", 0, 4)
    await _row(db, family.child_id, "app_start", "a.exe", 0, 9)  # not a block
    vm = await today(Actor.parent(family.parent_id), family.child_id)
    assert vm.blocked_count == 7
    assert (vm.used_sec, vm.top_apps, vm.top_domains) == (0, [], [])
    assert (vm.has_app_data, vm.has_web_data) == (False, False)  # "no data yet", not 0 minutes


async def test_f3_2_today_without_policy_has_no_quota(db: Database, seed: Seed, today: GetChildToday) -> None:
    family = await seed()
    await _row(db, family.child_id, "app_stop", "unknown.exe", 30)
    vm = await today(Actor.parent(family.parent_id), family.child_id)
    assert vm.quota_sec is None
    assert vm.top_apps == [UsageItem("unknown.exe", "uncategorized", 30)]


async def test_f1_1_zero_quota_is_not_unlimited(
    db: Database, seed: Seed, add_policy: AddPolicy, today: GetChildToday
) -> None:
    family = await seed()
    await add_policy(family.child_id, 1, body={**BODY, "quota_min": {"weekday": 90, "weekend": 0}})
    vm = await today(Actor.parent(family.parent_id), family.child_id)
    assert vm.quota_sec == 0  # Saturday: a saved 0, not "no policy"


async def test_f3_2_today_uses_the_policy_tz_for_the_day(
    db: Database, seed: Seed, add_policy: AddPolicy, today: GetChildToday
) -> None:
    """03:00 UTC is still the 18th in Los Angeles: yesterday's rows are 'today' there."""
    family = await seed()
    await add_policy(family.child_id, 1, body={**BODY, "tz": "America/Los_Angeles"})
    await _row(db, family.child_id, "app_stop", "la.exe", 11, day=date(2026, 12, 18))
    await _row(db, family.child_id, "app_stop", "hcm.exe", 22, day=TODAY)
    vm = await today(Actor.parent(family.parent_id), family.child_id)
    assert [a.subject for a in vm.top_apps] == ["la.exe"]


async def test_f3_2_today_pending_requests_and_devices(db: Database, seed: Seed, today: GetChildToday) -> None:
    family = await seed()
    asked = datetime(2026, 12, 19, 2, 30, tzinfo=UTC)
    eid = uuid.uuid4()
    async with db.sessions() as session, session.begin():
        session.add(
            ChildRequest(
                eid=eid,
                child_id=family.child_id,
                device_id=family.device_id,
                kind="more_time",
                minutes=15,
                reason="homework",
                status="pending",
                created_at=asked,
            )
        )
        await session.execute(
            update(Device)
            .where(Device.id == family.device_id)
            .values(last_seen=NOW - timedelta(minutes=2), last_flags=["dns_tamper"])
        )
        await session.execute(
            update(DeviceProfile).where(DeviceProfile.device_id == family.device_id).values(last_policy_version=4)
        )
    vm = await today(Actor.parent(family.parent_id), family.child_id)
    assert vm.pending_requests == [
        RequestVM(str(eid), "more_time", None, 15, "homework", "2026-12-19T02:30:00+00:00", "pending")
    ]
    assert vm.devices == [
        DeviceVM(str(family.device_id), "", True, "2026-12-19T02:58:00+00:00", None, 4, ["dns_tamper"], 1)
    ]


@pytest.mark.parametrize(
    ("age", "online"),
    [(timedelta(minutes=3), True), (timedelta(minutes=3, seconds=1), False), (None, False)],
)
async def test_f3_2_device_online_window(
    db: Database, seed: Seed, today: GetChildToday, age: timedelta | None, online: bool
) -> None:
    assert ONLINE_WINDOW == timedelta(minutes=3)
    family = await seed()
    seen = None if age is None else NOW - age
    async with db.sessions() as session, session.begin():
        await session.execute(update(Device).where(Device.id == family.device_id).values(last_seen=seen))
    device = (await today(Actor.parent(family.parent_id), family.child_id)).devices[0]
    assert device.online is online
    assert device.last_seen == ("" if seen is None else seen.isoformat(timespec="seconds"))


async def test_f3_2_today_hostname_goes_through_the_cipher(
    db: Database, seed: Seed, today: GetChildToday, field_cipher: AesGcmFieldCipher
) -> None:
    family = await seed()
    stored = field_cipher.encrypt(EncryptedColumn.DEVICE_HOSTNAME, family.device_id, "pc-1")
    async with db.sessions() as session, session.begin():
        await session.execute(update(Device).where(Device.id == family.device_id).values(hostname_enc=stored))
    assert (await today(Actor.parent(family.parent_id), family.child_id)).devices[0].hostname == "pc-1"


async def test_f3_2_today_pending_requests_at_most_21(db: Database, seed: Seed, today: GetChildToday) -> None:
    family = await seed()
    async with db.sessions() as session, session.begin():
        for i in range(25):
            session.add(
                ChildRequest(
                    eid=uuid.uuid4(),
                    child_id=family.child_id,
                    device_id=family.device_id,
                    kind="wrong_block",  # one pending `more_time` per child (T-048 D4)
                    subject=f"site{i}.test",
                    status="pending",
                    created_at=NOW - timedelta(minutes=i),
                )
            )
    assert (
        len((await today(Actor.parent(family.parent_id), family.child_id)).pending_requests) == 21
    )  # 20 reports + 1 `more_time`


async def test_f3_2_report_other_parent_404(db: Database, seed: Seed, today: GetChildToday) -> None:
    mine, other = await seed(), await seed()
    await _row(db, mine.child_id, "app_stop", "a.exe", 10)
    with pytest.raises(NotFound):
        await today(Actor.parent(other.parent_id), mine.child_id)


async def test_f3_2_report_unknown_child_404(seed: Seed, today: GetChildToday) -> None:
    family = await seed()
    with pytest.raises(NotFound):
        await today(Actor.parent(family.parent_id), uuid.uuid4())


async def test_f3_2_today_does_not_leak_another_child(db: Database, seed: Seed, today: GetChildToday) -> None:
    mine, other = await seed(), await seed()
    await _row(db, other.child_id, "app_stop", "leak.exe", 77)
    vm = await today(Actor.parent(mine.parent_id), mine.child_id)
    assert (vm.used_sec, vm.top_apps, vm.has_app_data) == (0, [], False)


async def test_nt3_pending_more_time_shown_after_20_reports(db: Database, seed: Seed, today: GetChildToday) -> None:
    """20 pending reports (the cap, T-048 D4) never push the child's newer ``more_time`` off the page."""
    family = await seed()
    asked = uuid.uuid4()
    async with db.sessions() as session, session.begin():
        for i in range(20):
            session.add(
                ChildRequest(
                    eid=uuid.uuid4(), child_id=family.child_id, device_id=family.device_id, kind="wrong_block",
                    subject=f"site{i}.test", status="pending", created_at=NOW - timedelta(hours=1, minutes=i),
                )
            )  # fmt: skip
        session.add(
            ChildRequest(
                eid=asked, child_id=family.child_id, device_id=family.device_id, kind="more_time", minutes=15,
                reason="homework", status="pending", created_at=NOW,
            )
        )  # fmt: skip
    shown = (await today(Actor.parent(family.parent_id), family.child_id)).pending_requests
    assert str(asked) in [r.id for r in shown]


# ---------- another day (T-104) ----------
async def test_f3_2_today_page_day_param(db: Database, seed: Seed, add_policy: AddPolicy, today: GetChildToday) -> None:
    family = await seed()
    await add_policy(family.child_id, 1, body=BODY)
    await _row(db, family.child_id, "app_stop", "minecraft.exe", 600)
    await _row(db, family.child_id, "app_stop", "old.exe", 60, day=TODAY - timedelta(days=3))
    actor = Actor.parent(family.parent_id)
    past = await today(actor, family.child_id, "2026-12-16")
    assert (past.used_sec, past.day, past.max_day, past.is_today) == (60, "2026-12-16", "2026-12-19", False)
    for raw in (None, "", "not-a-date", "2027-01-01", "2026-12-19"):  # missing, bad and future text: today
        vm = await today(actor, family.child_id, raw)
        assert (vm.used_sec, vm.day, vm.is_today) == (600, "2026-12-19", True), raw
    assert (await today(actor, family.child_id, "2020-01-01")).day == "2026-09-21"  # the oldest of the 90 days


async def test_f3_2_today_page_uses_child_timezone(
    db: Database, seed: Seed, add_policy: AddPolicy, today: GetChildToday, now_clock: FixedClock
) -> None:
    """18:00 UTC is already the next day for a child in Ho Chi Minh City."""
    family = await seed()
    await add_policy(family.child_id, 1, body=BODY)
    now_clock.advance(timedelta(hours=15))
    vm = await today(Actor.parent(family.parent_id), family.child_id)
    assert (vm.day, vm.is_today) == ("2026-12-20", True)
