"""Check that the meter feeds hourly usage buckets for `app_stop` events and never lets them affect enforcement (T-103).

The buckets are charged with the meter's own delta (the same seconds as the budgets and the T-090 ledger),
only while the clock is anchored to server time, and they are flushed on stop, suspend and a policy change.

Owner: SV-Client · Task: T-103
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID
from zoneinfo import ZoneInfo

import pytest
from ogk_agent.modules import screen_time
from ogk_agent.modules.base import AgentContext
from ogk_agent.modules.event_recorder import EventRecorder
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.platform.fake.session import FakeSessionInfo
from ogk_agent.service.bus_messages import ForegroundChanged, PolicyActivated, PowerEvent, SessionChanged, UserInput
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.gate import EnforcementGate
from ogk_agent.service.status import StatusWriter
from ogk_agent.store.outbox import Outbox
from ogk_agent.store.state_store import StateStore
from ogk_core.domain.clock import TrustedTime
from ogk_core.domain.offline import NORMAL_RULES
from ogk_core.domain.policy import Policy
from ogk_core.domain.schedule import Schedule
from ogk_core.domain.usage_buckets import BucketContext, ClosedBucket
from structlog.testing import capture_logs

START = datetime(2026, 12, 19, 2, 0, 0, tzinfo=UTC)  # 09:00 in Ho Chi Minh City
HCM = "Asia/Ho_Chi_Minh"


class Runtime:
    """Real bus, gate and state file with a fake clock, so each test drives the meter tick by tick."""

    def __init__(self, root: Path, *, start: datetime = START, anchored: bool = True) -> None:
        self.clock = FakeClock(start)
        self.ctx = AgentContext(self.clock, TrustedTime(self.clock), root)
        if anchored:
            self.ctx.trusted_time.sync(start)  # server time has been seen at least once
        self.bus = EventBus()
        self.gate = EnforcementGate()
        self.gate.attach(self.bus)
        self.store = StateStore(root / "state.json")
        self.status = root / "status.json"
        self.modules: list[screen_time.ScreenTimeMeter] = []
        self.flushes: list[list[ClosedBucket]] = []

    @property
    def rows(self) -> list[ClosedBucket]:
        return [row for flush in self.flushes for row in flush]

    def sink(self, rows: Sequence[ClosedBucket]) -> None:
        self.flushes.append(list(rows))

    async def boot(self) -> screen_time.ScreenTimeMeter:
        module = screen_time.ScreenTimeMeter(
            self.bus,
            self.ctx,
            gate=self.gate,
            store=self.store,
            standalone=True,
            effective_rules=lambda: NORMAL_RULES,
            session_info=FakeSessionInfo(active=1),
            status_writer=StatusWriter(self.status),
            tick_interval_sec=3600,
        )
        module.set_usage_sink(self.sink)
        self.modules.append(module)
        await module.start()
        return module

    async def activate(self, *, policy_id: str = "policy", tz: str = HCM, child: str = "child") -> None:
        now = self.clock.wall()
        grid = Schedule.all_open()
        policy = Policy(
            policy_id=policy_id,
            child_id=child,
            version=1,
            issued_at=now,
            expires_at=now + timedelta(days=30),
            tz=ZoneInfo(tz),
            quota_min_weekday=600,
            quota_min_weekend=600,
            schedule_weekday=grid,
            schedule_weekend=grid,
            budgets={},
            app_rules=(),
            domain_rules=(),
            category_verdicts={},
            safesearch="strict",
            set_by_display="Parent",
            set_by_at=now,
        )
        await self.bus.publish(PolicyActivated(policy))

    async def tick(self, seconds: float = 1, *, idle: int | None = 0) -> None:
        self.clock.advance(seconds)
        if idle is not None:
            await self.bus.publish(UserInput(idle))
        await self.modules[-1].tick_once()

    async def use(self, exe: str, ticks: int, seconds: float = 1) -> None:
        await self.bus.publish(ForegroundChanged(exe, "games"))
        for _ in range(ticks):
            await self.tick(seconds)


@pytest.fixture
async def runtime(tmp_path: Path) -> AsyncIterator[Runtime]:
    runtime = Runtime(tmp_path)
    yield runtime
    for module in reversed(runtime.modules):
        await module.stop()
    runtime.bus.close()


def seconds_by_subject(rows: list[ClosedBucket]) -> dict[str, int]:
    totals: dict[str, int] = {}
    for row in rows:
        totals[row.subject] = totals.get(row.subject, 0) + row.seconds
    return totals


async def test_f3_1_app_stop_charged_with_meter_delta_only(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate()
    await runtime.use("minecraft.exe", 3)
    await runtime.tick(5, idle=301)  # idle: the meter counts nothing, so no event time either
    await runtime.bus.publish(SessionChanged("lock", 1))
    await runtime.tick()  # session locked: not counted
    await module.stop()
    assert runtime.rows == [
        ClosedBucket(BucketContext("child", "policy", HCM), "minecraft.exe", START, 3),
    ]


async def test_nt2_invalid_names_share_one_bucket_slot(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate()
    for number in range(29):
        name = f"C:/Games/private-{number}.exe" if number % 2 else f"Private Window {number}"
        await runtime.use(name, 1)
    await runtime.use("minecraft.exe", 1)
    await module.stop()
    assert [(row.subject, row.seconds) for row in runtime.rows] == [("minecraft.exe", 1), ("unknown", 29)]


@pytest.mark.parametrize(
    ("first", "second", "expected"),
    [("Cafe!.exe", "Cafe.exe", "cafe.exe"), ("", "bad", "unknown")],
)
async def test_nt2_equivalent_names_share_one_row(runtime: Runtime, first: str, second: str, expected: str) -> None:
    module = await runtime.boot()
    await runtime.activate()
    await runtime.use(first, 1)
    await runtime.use(second, 1)
    await module.stop()
    assert [(row.subject, row.seconds) for row in runtime.rows] == [(expected, 2)]


async def test_nt2_subject_length_is_checked_after_sanitising(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate()
    stem = "a" * 60
    await runtime.use(stem + "!.exe", 1)  # cleaned to the same name as the next line
    await runtime.use(stem + ".exe", 1)
    # Truncating before the length check could hide the tail of this name and leave only a short prefix.
    await runtime.use("a" + " " * 260 + "b.exe", 1)
    await module.stop()
    assert sorted((row.subject, row.seconds) for row in runtime.rows) == [(stem + ".exe", 2), ("unknown", 1)]


async def test_nt2_a_program_called_other_is_not_the_overflow_row(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate()
    await runtime.use("other", 2)  # not an exe name: it must not pose as the overflow row
    await runtime.use("x" * 61 + ".exe", 1)  # 65 characters is a legal name and keeps its own row
    await module.stop()
    assert [(row.subject, row.seconds) for row in runtime.rows] == [("unknown", 2), ("x" * 61 + ".exe", 1)]


@pytest.mark.parametrize("foreground", [None, ""])
async def test_nt2_missing_foreground_is_recorded_as_unknown(
    runtime: Runtime, monkeypatch: pytest.MonkeyPatch, foreground: str | None
) -> None:
    module = await runtime.boot()
    await runtime.activate()
    # Before a foreground notification, the meter may have no program name to attach to counted time.
    if foreground == "":
        monkeypatch.setattr(module, "_subject", foreground)
    await runtime.tick()
    await module.stop()
    assert [(row.subject, row.seconds) for row in runtime.rows] == [("unknown", 1)]


def test_f3_1_usage_sink_skips_nonpositive_rows(runtime: Runtime, tmp_path: Path) -> None:
    child = UUID(int=1)
    context = BucketContext(str(child), "policy", HCM)
    outbox = Outbox(tmp_path / "outbox.db")
    try:
        recorder = EventRecorder(runtime.bus, runtime.ctx, outbox, device_id=UUID(int=2), child_id=child)
        # The sink rejects empty rows even if a caller supplies one, so it cannot mark a report as having data.
        recorder.record_usage(
            [
                ClosedBucket(context, "a.exe", START, 0),
                ClosedBucket(context, "b.exe", START, -1),
                ClosedBucket(context, "c.exe", START, 1),
            ]
        )
        assert [(row.subject, row.duration_sec) for row in outbox.batch()] == [("c.exe", 1)]
    finally:
        outbox.close()


async def test_f3_1_event_seconds_equal_the_t090_ledger(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate()
    await runtime.use("a.exe", 40)
    await runtime.use("b.exe", 25, 0.9998)
    await module.stop()
    ledger = {row.subject: row.seconds for row in module.today_rows()}
    events = seconds_by_subject(runtime.rows)
    assert events["a.exe"] == ledger["a.exe"] == 40
    assert abs(events["b.exe"] - ledger["b.exe"]) <= 1  # one carries a fraction, the other is apportioned


async def test_f3_1_no_buckets_before_server_time(tmp_path: Path) -> None:
    runtime = Runtime(tmp_path, anchored=False)
    module = await runtime.boot()
    await runtime.activate()
    await runtime.use("minecraft.exe", 30)
    assert module.today_rows()  # the child's own ledger still counts
    await module.stop()
    assert runtime.rows == []
    runtime.bus.close()


async def test_f3_1_nothing_without_a_policy(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.use("minecraft.exe", 10)
    await module.stop()
    assert runtime.rows == []  # `UsageEvent.policy_id` is required: no policy, no event


async def test_f3_1_open_buckets_flushed_on_stop(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate()
    await runtime.use("a.exe", 10)
    assert runtime.flushes == []  # the bucket is still open
    await module.stop()
    assert [seconds_by_subject(flush) for flush in runtime.flushes] == [{"a.exe": 10}]


async def test_f3_1_stop_saves_before_flushing_usage(runtime: Runtime, monkeypatch: pytest.MonkeyPatch) -> None:
    module = await runtime.boot()
    await runtime.activate()
    await runtime.use("a.exe", 10)
    calls: list[str] = []

    def save() -> None:
        calls.append("save")

    def sink(_rows: Sequence[ClosedBucket]) -> None:
        calls.append("flush")

    monkeypatch.setattr(module, "_save", save)
    module.set_usage_sink(sink)
    await module.stop()
    assert calls == ["save", "flush"]


async def test_f3_1_supervisor_restart_flushes_once_then_starts_fresh(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate()
    await runtime.use("a.exe", 10)
    await module.stop()
    await module.start()  # the supervisor restarts the same object
    await runtime.use("a.exe", 5)
    await module.stop()
    assert [seconds_by_subject(flush) for flush in runtime.flushes] == [{"a.exe": 10}, {"a.exe": 5}]


async def test_f3_1_bucket_closes_by_itself_at_the_end_of_the_hour(runtime: Runtime) -> None:
    await runtime.boot()
    await runtime.activate()
    await runtime.use("a.exe", 60)
    await runtime.tick(3600, idle=301)  # an hour later with nobody at the PC: the closed bucket still goes out
    assert [seconds_by_subject(flush) for flush in runtime.flushes] == [{"a.exe": 60}]


async def test_f3_1_open_seconds_leave_every_five_minutes(runtime: Runtime) -> None:
    """The parent's page must not wait for the end of the hour; `ts` stays the start of the hour."""
    await runtime.boot()
    await runtime.activate()
    await runtime.use("minecraft.exe", 59, 5)
    assert runtime.rows == []  # 295 s: not due yet
    await runtime.tick(5)
    await runtime.use("minecraft.exe", 60, 5)
    row = ClosedBucket(BucketContext("child", "policy", HCM), "minecraft.exe", START, 300)
    assert runtime.flushes == [[row], [row]]


async def test_f3_1_early_flush_reports_the_last_use_of_an_idle_child(runtime: Runtime) -> None:
    await runtime.boot()
    await runtime.activate()
    await runtime.use("minecraft.exe", 2, 5)
    for _ in range(60):
        await runtime.tick(5, idle=301)
    assert seconds_by_subject(runtime.rows) == {"minecraft.exe": 10}
    assert len(runtime.flushes) == 1  # nothing open: no empty flush


async def test_f3_1_early_flushes_lose_no_fraction_of_a_second(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate()
    await runtime.use("minecraft.exe", 220, 2.75)  # due after 302.5 s, then again after 605 s
    await module.stop()
    assert [row.seconds for row in runtime.rows] == [302, 303]  # the half second moved to the second row


async def test_f1_3_early_flush_runs_after_the_lock_and_the_state_file(
    runtime: Runtime, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A slow disk may delay the report, never the lock."""
    order: list[str] = []
    module = await runtime.boot()
    await runtime.activate()
    publish, write = module._publish_enforcement, module._write_due_files

    async def publishing(*args: Any) -> None:
        order.append("enforce")
        await publish(*args)

    def writing(*args: Any) -> None:
        order.append("state")
        write(*args)

    await runtime.use("minecraft.exe", 59, 5)
    monkeypatch.setattr(module, "_publish_enforcement", publishing)
    monkeypatch.setattr(module, "_write_due_files", writing)
    module.set_usage_sink(lambda _rows: order.append("report"))
    await runtime.tick(5)
    assert order == ["enforce", "state", "report"]


async def test_f3_1_early_flush_never_crosses_local_midnight(tmp_path: Path) -> None:
    midnight = datetime(2026, 12, 19, 18, 15, tzinfo=UTC)  # 00:00 in Kathmandu: not on a UTC hour
    runtime = Runtime(tmp_path, start=midnight - timedelta(seconds=150))
    module = await runtime.boot()
    await runtime.activate(tz="Asia/Kathmandu")
    await runtime.use("minecraft.exe", 60, 5)
    assert [(row.start, row.seconds) for row in runtime.rows] == [
        (midnight - timedelta(minutes=15), 150),
        (midnight, 150),
    ]
    await module.stop()
    runtime.bus.close()


async def test_f3_1_context_frozen_at_charge_time(runtime: Runtime) -> None:
    await runtime.boot()
    await runtime.activate(policy_id="p1")
    await runtime.use("a.exe", 10)
    await runtime.activate(policy_id="p2")  # a new policy flushes the old context first
    assert [(row.context.policy_id, row.seconds) for row in runtime.rows] == [("p1", 10)]
    await runtime.use("a.exe", 4)
    await runtime.modules[-1].stop()
    assert [(row.context.policy_id, row.seconds) for row in runtime.rows] == [("p1", 10), ("p2", 4)]


async def test_f3_1_suspend_flushes(runtime: Runtime) -> None:
    await runtime.boot()
    await runtime.activate()
    await runtime.use("a.exe", 7)
    await runtime.bus.publish(PowerEvent("suspend"))
    assert [seconds_by_subject(flush) for flush in runtime.flushes] == [{"a.exe": 7}]


async def test_f3_1_app_stop_delta_split_at_local_midnight(tmp_path: Path) -> None:
    start = datetime(2026, 12, 19, 16, 59, 50, tzinfo=UTC)  # 23:59:50 in Ho Chi Minh City
    runtime = Runtime(tmp_path, start=start)
    module = await runtime.boot()
    await runtime.activate()
    await runtime.use("a.exe", 20)  # until 00:00:10 local
    await module.stop()
    starts = {row.start: row.seconds for row in runtime.rows}
    assert starts == {datetime(2026, 12, 19, 16, 0, tzinfo=UTC): 10, datetime(2026, 12, 19, 17, 0, tzinfo=UTC): 10}
    runtime.bus.close()


async def test_nt2_purge_drops_open_buckets(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate()
    await runtime.use("a.exe", 10)
    module.clear_usage()  # what the signed purge command calls
    await module.stop()
    assert runtime.rows == []


async def test_f1_3_usage_events_never_affect_enforcement(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate()

    def broken(_rows: Sequence[ClosedBucket]) -> None:
        raise OSError("disk full: secret-subject")

    module.set_usage_sink(broken)
    await runtime.use("secret-subject.exe", 5)
    with capture_logs() as logs:
        await module.stop()  # the flush fails; stopping and saving must still work
    assert module.snapshot()["used_sec"] == 5
    assert [entry["event"] for entry in logs if entry["log_level"] == "warning"] == ["usage_sink_failed"]
    assert "secret-subject" not in repr(logs)


async def test_f1_3_a_bucket_bug_never_stops_the_budget_charge(
    runtime: Runtime, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = await runtime.boot()
    await runtime.activate()

    def boom(*_args: object, **_kwargs: object) -> list[ClosedBucket]:
        raise ValueError("bug")

    monkeypatch.setattr(module._buckets, "charge", boom)
    with capture_logs() as logs:
        await runtime.use("a.exe", 3)
    assert module.snapshot()["used_sec"] == 3  # the meter and the budgets kept counting
    assert any(entry["event"] == "usage_bucket_charge_failed" for entry in logs)
