"""Check that the per-program ledger follows the meter and never reaches enforcement (T-090).

The ledger is display-only: it is charged with the meter's own delta, saved with the meter, and no
decision, status file or log line may ever read or show it.

Owner: SV-Client · Task: T-090
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest
from ogk_agent.modules import screen_time
from ogk_agent.modules.base import AgentContext
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.platform.fake.session import FakeSessionInfo
from ogk_agent.service.bus_messages import (
    BudgetExhausted,
    BudgetsChanged,
    ForegroundChanged,
    LockRequested,
    PolicyActivated,
    SessionChanged,
    TrayConnected,
    UserInput,
)
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.gate import EnforcementGate
from ogk_agent.service.status import REQUIRED_KEYS, StatusWriter
from ogk_agent.store.state_store import AgentState, StateStore
from ogk_core.domain.clock import TrustedTime
from ogk_core.domain.offline import NORMAL_RULES
from ogk_core.domain.policy import Policy
from ogk_core.domain.schedule import Schedule
from ogk_core.domain.today_usage import MAX_KEYS, UsageRow
from structlog.testing import capture_logs


class Runtime:
    """Real bus, gate and state file with a fake clock, so each test drives the meter tick by tick."""

    def __init__(self, root: Path, *, start: datetime | None = None) -> None:
        self.clock = FakeClock(start)
        self.ctx = AgentContext(self.clock, TrustedTime(self.clock), root)
        self.bus = EventBus()
        self.gate = EnforcementGate()
        self.gate.attach(self.bus)
        self.state_path = root / "state.json"
        self.status_path = root / "status.json"
        self.store = StateStore(self.state_path)
        self.modules: list[screen_time.ScreenTimeMeter] = []
        self.locks: list[LockRequested] = []
        self.bus.subscribe(LockRequested, self._record_lock)

    async def _record_lock(self, event: LockRequested) -> None:
        self.locks.append(event)

    async def boot(self) -> screen_time.ScreenTimeMeter:
        module = self.build()
        await module.start()
        return module

    def build(self) -> screen_time.ScreenTimeMeter:
        """Construct the meter without starting it, so it has not loaded the state file yet."""
        module = screen_time.ScreenTimeMeter(
            self.bus,
            self.ctx,
            gate=self.gate,
            store=self.store,
            standalone=True,
            effective_rules=lambda: NORMAL_RULES,
            session_info=FakeSessionInfo(active=1),
            status_writer=StatusWriter(self.status_path),
            tick_interval_sec=3600,
        )
        self.modules.append(module)
        return module

    async def activate(self, quota: int = 60, *, tz: str = "UTC", budgets: dict[str, int | None] | None = None) -> None:
        now = self.clock.wall()
        grid = Schedule.all_open()
        policy = Policy(
            policy_id="policy",
            child_id="child",
            version=1,
            issued_at=now,
            expires_at=now + timedelta(days=30),
            tz=ZoneInfo(tz),
            quota_min_weekday=quota,
            quota_min_weekend=quota,
            schedule_weekday=grid,
            schedule_weekend=grid,
            budgets=budgets or {},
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

    async def use(self, exe: str, category: str, ticks: int, seconds: float = 1) -> None:
        await self.bus.publish(ForegroundChanged(exe, category))
        for _ in range(ticks):
            await self.tick(seconds)


@pytest.fixture
async def runtime(tmp_path: Path) -> AsyncIterator[Runtime]:
    runtime = Runtime(tmp_path)
    yield runtime
    for module in reversed(runtime.modules):
        await module.stop()
    runtime.bus.close()


def total(rows: list[UsageRow]) -> int:
    return sum(row.seconds for row in rows)


async def test_f3_3_ledger_charges_meter_delta_only(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate(budgets={"games": 100})
    await runtime.use("minecraft.exe", "games", 3)
    assert module.today_rows() == [UsageRow("minecraft.exe", "games", 3)]

    await runtime.tick(5, idle=301)  # idle: the meter counts nothing, so neither does the ledger
    await runtime.bus.publish(SessionChanged("lock", 1))
    await runtime.tick()  # session locked: not counted
    await runtime.bus.publish(SessionChanged("unlock", 1))
    assert module.today_rows() == [UsageRow("minecraft.exe", "games", 3)]
    assert module.snapshot()["used_sec"] == 3


async def test_f3_3_time_the_meter_counts_without_a_tray_is_counted(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate(1)  # one minute of quota and the gate stays closed: nobody can show the lock
    await runtime.use("minecraft.exe", "games", 70)
    assert module.snapshot()["phase"] in ("GRACE", "LOCKED")
    assert module.snapshot()["used_sec"] > 60  # the meter kept counting after the quota ran out
    assert total(module.today_rows()) == module.snapshot()["used_sec"]


async def test_f3_3_report_sums_match_budgets_and_meter(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate(120, budgets={"games": 100})
    for exe in ("a.exe", "b.exe", "c.exe"):
        await runtime.bus.publish(ForegroundChanged(exe, "games"))
        for _ in range(333):
            await runtime.tick(0.9998)
    await runtime.use("notes.exe", "education", 7, 0.9998)
    rows = module.today_rows()
    games = sum(row.seconds for row in rows if row.category == "games")
    assert games == module.budget_usage()["games"]
    assert total(rows) == module.snapshot()["used_sec"]
    # int(998.8 + 6.9986) is one more than 998 + 6, so one second is shown as the residual "other" row.
    assert [row for row in rows if row.category == ""] == [UsageRow("other", "", 1)]
    assert sum(row.seconds for row in rows if row.category == "education") == 6


async def test_f3_3_corrupt_state_shows_no_residual_row(runtime: Runtime) -> None:
    runtime.state_path.write_text("{", encoding="utf-8")
    module = await runtime.boot()
    await runtime.activate(budgets={"games": 100})
    assert module.snapshot()["used_sec"] == 86400  # the corrupt marker, not real use
    await runtime.use("minecraft.exe", "games", 3)
    await runtime.use("notes.exe", "education", 2)
    assert module.today_rows() == [UsageRow("minecraft.exe", "games", 3), UsageRow("notes.exe", "education", 2)]


async def test_f3_3_restart_after_a_corrupt_start_still_shows_no_residual_row(runtime: Runtime) -> None:
    """The first save turns the "quota spent" marker into an ordinary 86 400 in the file; it must stay a marker."""
    runtime.state_path.write_text("{", encoding="utf-8")
    first = await runtime.boot()
    await runtime.activate(budgets={"games": 100})
    await runtime.use("minecraft.exe", "games", 3)
    await first.stop()  # saves: the file now holds used_today_sec = 86 400 and a normal-looking ledger
    second = await runtime.boot()
    await runtime.activate(budgets={"games": 100})
    assert second.snapshot()["used_sec"] == 86400
    assert second.today_rows() == [UsageRow("minecraft.exe", "games", 3)]


async def test_f3_3_old_state_file_shows_category_totals_as_other(runtime: Runtime) -> None:
    now = runtime.clock.wall()
    runtime.store.save(AgentState(1, now, now.date(), 400, {"games": 300}, 400.0))
    module = await runtime.boot()
    await runtime.activate(budgets={"games": 100})
    assert module.today_rows() == [UsageRow("other", "games", 300), UsageRow("other", "", 100)]


async def test_f3_3_unknown_foreground_is_unknown_item(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate(budgets={"games": 100})
    await runtime.tick()
    await runtime.tick()  # no foreground event yet
    await runtime.use("minecraft.exe", "Not A Code!", 1)  # a bad category code is the same as none
    assert module.today_rows() == [UsageRow("unknown", "", 3)]
    assert module.budget_usage() == {"games": 0}


async def test_nt2_ledger_sanitises_and_folds_subjects(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate(budgets={"games": 100})
    await runtime.use("Chrome.exe", "games", 2)
    await runtime.use("chrome.exe", "games", 3)
    for bad in ("café.exe", "evil‮gnp.exe", "bell\x07.exe", "a" * 254, "chrome.exe\n"):
        await runtime.use(bad, "games", 1)
    assert module.today_rows() == [UsageRow("chrome.exe", "games", 5), UsageRow("unknown", "games", 5)]


async def test_f3_3_ledger_cardinality_cap(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate(budgets={"games": 1000})
    for i in range(10_000):
        await runtime.use(f"prog{i}.exe", "games", 1, 0.05)
    await module.stop()
    assert runtime.state_path.stat().st_size < 64 * 1024
    saved = runtime.store.load().state
    assert saved is not None
    assert sum(len(subjects) for subjects in saved.usage_by_subject.values()) <= MAX_KEYS

    again = await runtime.boot()  # a restart loads it
    await runtime.activate(budgets={"games": 1000})
    rows = again.today_rows()
    assert 0 < len(rows) <= MAX_KEYS
    assert total(rows) == again.snapshot()["used_sec"]


async def test_f1_5_ledger_follows_day_rollover_and_clock_rollback(tmp_path: Path) -> None:
    runtime = Runtime(tmp_path, start=datetime(2026, 10, 30, 16, 59, 56, tzinfo=UTC))
    runtime.ctx.trusted_time.sync(runtime.clock.w)
    module = await runtime.boot()
    await runtime.activate(tz="Asia/Ho_Chi_Minh", budgets={"games": 100})
    await runtime.use("minecraft.exe", "games", 3)  # 16:59:59 UTC is 23:59:59 in Vietnam
    assert module.today_rows() == [UsageRow("minecraft.exe", "games", 3)]
    await runtime.tick()  # midnight: the ledger resets in the same tick, then this tick is charged
    assert module.snapshot()["used_sec"] == 1
    assert module.today_rows() == [UsageRow("minecraft.exe", "games", 1)]

    await runtime.use("minecraft.exe", "games", 4)
    runtime.clock.w -= timedelta(hours=3)  # the child moves the clock back: nothing is forgiven
    await runtime.use("minecraft.exe", "games", 2)
    assert module.snapshot()["used_sec"] == 7
    assert module.today_rows() == [UsageRow("minecraft.exe", "games", 7)]
    await module.stop()
    runtime.bus.close()


async def test_nt2_purge_clears_ledger_keeps_counters(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate(budgets={"games": 100})
    await runtime.use("minecraft.exe", "games", 5)
    before = (module.snapshot(), module.budget_usage())

    module.clear_usage()

    # The ledger is empty, so the 5 counted seconds only show as the category's "other" row.
    assert module.today_rows() == [UsageRow("other", "games", 5)]
    assert (module.snapshot(), module.budget_usage()) == before
    saved = runtime.store.load().state
    assert saved is not None and saved.usage_by_subject == {} and saved.used_today_sec == 5
    assert saved.budgets_used == {"games": 5}


async def test_nt2_purge_is_not_acknowledged_when_the_save_fails(
    runtime: Runtime, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = await runtime.boot()
    await runtime.activate(budgets={"games": 100})
    await runtime.use("minecraft.exe", "games", 5)
    before = (module.snapshot(), module.budget_usage())

    def fail(_state: AgentState) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(runtime.store, "save", fail)
    with capture_logs() as logs, pytest.raises(OSError, match="ledger_save_failed"):
        module.clear_usage()

    assert any(entry["event"] == "state_save_failed" for entry in logs)
    assert (module.snapshot(), module.budget_usage()) == before  # counters and budgets stay untouched
    assert "minecraft.exe" not in str(logs)


async def test_nt2_ledger_never_reaches_enforcement_status_outbox_or_logs(runtime: Runtime) -> None:
    hidden = "hiddengame.exe"
    events: list[object] = []

    async def record(event: object) -> None:
        events.append(event)

    runtime.bus.subscribe(BudgetExhausted, record)
    runtime.bus.subscribe(BudgetsChanged, record)
    with capture_logs() as logs:
        module = await runtime.boot()
        await runtime.activate(budgets={"games": 100})
        await runtime.bus.publish(TrayConnected(1))
        await runtime.use(hidden, "games", 6)
        status_before, events_before, locks_before = module.snapshot(), list(events), list(runtime.locks)

        module._usage.restore({"games": {"tampered.exe": 86_400}})  # tamper with the ledger directly
        module._usage.charge(hidden, "games", 3_600)
        await runtime.tick()

        after = module.snapshot()
        assert after["used_sec"] == 7  # only the meter moves it
        assert {k: v for k, v in after.items() if k not in ("used_sec", "remaining_sec", "budgets_left")} == {
            k: v for k, v in status_before.items() if k not in ("used_sec", "remaining_sec", "budgets_left")
        }
        assert after["budgets_left"] == {"games": 100 * 60 - 7}
        assert module.budget_usage() == {"games": 7}
        assert events == events_before and runtime.locks == locks_before
        await runtime.use(hidden, "games", 5)  # past the 5 s status interval, so status.json is written
        await module.stop()

    assert set(module.snapshot()) == REQUIRED_KEYS
    status_text = runtime.status_path.read_text(encoding="utf-8")
    for text in (status_text, str(logs)):
        assert hidden not in text and "tampered.exe" not in text
    assert "usage" not in status_text and "ledger" not in status_text


async def test_f3_3_today_rows_is_a_pure_read(runtime: Runtime) -> None:
    module = await runtime.boot()
    await runtime.activate(budgets={"games": 100})
    await runtime.use("minecraft.exe", "games", 3)
    assert module.today_rows() == module.today_rows()
    assert not hasattr(module, "today_snapshot_dirty")


async def test_f3_3_without_a_policy_the_ledger_counts_but_no_budget_does(runtime: Runtime) -> None:
    """With no policy the budgets are not charged, but the child still sees where the time went."""
    module = await runtime.boot()
    await runtime.use("minecraft.exe", "games", 3)
    assert module.budget_usage() == {}
    assert module.today_rows() == [UsageRow("minecraft.exe", "games", 3)]


async def test_nt5_a_failing_ledger_never_stops_the_budget_charge(
    runtime: Runtime, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The ledger is display-only: if it breaks, the budgets (enforcement) still count."""
    module = await runtime.boot()
    await runtime.activate(budgets={"games": 100})

    def broken(*_args: object) -> None:
        raise RuntimeError("simulated ledger bug")

    monkeypatch.setattr(module._usage, "charge", broken)
    await runtime.use("minecraft.exe", "games", 3)
    assert module.budget_usage() == {"games": 3}


async def test_nt2_purge_before_the_meter_has_restored_its_state_changes_nothing_on_disk(runtime: Runtime) -> None:
    """A meter that never loaded the file holds default counters; saving them would erase the real ones."""
    now = runtime.clock.wall()
    saved = AgentState(1, now, now.date(), 3000, {"games": 1200}, 3000.0, parent_lock_by="Mom")
    runtime.store.save(replace(saved, usage_by_subject={"games": {"minecraft.exe": 5.0}}))
    before = runtime.state_path.read_text(encoding="utf-8")
    module = runtime.build()  # never started
    with pytest.raises(OSError, match="ledger_not_restored"):
        module.clear_usage()
    assert runtime.state_path.read_text(encoding="utf-8") == before
