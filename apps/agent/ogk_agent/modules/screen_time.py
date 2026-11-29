"""Count active console time and turn policy limits into tray events.

Owner: SV-Client · Task: T-021, T-024
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Literal

import structlog
from ogk_core.domain.budgets import CategoryBudgets
from ogk_core.domain.day_rule import DayInputs, should_reset
from ogk_core.domain.offline import NORMAL_RULES, EffectiveRules, night_schedule
from ogk_core.domain.policy import Policy
from ogk_core.domain.screen_time import MeterOutput, Phase, UsageMeter

from ogk_agent.modules.base import AgentContext, HealthReport, Module
from ogk_agent.platform.session_events import ActiveSessionFilter, SessionInfo
from ogk_agent.service.bus_events import (
    BudgetExhausted,
    BudgetsChanged,
    ClockTamperDetected,
    CommandReceived,
    ForegroundChanged,
    GraceStarted,
    LockRequested,
    OfflineModeChanged,
    PolicyActivated,
    PowerEvent,
    QuotaWarning,
    ServerContact,
    SessionChanged,
    StatusChanged,
    UnlockGranted,
    UserInput,
)
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.gate import EnforcementGate
from ogk_agent.service.status import StatusWriter
from ogk_agent.store.state_store import AgentState, StateStoreLike

log = structlog.get_logger()
_NO_QUOTA = 10**9  # Far more seconds than can be used in one day.
_MAX_DAILY_SECONDS = 86_400
_CATEGORY_CODE = re.compile(r"[a-z][a-z0-9_]{0,31}")
_STATUS_CODE = re.compile(r"[a-z_]{1,32}")
_NIGHT_SCHEDULE = night_schedule()
ScheduledLock = Literal["schedule_closed", "degraded_night"]
TickLock = Literal["quota_exhausted", "schedule_closed", "degraded_night"]


def _normal_rules() -> EffectiveRules:
    return NORMAL_RULES


class ScreenTimeMeter(Module):
    """Keep one accounting day across policy changes, sleep and service restarts."""

    name = "screen_time"

    def __init__(
        self,
        bus: EventBus,
        ctx: AgentContext,
        *,
        gate: EnforcementGate,
        store: StateStoreLike,
        effective_rules: Callable[[], EffectiveRules] = _normal_rules,
        standalone: bool,
        session_info: SessionInfo | None = None,
        status_writer: StatusWriter | None = None,
        tick_interval_sec: float = 1.0,
        save_interval_sec: float = 30.0,
        status_interval_sec: float = 5.0,
    ) -> None:
        super().__init__(bus, ctx)
        self._gate, self._store, self._effective_rules = gate, store, effective_rules
        self._standalone = standalone
        self._session_filter = ActiveSessionFilter(session_info) if session_info is not None else None
        self._status_writer = status_writer
        self._tick_interval, self._save_interval, self._status_interval = (
            tick_interval_sec,
            save_interval_sec,
            status_interval_sec,
        )
        self._task: asyncio.Task[None] | None = None
        self._started = False
        self._online_confirmed = False
        self._session_locked = self._suspended = False
        self._input: tuple[float, int] | None = None
        self._category: str | None = None
        self._init_accounting()
        self._subscribe()

    def _init_accounting(self) -> None:
        self._policy: Policy | None = None
        self._state_flags: frozenset[str] = frozenset()
        self._flags: frozenset[str] = frozenset()
        self._day = self.ctx.trusted_time.now().astimezone(UTC).date()
        self._day_known = False
        self._meter = UsageMeter(self.ctx.trusted_time, _NO_QUOTA, today=lambda: self._day)
        self._budgets = CategoryBudgets()
        self._mono_since_reset = 0.0
        self._last_mono = self._last_save = self._last_status = self.ctx.clock.monotonic()
        self._extra_minutes = 0
        self._pending_warnings: set[int] = set()
        self._sent_warnings: set[int] = set()
        self._grace_sent = False
        self._last_lock: tuple[TickLock, float, int] | None = None

    def _subscribe(self) -> None:
        # The supervisor restarts this same object, so register handlers only at construction.
        self._listen(PolicyActivated, self._on_policy)
        self._listen(UserInput, self._on_input)
        self._listen(SessionChanged, self._on_session)
        self._listen(PowerEvent, self._on_power)
        self._listen(ForegroundChanged, self._on_foreground)
        self._listen(CommandReceived, self._on_command)
        self._listen(OfflineModeChanged, self._on_offline_mode)
        self._listen(ServerContact, self._on_server_contact)

    def _listen[T](self, event_type: type[T], handle: Callable[[T], Awaitable[None]]) -> None:
        async def while_started(event: T) -> None:
            if self._started:
                try:
                    await handle(event)
                except Exception:
                    log.warning("screen_time_handler_failed", event_type=event_type.__name__)

        self.bus.subscribe(event_type, while_started)

    async def start(self) -> None:
        """Restore the counters before accepting input or starting the ticker."""
        if self._task is not None:
            return
        self._restore()
        # Session and power events may have arrived while stopped. Wait for fresh tray input.
        self._session_locked = self._suspended = False
        self._input = None
        self._category = None
        self._last_mono = self._last_save = self._last_status = self.ctx.clock.monotonic()
        self._last_lock = None
        self._grace_sent = False
        self._started = True
        self._task = asyncio.create_task(self._run_ticks())
        await self._report_flags(self.ctx.trusted_time.tampered())

    def _restore(self) -> None:
        loaded = self._store.load()
        flags = set()
        if loaded.corrupt:
            flags.add("state_corrupt")
        if loaded.clamped:
            flags.add("state_tampered")
        self._state_flags = frozenset(flags)
        state = None if loaded.corrupt else loaded.state
        if state is not None:
            self.ctx.trusted_time.raise_floor(state.last_trusted_time)
        now = self.ctx.trusted_time.now().astimezone(UTC)
        local_now = self._policy.local(now) if self._policy is not None else now
        day = state.day if state is not None else local_now.date()
        if day != self._day or state is None:
            self._clear_daily_events()
        self._day = day
        self._day_known = state is not None or self._policy is not None
        self._mono_since_reset = state.mono_since_reset_sec if state is not None else 0.0
        self._meter = UsageMeter(self.ctx.trusted_time, self._quota_for(local_now), today=lambda: self._day)
        self._meter.used = float(state.used_today_sec) if state is not None else 0.0
        used = state.budgets_used if state is not None else {}
        # Keep saved categories available until the first policy gives them their real limits.
        limits = self._policy.budgets if self._policy is not None else dict.fromkeys(used)
        self._budgets = CategoryBudgets(limits)
        self._budgets.restore(used)

    async def stop(self) -> None:
        """Stop accepting events, then save once after the ticker has stopped."""
        task = self._task
        if task is None or not self._started:
            return
        self._started = False
        try:
            if task is not asyncio.current_task():
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
        finally:
            self._advance_monotonic(self.ctx.clock.monotonic())
            self._save()
            self._task = None

    async def health(self) -> HealthReport:
        """Let the supervisor restart a ticker that has stopped."""
        if self._started and self._task is not None and not self._task.done():
            return HealthReport(ok=True)
        return HealthReport(ok=False, code="tick_stopped")

    async def _run_ticks(self) -> None:
        try:
            while self._started:
                await asyncio.sleep(self._tick_interval)
                await self.tick_once()
        except Exception:
            log.error("screen_time_tick_failed")

    async def tick_once(self) -> None:
        """Measure one tick with the injected clocks so tests can drive it directly."""
        if not self._started:
            return
        mono = self.ctx.clock.monotonic()
        elapsed = self._advance_monotonic(mono)
        trusted = self.ctx.trusted_time
        now = trusted.now().astimezone(UTC)
        tampered = trusted.tampered()
        rules = self._effective_rules()
        policy = self._policy
        if policy is not None:
            local_now = policy.local(now)
            reset = self._reset_day(local_now, tampered)
            scheduled_lock = self._scheduled_lock(policy, local_now, rules)
        else:
            reset, scheduled_lock = False, None
        blocked = self._session_locked or self._suspended or scheduled_lock is not None
        used_before = 0.0 if reset else self._meter.used
        output = self._tick_meter(self._idle_seconds(mono), blocked, rules, elapsed)
        await self._charge_budget(self._meter.used - used_before, reset)
        if policy is not None:
            await self._publish_enforcement(output, rules, scheduled_lock, mono, policy.set_by_display)
        await self._report_flags(tampered)
        if self._started:
            self._write_due_files(mono, now, rules)

    def _advance_monotonic(self, mono: float) -> float:
        elapsed = max(0.0, mono - self._last_mono)
        self._last_mono = mono
        if not self._suspended:
            self._mono_since_reset += elapsed
        return elapsed

    def _reset_day(self, local_now: datetime, tampered: bool) -> bool:
        decision = should_reset(
            DayInputs(
                saved_day=self._day,
                trusted_day=local_now.date(),
                online_confirmed=self._online_confirmed,
                mono_since_reset_sec=self._mono_since_reset,
                standalone=self._standalone,
                clock_tamper=tampered,
            )
        )
        if not decision.reset:
            return False
        self._day = local_now.date()
        self._mono_since_reset = 0.0
        self._clear_daily_events()
        self._meter.quota = self._quota_for(local_now)
        self._budgets.reset()
        return True

    def _clear_daily_events(self) -> None:
        self._sent_warnings.clear()
        self._pending_warnings.clear()
        self._extra_minutes = 0
        self._grace_sent = False

    def _quota_for(self, local_now: datetime) -> int:
        return _NO_QUOTA if self._policy is None else self._policy.quota_sec_for(local_now) + self._extra_minutes * 60

    def _idle_seconds(self, mono: float) -> float:
        if self._input is None:
            return 301
        reported_at, idle = self._input
        age = max(0.0, mono - reported_at)
        return max(301, idle + age) if age >= 15 else idle + age

    def _tick_meter(self, idle: float, blocked: bool, rules: EffectiveRules, elapsed: float) -> MeterOutput:
        meter = self._meter
        quota = meter.quota
        same_day = meter.day == self._day
        was_spent = same_day and meter.phase in (Phase.GRACE, Phase.LOCKED)
        if not rules.quota_enforced and same_day:
            if was_spent:
                meter.add_minutes(0)
            # Once the soft quota is spent, keep measuring without starting a grace period.
            if meter.remaining() == 0:
                meter.quota = _NO_QUOTA
        try:
            output = meter.tick(idle, blocked)
        finally:
            meter.quota = quota
        if not rules.quota_enforced and output.phase is Phase.GRACE:
            meter.add_minutes(0)
            output.phase = meter.phase
        if rules.quota_enforced and not self._gate.is_open and was_spent and not blocked and idle < meter.IDLE_LIMIT:
            # The core stops counting during grace and lock. With no tray, actual use can still continue.
            meter.used += min(elapsed, 5.0)
        return output

    async def _charge_budget(self, delta: float, reset: bool) -> None:
        category = self._category
        crossed = self._policy is not None and category is not None and self._budgets.charge(category, delta)
        if reset:
            await self.bus.publish(BudgetsChanged(frozenset()))
        if crossed and category is not None:
            await self.bus.publish(BudgetExhausted(category))
        exhausted = self._budgets.exhausted() if reset or crossed else frozenset()
        # A zero-minute budget is already exhausted before any use on the new day.
        if exhausted:
            await self.bus.publish(BudgetsChanged(exhausted))

    @staticmethod
    def _scheduled_lock(policy: Policy, local_now: datetime, rules: EffectiveRules) -> ScheduledLock | None:
        if rules.schedule_enforced == "full" and not policy.schedule_for(local_now).is_open_at(local_now):
            return "schedule_closed"
        if rules.schedule_enforced == "night_only" and not _NIGHT_SCHEDULE.is_open_at(local_now):
            return "degraded_night"
        return None

    async def _publish_enforcement(
        self,
        output: MeterOutput,
        rules: EffectiveRules,
        scheduled_lock: ScheduledLock | None,
        mono: float,
        set_by: str,
    ) -> None:
        self._pending_warnings.update(w for w in output.warnings if w not in self._sent_warnings)
        in_grace = rules.quota_enforced and output.phase is Phase.GRACE
        if not in_grace:
            self._grace_sent = False
        reason: TickLock | None = scheduled_lock
        if reason is None and rules.quota_enforced and output.lock:
            reason = "quota_exhausted"
        if reason is None:
            self._last_lock = None
        for minutes in sorted(self._pending_warnings, reverse=True):
            if not self._started or not self._gate.is_open:
                return
            self._pending_warnings.discard(minutes)
            self._sent_warnings.add(minutes)
            await self.bus.publish(QuotaWarning(minutes))
        if not self._started or not self._gate.is_open:
            return
        if in_grace and not self._grace_sent:
            self._grace_sent = True
            await self.bus.publish(GraceStarted(UsageMeter.GRACE, "quota_exhausted"))
        if reason is not None and self._started and self._gate.is_open:
            await self._request_periodic_lock(reason, mono, set_by)

    async def _request_periodic_lock(self, reason: TickLock, mono: float, set_by: str) -> None:
        generation = self._gate.generation
        if self._last_lock is not None:
            previous, sent_at, previous_generation = self._last_lock
            if reason == previous and generation == previous_generation and mono - sent_at < 2:
                return
        self._last_lock = (reason, mono, generation)
        await self.bus.publish(LockRequested(reason, set_by))

    async def _report_flags(self, tampered: bool) -> None:
        flags = self._state_flags | {"clock_tamper"} if tampered else self._state_flags
        if flags == self._flags:
            return
        new_episode = tampered and "clock_tamper" not in self._flags
        self._flags = flags
        if new_episode:
            await self.bus.publish(ClockTamperDetected(int(self.ctx.trusted_time.skew_seconds())))
        await self.bus.publish(StatusChanged(flags, last_policy_error=None))

    def _write_due_files(self, mono: float, now: datetime, rules: EffectiveRules) -> None:
        if mono - self._last_save >= self._save_interval:
            self._save()
        if self._status_writer is not None and mono - self._last_status >= self._status_interval:
            self._last_status = mono
            try:
                self._status_writer.write(self._snapshot(rules), updated_at=now)
            except Exception:
                log.warning("status_write_failed")

    def _save(self) -> None:
        self._last_save = self.ctx.clock.monotonic()
        try:
            self._store.save(
                AgentState(
                    version=1,
                    last_trusted_time=self.ctx.trusted_time.now().astimezone(UTC),
                    day=self._day,
                    used_today_sec=max(0, min(int(self._meter.used), _MAX_DAILY_SECONDS)),
                    budgets_used=self._budgets.snapshot(),
                    mono_since_reset_sec=self._mono_since_reset,
                )
            )
        except Exception:
            log.warning("state_save_failed")

    def snapshot(self) -> dict[str, object]:
        """Return only the operational fields accepted by the status writer."""
        return self._snapshot(self._effective_rules())

    def _snapshot(self, rules: EffectiveRules) -> dict[str, object]:
        policy = self._policy
        budgets_left: dict[str, int] = {}
        if policy is not None:
            # Status accepts a narrower category alphabet than persisted policy state.
            for category in sorted(policy.budgets):
                left = self._budgets.left_sec(category)
                if left is not None and _STATUS_CODE.fullmatch(category):
                    budgets_left[category] = left
                if len(budgets_left) == 64:
                    break
        return {
            "phase": self._meter.phase.value,
            "used_sec": int(self._meter.used),
            "remaining_sec": int(self._meter.remaining()),
            "quota_sec": self._meter.quota,
            "flags": sorted(self._flags),
            "policy_version": policy.version if policy is not None else 0,
            "last_policy_error": None,
            "offline_mode": rules.mode if policy is not None else None,
            "gate_open": self._gate.is_open,
            "budgets_left": budgets_left,
        }

    async def _on_policy(self, event: PolicyActivated) -> None:
        policy = event.policy
        local_now = policy.local(self.ctx.trusted_time.now())
        if not self._day_known:
            # The initial UTC date was a placeholder. Keep use recorded before the policy arrived.
            self._day = self._meter.day = local_now.date()
            self._day_known = True
        old_exhausted = self._budgets.exhausted()
        self._budgets = self._budgets.with_limits(policy.budgets)
        self._policy = policy
        self._meter.quota = self._quota_for(local_now)
        if self._meter.remaining() > 0 and self._meter.phase in (Phase.GRACE, Phase.LOCKED):
            self._meter.add_minutes(0)
            self._grace_sent = False
        exhausted = self._budgets.exhausted()
        if exhausted != old_exhausted:
            await self.bus.publish(BudgetsChanged(exhausted))

    async def _on_input(self, event: UserInput) -> None:
        if type(event.idle_sec) is int and event.idle_sec >= 0:
            self._input = (self.ctx.clock.monotonic(), event.idle_sec)

    async def _on_session(self, event: SessionChanged) -> None:
        if self._session_filter is not None and not self._session_filter.accept(event):
            return
        if event.kind in ("lock", "logoff", "console_disconnect"):
            self._session_locked = True
        elif event.kind in ("unlock", "logon", "console_connect"):
            self._session_locked = False
        if event.kind == "unlock":
            self._last_lock = None

    async def _on_power(self, event: PowerEvent) -> None:
        if event.kind == "suspend" and not self._suspended:
            self._advance_monotonic(self.ctx.clock.monotonic())
            self._suspended = True
            self._save()
        elif event.kind == "resume":
            # Re-anchor even if the service missed the suspend event.
            self._last_mono = self.ctx.clock.monotonic()
            self._meter.tick(301, True)
            self._input = None
            self._suspended = False

    async def _on_foreground(self, event: ForegroundChanged) -> None:
        self._category = event.category if _CATEGORY_CODE.fullmatch(event.category) else None

    async def _on_command(self, event: CommandReceived) -> None:
        if self._policy is None:
            return
        if event.kind == "lock_now" and self._gate.is_open:
            await self.bus.publish(LockRequested("parent_lock", self._policy.set_by_display))
        if event.kind in ("add_time", "unlock"):
            minutes = event.params.get("minutes", 15 if event.kind == "unlock" else None)
            if type(minutes) is not int or not 1 <= minutes <= 240:
                return
            self._extra_minutes += minutes
            self._meter.add_minutes(minutes)
            self._grace_sent = False
            if event.kind == "unlock":
                await self.bus.publish(UnlockGranted(event.cmd_id))

    async def _on_offline_mode(self, _event: OfflineModeChanged) -> None:
        # The next tick reads the effective rules so every enforcement choice uses the same mode.
        return

    async def _on_server_contact(self, event: ServerContact) -> None:
        if event.server_time.utcoffset() is not None:
            self.ctx.trusted_time.sync(event.server_time)
            self._online_confirmed = True
