"""Count active console time and turn policy limits into tray events.

One meter serves every child of a shared PC (T-084): when `ActiveProfileChanged` names
another child it saves the first child's counters, forgets his warnings, grace and pending
lock, and restores the second child's. With no child it counts and locks nothing.

Owner: SV-Client · Task: T-021, T-024, T-090, T-084
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import replace
from datetime import UTC, date, datetime, time, timedelta
from typing import Literal

import structlog
from ogk_core.domain.budgets import CategoryBudgets
from ogk_core.domain.day_rule import DayInputs, should_reset
from ogk_core.domain.offline import NORMAL_RULES, EffectiveRules, night_schedule
from ogk_core.domain.policy import Policy
from ogk_core.domain.screen_time import MeterOutput, Phase, UsageMeter
from ogk_core.domain.today_usage import TodayUsage, UsageRow
from ogk_core.domain.usage_buckets import BucketContext, ClosedBucket, UsageBuckets
from ogk_core.protocol.display_name import DisplayNameError, validate_display_name

from ogk_agent.modules.base import AgentContext, HealthReport, Module
from ogk_agent.modules.screen_time_overrides import ParentOverrides
from ogk_agent.modules.screen_time_saved import after_absence, new_day_state, unlocked, with_extra_minutes
from ogk_agent.modules.subjects import usage_subject
from ogk_agent.platform.session_signals import ActiveSessionFilter, SessionInfo
from ogk_agent.service.bus_messages import (
    ActiveProfileChanged,
    BudgetExhausted,
    BudgetsChanged,
    ClockTamperDetected,
    CommandReceived,
    ForegroundChanged,
    GraceStarted,
    LockRequested,
    OfflineModeChanged,
    PolicyActivated,
    PolicyRejected,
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
from ogk_agent.store.state_store import MAX_EXTRA_MINUTES, AgentState, LoadedState, StateStoreLike

log = structlog.get_logger()
_NO_QUOTA = 10**9  # Far more seconds than can be used in one day.
_MAX_DAILY_SECONDS = 86_400
_CONTACT_VALID_SEC = 600
# Open usage seconds leave the PC this often, so the parent's page trails the tray by minutes, not an hour (T-103).
_USAGE_FLUSH_SEC = 300.0
_CATEGORY_CODE = re.compile(r"[a-z][a-z0-9_]{0,31}")
_STATUS_CODE = re.compile(r"[a-z_]{1,32}")
_NIGHT_SCHEDULE = night_schedule()
# NT1: with no tray visible for this long (seconds of monotonic time) the parent is told.
# The wait gives the tray time to start after a login, so a normal boot raises no flag.
TRAY_UNAVAILABLE_AFTER = 30.0
ScheduledLock = Literal["schedule_closed", "degraded_night"]
TickLock = Literal["quota_exhausted", "schedule_closed", "degraded_night", "parent_lock"]


def _normal_rules() -> EffectiveRules:
    return NORMAL_RULES


def _always_current() -> bool:
    return True


def _lock_author(event: CommandReceived, policy: Policy) -> str:
    """The parent who sent the lock (NT4); the policy's author when the command has no acceptable name.

    It never raises: a bad name must not stop a parent's lock, and the refused text is not logged.

    Owner: SV-Client · Task: T-122
    """
    if event.actor_display is not None:
        try:
            return validate_display_name(event.actor_display)
        except DisplayNameError:
            log.warning("lock_sender_name_refused")
    return policy.set_by_display


class ScreenTimeMeter(Module):
    """Keep one accounting day across policy changes, sleep and service restarts."""

    name = "screen_time"

    def __init__(
        self,
        bus: EventBus,
        ctx: AgentContext,
        *,
        gate: EnforcementGate,
        store: StateStoreLike | None = None,
        store_for: Callable[[str], StateStoreLike] | None = None,
        child_id: str | None = None,
        policy_of: Callable[[str], Policy | None] | None = None,
        identity_current: Callable[[], bool] = _always_current,
        effective_rules: Callable[[], EffectiveRules] = _normal_rules,
        standalone: bool,
        session_info: SessionInfo | None = None,
        status_writer: StatusWriter | None = None,
        tick_interval_sec: float = 1.0,
        save_interval_sec: float = 30.0,
        status_interval_sec: float = 5.0,
    ) -> None:
        super().__init__(bus, ctx)
        self._gate, self._effective_rules = gate, effective_rules
        # `store` is the profile that counts from the start (the only child, or an unpaired PC).
        self._store, self._store_for = store, store_for
        self._child, self._present = child_id, store is not None
        self._policy_of, self._identity_current = policy_of, identity_current
        self._accepts_child: Callable[[str], bool] | None = None
        self._parked_policy: Policy | None = None
        self._epoch = 0  # grows on every switch, so work that was waiting can notice it
        self._awake = 0.0  # seconds this meter has seen the PC awake
        self._left_at: dict[str | None, float] = {}  # `_awake` when a child's state was last written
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
        self._last_contact_mono: float | None = None
        self._last_server_time: datetime | None = None
        self._session_locked = self._suspended = False
        self._overrides = ParentOverrides()
        self._gate_closed_since: float | None = None
        self._input: tuple[float, int] | None = None
        self._category: str | None = None
        self._subject: str | None = None  # exe file name of the last foreground app, for the display-only ledger
        self._init_accounting()
        self._subscribe()

    def _init_accounting(self) -> None:
        self._policy: Policy | None = None
        self._state_flags: frozenset[str] = frozenset()
        self._flags: frozenset[str] = frozenset()
        self._last_policy_error: str | None = None
        self._day = self.ctx.trusted_time.now().astimezone(UTC).date()
        self._day_known = False
        self._day_correction_due = False  # a corrected clock arrived before the policy did
        self._awaiting_restore_quota = False
        self._meter = UsageMeter(self.ctx.trusted_time, _NO_QUOTA, today=lambda: self._day)
        self._budgets = CategoryBudgets()
        self._usage = TodayUsage()  # display-only: no decision, status file or log ever reads it
        # Hourly buckets for `app_stop` events (T-103). Fed with the same delta as the ledger and the budgets,
        # emptied into the recorder through `_usage_sink`; nothing here is read by any decision either.
        self._buckets = UsageBuckets()
        self._usage_sink: Callable[[Sequence[ClosedBucket]], None] | None = None
        self._last_usage_flush = self.ctx.clock.monotonic()
        self._loaded_corrupt = False  # True: `used` is a "quota spent" marker, not real use
        self._restored = False  # True once `_restore` has loaded the state file
        self._mono_since_reset = 0.0
        self._last_mono = self._last_save = self._last_status = self.ctx.clock.monotonic()
        self._extra_minutes = 0
        self._pending_warnings: set[int] = set()
        self._sent_warnings: set[int] = set()
        self._grace_sent = False
        self._last_lock: tuple[LockRequested, float, int] | None = None  # (sent, when, gate generation)
        self._lock_revision = 0  # bumped by every tick, parent command, policy and new day

    def _subscribe(self) -> None:
        # The supervisor restarts this same object, so register handlers only at construction.
        self._listen(PolicyActivated, self._on_policy)
        self._listen(PolicyRejected, self._on_policy_rejected)
        self._listen(UserInput, self._on_input)
        self._listen(SessionChanged, self._on_session)
        self._listen(PowerEvent, self._on_power)
        self._listen(ForegroundChanged, self._on_foreground)
        self._listen(CommandReceived, self._on_command)
        self._listen(OfflineModeChanged, self._on_offline_mode)
        self._listen(ServerContact, self._on_server_contact)
        # Heard even while stopped: a restart must not wake up with the previous child.
        self.bus.subscribe(ActiveProfileChanged, self._on_profile)
        self.bus.subscribe(PolicyActivated, self._park_policy)

    # ------------------------------------------------------------ profiles (T-084)

    @property
    def active_child(self) -> str | None:
        """The child being counted, or None.

        Owner: SV-Client · Task: T-084
        """
        return self._child if self._present else None

    def _counting(self) -> bool:
        """There is a profile and it is confirmed to be the one at the console."""
        return self._present and self._identity_current()

    async def _on_profile(self, event: ActiveProfileChanged) -> None:
        child = event.child_id
        unchanged = self._present and child == self._child if child is not None else not self._present
        if not unchanged:
            self._leave()
            self._enter(child)

    def _leave(self) -> None:
        """Checkpoint the child who is leaving: counters to his store, usage buckets closed."""
        if not self._present:
            return
        if self._started:
            self._advance_monotonic(self.ctx.clock.monotonic())
            self._save()
            self._flush_usage_buckets()
        self._left_at[self._child] = self._awake

    def _enter(self, child_id: str | None) -> None:
        """Start from the new child's saved state; nothing of the previous one survives."""
        if child_id is not None and self._refuses(child_id):
            child_id = None  # he signed in while being removed
        kept = self._flags, self._usage_sink, self._lock_revision + 1
        self._epoch += 1
        self._child, self._present = child_id, child_id is not None
        self._store = None
        self._init_accounting()
        self._flags, self._usage_sink, self._lock_revision = kept
        # Input and foreground app belong to the previous tray. The session lock state stays:
        # it follows the console, and the new child's "unlock" may already have arrived.
        self._input = self._category = self._subject = self._parked_policy = None
        mono = self.ctx.clock.monotonic()
        self._last_mono = self._last_save = self._last_status = mono
        self._gate_closed_since = None if self._gate.is_open else mono
        if child_id is None or self._store_for is None:
            self._present = False
            return
        self._store = self._store_for(child_id)
        if self._started:
            self._load_child()
            # A server may have set the clock back while this child was away.
            self._day_correction_due = self.ctx.trusted_time.has_server_time()

    def _load_child(self, saved: AgentState | None = None) -> None:
        """Restore the profile and credit the time the PC ran while this child was away.

        Without the credit an offline PC would never see the 20 hours a new day needs for
        a child who was rarely at it, and a timed unlock would wait for his return.
        `saved` is what was just written, when the caller has it.
        """
        self._restore(saved)
        away = max(0.0, self._awake - self._left_at.get(self._child, 0.0))
        self._mono_since_reset += away
        self._overrides.count_down(away)
        self._left_at[self._child] = self._awake

    def set_child_filter(self, accepts: Callable[[str], bool]) -> None:
        """Never count or save for a child `accepts` refuses: his data is being deleted.

        Owner: SV-Client · Task: T-084
        """
        self._accepts_child = accepts

    def _refuses(self, child_id: str) -> bool:
        return self._accepts_child is not None and not self._accepts_child(child_id)

    async def unlock_child(self, child_id: str, minutes: int) -> int:
        """`unlock` for a child who is not at the PC, applied to his saved state.

        Owner: SV-Client · Task: T-084
        """
        if not self._started or self._store_for is None or self._refuses(child_id):
            raise OSError("ledger_not_restored")
        if child_id == self.active_child:
            raise OSError("child_is_switching")  # counters in memory would undo this write
        store = self._store_for(child_id)
        loaded = store.load()
        if loaded.corrupt:
            raise OSError("ledger_not_restored")
        state, fresh = self._state_for_today(child_id, loaded.state)
        if not fresh:
            # Settle the absence now: on his return it would be taken from the new override.
            state = after_absence(state, max(0.0, self._awake - self._left_at.get(child_id, 0.0)))
        slot_closed = self._slot_closed_for(child_id)
        updated = unlocked(state, minutes, slot_closed=slot_closed)
        store.save(updated)
        self._left_at[child_id] = self._awake
        return minutes if slot_closed else updated.extra_minutes_today - state.extra_minutes_today

    def _slot_closed_for(self, child_id: str) -> bool:
        policy = self._policy_of(child_id) if self._policy_of is not None else None
        if policy is None:
            return False
        local_now = policy.local(self.ctx.trusted_time.now().astimezone(UTC))
        return self._closed_slot(policy, local_now, NORMAL_RULES) is not None

    def forget_child(self, child_id: str) -> None:
        """Drop a child who was removed from this PC without writing his state back.

        Owner: SV-Client · Task: T-084
        """
        self._left_at.pop(child_id, None)
        if self._present and self._child == child_id:
            self._buckets.discard()
            self._present = False  # `_leave` must not save him later either
            self._enter(None)

    async def grant_minutes(self, child_id: str, cmd_id: str, minutes: int) -> int:
        """Credit one child, active or not, and return the minutes accepted.

        The caller refuses minutes for a child who sits at the PC without a tray (NT1), so a
        closed gate here means that he is signing out or in.

        Owner: SV-Client · Task: T-084
        """
        if self._refuses(child_id):
            return 0
        moving = child_id == self.active_child and (self._policy is None or not self._gate.is_open)
        if child_id == self.active_child and not moving:
            return await self.apply_request_minutes(cmd_id, minutes)
        if not self._started or self._store_for is None or type(minutes) is not int or not 1 <= minutes <= 240:
            return 0
        try:
            if moving:
                return await self._grant_while_moving(child_id, cmd_id, minutes)
            return self._grant_to_saved(child_id, minutes)[0]
        except Exception:
            log.warning("state_save_failed")
            return 0

    async def _grant_while_moving(self, child_id: str, cmd_id: str, minutes: int) -> int:
        """Credit the child whose session is leaving or arriving through his saved day.

        The counters in memory are written out, credited on disk and taken over again, with no
        await in between. Only the saved day is added to, so the minutes count once, and a day that
        is due starts before the grant instead of wiping it. The file is not read back: if a scanner
        held it just then, the approved child would find his quota spent.
        """
        if self._day_known and not self._try_save():
            return 0
        was_locked = self._overrides.lock_by is not None
        granted, saved = self._grant_to_saved(child_id, minutes)
        if granted:
            self._load_child(saved)
            self._outdate_lock_decisions()
            if was_locked:
                await self.bus.publish(UnlockGranted(cmd_id, child_id=child_id))
        return granted

    def _grant_to_saved(self, child_id: str, minutes: int) -> tuple[int, AgentState | None]:
        """The minutes accepted and the state written; no await, so a switch cannot slip in between."""
        assert self._store_for is not None
        store = self._store_for(child_id)
        loaded = store.load()
        if loaded.corrupt:
            return 0, None
        state, fresh = self._state_for_today(child_id, loaded.state)
        state, granted = with_extra_minutes(state, minutes)
        if not granted:
            return 0, None
        store.save(state)
        if fresh:
            self._left_at[child_id] = self._awake
        return granted, state

    def _state_for_today(self, child_id: str, state: AgentState | None) -> tuple[AgentState, bool]:
        """Do the day reset first, or the child's return would wipe what was just granted."""
        policy = self._policy_of(child_id) if self._policy_of is not None else None
        now = self.ctx.trusted_time.now().astimezone(UTC)
        local_now = policy.local(now) if policy is not None else now
        if state is None:
            return new_day_state(local_now.date(), now), True
        mono = self.ctx.clock.monotonic()
        waited = state.mono_since_reset_sec + max(0.0, self._awake - self._left_at.get(child_id, 0.0))
        tampered = self.ctx.trusted_time.tampered()
        reset, day = self._day_decision(state.day, local_now, tampered, mono, waited)
        return (new_day_state(day, now), True) if reset else (state, False)

    async def _park_policy(self, event: PolicyActivated) -> None:
        if not self._started:
            self._parked_policy = event.policy

    def _is_for_this_child(self, child_id: str | None) -> bool:
        return self._present and (self._child is None or child_id is None or child_id == self._child)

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
        if self._present:
            self._load_child()
        # Session and power events may have arrived while stopped. Wait for fresh tray input.
        self._session_locked = self._suspended = False
        self._input = None
        self._category = None
        self._subject = None
        self._last_mono = self._last_save = self._last_status = self.ctx.clock.monotonic()
        self._last_lock = None
        self._grace_sent = False
        self._gate_closed_since = None if self._gate.is_open else self._last_mono
        self._started = True
        parked, self._parked_policy = self._parked_policy, None
        if parked is not None:
            await self._on_policy(PolicyActivated(parked))
        self._task = asyncio.create_task(self._run_ticks())
        await self._report_flags(self.ctx.trusted_time.tampered())

    def _restore(self, saved: AgentState | None = None) -> None:
        assert self._store is not None  # only a present profile is restored
        loaded = self._store.load() if saved is None else LoadedState(saved, corrupt=False)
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
        self._day = state.day if state is not None else local_now.date()
        self._day_known = state is not None or self._policy is not None
        self._mono_since_reset = state.mono_since_reset_sec if state is not None else 0.0
        self._restore_progress(state, loaded.corrupt)
        self._overrides.restore(state)
        used = state.budgets_used if state is not None else {}
        # Keep saved categories available until the first policy gives them their real limits.
        limits = self._policy.budgets if self._policy is not None else dict.fromkeys(used)
        self._budgets = CategoryBudgets(limits)
        self._budgets.restore(used)
        self._restore_usage(state, loaded.corrupt)
        self._restored = True

    def _restore_usage(self, state: AgentState | None, corrupt: bool) -> None:
        """Load the per-program ledger of the saved day; a corrupt or missing file gives an empty one."""
        self._loaded_corrupt = corrupt
        # Like the budgets, the ledger belongs to the saved accounting day; the first confirmed day change resets both.
        self._usage.restore(state.usage_by_subject if state is not None else {})

    def _restore_progress(self, state: AgentState | None, corrupt: bool) -> None:
        """Restore today's allowance and warnings before deciding whether its quota is spent."""
        self._clear_daily_events()
        if state is not None and state.day == self._day:
            self._extra_minutes = state.extra_minutes_today
            self._sent_warnings.update(state.warned_minutes)
        # A corrupt save cannot prove any time was left. Start with today's quota spent.
        used = float(state.used_today_sec) if state is not None else float(_MAX_DAILY_SECONDS if corrupt else 0)
        self._meter = UsageMeter(self.ctx.trusted_time, self._quota_for_day(), today=lambda: self._day)
        self._meter.restore_progress(used, self._sent_warnings)
        # On a fresh process the first verified policy supplies the quota for the saved day.
        self._awaiting_restore_quota = self._policy is None and (state is not None or corrupt)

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
            self._flush_usage_buckets()  # after the save, so a slow write cannot delay the counters
            self._task = None

    async def health(self) -> HealthReport:
        """Let the supervisor restart a ticker that has stopped."""
        if self._started and self._task is not None and not self._task.done():
            return HealthReport(ok=True)
        return HealthReport(ok=False, code="tick_stopped")

    async def _run_ticks(self) -> None:
        while self._started:
            await asyncio.sleep(self._tick_interval)
            try:
                await self.tick_once()
            except Exception:
                log.error("screen_time_tick_failed")

    async def tick_once(self) -> None:
        """Measure one tick with the injected clocks so tests can drive it directly."""
        if not self._started:
            return
        mono = self.ctx.clock.monotonic()
        elapsed = self._advance_monotonic(mono)
        if not self._counting():
            await self._idle_tick(mono)
            return
        epoch = self._epoch
        was_active = self._overrides.schedule_active
        self._overrides.count_down(elapsed)
        if was_active and not self._overrides.schedule_active:
            self._save()  # a crash must not bring back time that has just run out
        self._track_gate(mono)
        trusted = self.ctx.trusted_time
        now = trusted.now().astimezone(UTC)
        tampered = trusted.tampered()
        rules = self._effective_rules()
        policy = self._policy
        reset, scheduled_lock = await self._day_and_lock(policy, now, tampered, mono, rules)
        if epoch != self._epoch:
            return
        blocked = self._session_locked or self._suspended or scheduled_lock is not None
        self._lock_revision += 1  # this decision outdates any older tick still waiting on a subscriber
        revision = self._lock_revision  # taken after the day reset and before the first await
        used_before = 0.0 if reset else self._meter.used
        output = self._tick_meter(self._idle_seconds(mono), blocked, rules, elapsed)
        await self._charge_budget(self._meter.used - used_before, reset)
        if epoch != self._epoch:
            return  # another child is at the PC now: nothing below belongs to him
        set_by = self._overrides.lock_by if scheduled_lock == "parent_lock" else None
        if policy is not None or set_by is not None:
            fallback = policy.set_by_display if policy is not None else ""
            await self._publish_enforcement(output, rules, scheduled_lock, mono, set_by or fallback, revision)
        await self._report_flags(tampered, self._tray_unavailable(mono))
        if self._started and epoch == self._epoch:
            self._write_due_files(mono, now, rules)
            # Last, so that the lock is decided and queued before this disk write. A row still carries the
            # start of its bucket, so several rows of one hour simply add up on the server.
            if mono - self._last_usage_flush >= _USAGE_FLUSH_SEC:
                self._flush_usage_buckets()

    async def _day_and_lock(
        self, policy: Policy | None, now: datetime, tampered: bool, mono: float, rules: EffectiveRules
    ) -> tuple[bool, str | None]:
        """Apply a new day, then say which lock the policy or the parent forces now."""
        if policy is None:
            # Without a policy only a parent's lock is known; it must still hold (fail closed).
            return False, "parent_lock" if self._overrides.lock_by is not None else None
        local_now = policy.local(now)
        held_parent_lock = self._overrides.lock_by is not None
        reset = self._reset_day(local_now, tampered, mono)
        if reset and held_parent_lock:
            # A new day lifts the parent lock; the lock screen only clears on UnlockGranted.
            epoch = self._epoch
            await self.bus.publish(UnlockGranted("new_day", source="new_day", child_id=self._child))
            if epoch != self._epoch:
                return reset, None  # another child: the caller stops here
        return reset, self._forced_lock(policy, local_now, rules)

    async def _idle_tick(self, mono: float) -> None:
        """Nobody to count: no lock, no warnings and no missing-tray alert."""
        self._gate_closed_since = None
        await self._report_flags(self.ctx.trusted_time.tampered())
        if self._started:
            self._write_due_files(mono, self.ctx.trusted_time.now().astimezone(UTC), self._effective_rules())

    def _advance_monotonic(self, mono: float) -> float:
        elapsed = max(0.0, mono - self._last_mono)
        self._last_mono = mono
        if not self._suspended:
            self._mono_since_reset += elapsed
            self._awake += elapsed
        return elapsed

    def _day_decision(
        self, saved: date, local_now: datetime, tampered: bool, mono: float, waited: float
    ) -> tuple[bool, date]:
        """(start a new day?, today) for the active child or for a saved one."""
        last_contact = self._last_contact_mono
        online = last_contact is not None and 0 <= mono - last_contact <= _CONTACT_VALID_SEC
        trusted_day = local_now.date()
        if online and last_contact is not None and self._last_server_time is not None:
            # A confirmed day comes from the SERVER's clock (its time at the contact plus the monotonic
            # time since), never from a wall clock the child may have moved forward before booting.
            server_now = self._last_server_time + timedelta(seconds=mono - last_contact)
            trusted_day = server_now.astimezone(local_now.tzinfo).date()
        decision = should_reset(
            DayInputs(
                saved_day=saved,
                trusted_day=trusted_day,
                online_confirmed=online,
                mono_since_reset_sec=waited,
                standalone=self._standalone,
                clock_tamper=tampered,
            )
        )
        return decision.reset, trusted_day

    def _reset_day(self, local_now: datetime, tampered: bool, mono: float) -> bool:
        reset, trusted_day = self._day_decision(self._day, local_now, tampered, mono, self._mono_since_reset)
        if not reset:
            return False
        self._day = trusted_day
        self._mono_since_reset = 0.0
        self._clear_daily_events()
        self._meter.quota = self._quota_for_day()
        self._budgets.reset()
        self._usage.reset()  # same tick as the budgets, so the two can never disagree about the day
        self._loaded_corrupt = False  # the new day starts from a real zero, so the total is known again
        self._overrides.reset_day()
        self._lock_revision += 1
        return True

    def _clear_daily_events(self) -> None:
        self._sent_warnings.clear()
        self._pending_warnings.clear()
        self._extra_minutes = 0
        self._grace_sent = False

    def _quota_for_day(self) -> int:
        """Use the accounting day because the current local date may still be unconfirmed."""
        policy = self._policy
        if policy is None:
            return _NO_QUOTA
        accounting_date = datetime.combine(self._day, time.min, tzinfo=policy.tz)
        return policy.quota_sec_for(accounting_date) + self._extra_minutes * 60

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
        # Same delta and same category as the budget, taken before the first await, so the two cannot drift.
        try:
            self._usage.charge(self._subject, category, delta)
        except Exception:  # display-only: a ledger bug must never stop the budget charge below
            log.warning("usage_ledger_charge_failed")
        self._charge_usage_buckets(delta)
        crossed = self._policy is not None and category is not None and self._budgets.charge(category, delta)
        child, epoch = self.active_child, self._epoch
        # A zero-minute budget is already exhausted before any use on the new day.
        exhausted = self._budgets.exhausted() if reset or crossed else frozenset()
        if reset:
            await self.bus.publish(BudgetsChanged(frozenset(), child_id=child))
        if crossed and category is not None and epoch == self._epoch:
            await self.bus.publish(BudgetExhausted(category, child_id=child))
        if exhausted and epoch == self._epoch:
            await self.bus.publish(BudgetsChanged(exhausted, child_id=child))

    def set_usage_sink(self, sink: Callable[[Sequence[ClosedBucket]], None] | None) -> None:
        """Choose where closed hourly buckets go (the event recorder). `None` keeps events off."""
        self._usage_sink = sink

    def _charge_usage_buckets(self, delta: float) -> None:
        """Add this tick's seconds to the hourly buckets; a zero delta still lets an elapsed bucket close.

        Only on a clock that has met the server: the first sync may set the clock back, and the server rejects an
        event dated in the future. With no policy there is no child or policy id, so there is nothing to label.
        """
        policy, trusted = self._policy, self.ctx.trusted_time
        if policy is None or not trusted.has_server_time():
            return
        try:
            context = BucketContext(policy.child_id, policy.policy_id, policy.tz.key)
            # Clean names before they can take separate slots in the same bucket.
            closed = self._buckets.charge(context, usage_subject(self._subject), delta, trusted.now())
        except Exception:  # a bucket bug must never stop the budget charge
            log.warning("usage_bucket_charge_failed")
            return
        self._emit_usage(closed)

    def _flush_usage_buckets(self) -> None:
        """Close every open bucket now (every five minutes, stop, suspend, a new policy)."""
        self._last_usage_flush = self.ctx.clock.monotonic()  # first: a failing flush must not run on every tick
        try:
            closed = self._buckets.flush_all()
        except Exception:
            log.warning("usage_bucket_flush_failed")
            return
        self._emit_usage(closed)

    def _emit_usage(self, closed: Sequence[ClosedBucket]) -> None:
        if not closed or self._usage_sink is None:
            return
        try:
            self._usage_sink(closed)
        except Exception:  # the seconds are dropped, never retried in memory; enforcement is unaffected
            log.warning("usage_sink_failed")  # a code only: the error text could contain a program name

    def _forced_lock(self, policy: Policy, local_now: datetime, rules: EffectiveRules) -> TickLock | None:
        """Pick the reason the PC must be locked right now, regardless of quota."""
        if self._overrides.lock_by is not None:
            return "parent_lock"
        closed = self._closed_slot(policy, local_now, rules)
        if closed is None:
            if self._overrides.schedule_is_open():
                self._save()  # the parent's unlock was spent: do not bring it back after a restart
            return None
        # A parent's "unlock" lets the child in for a while even though the slot is closed.
        return None if self._overrides.schedule_active else closed

    @staticmethod
    def _closed_slot(policy: Policy, local_now: datetime, rules: EffectiveRules) -> ScheduledLock | None:
        if rules.schedule_enforced == "full" and not policy.schedule_for(local_now).is_open_at(local_now):
            return "schedule_closed"
        if rules.schedule_enforced == "night_only" and not _NIGHT_SCHEDULE.is_open_at(local_now):
            return "degraded_night"
        return None

    async def _publish_enforcement(
        self,
        output: MeterOutput,
        rules: EffectiveRules,
        scheduled_lock: TickLock | None,
        mono: float,
        set_by: str,
        revision: int,
    ) -> None:
        self._pending_warnings.update(w for w in output.warnings if w not in self._sent_warnings)
        if revision != self._lock_revision:
            return  # outdated: the warnings stay pending for the next tick
        in_grace = rules.quota_enforced and output.phase is Phase.GRACE
        if not in_grace:
            self._grace_sent = False
        reason: TickLock | None = scheduled_lock
        if reason is None and rules.quota_enforced and output.lock:
            reason = "quota_exhausted"
        if reason is None:
            self._last_lock = None
        for minutes in sorted(self._pending_warnings, reverse=True):
            if not self._started or not self._gate.is_open or revision != self._lock_revision:
                return
            self._pending_warnings.discard(minutes)
            self._sent_warnings.add(minutes)
            await self.bus.publish(QuotaWarning(minutes, child_id=self._child))
        if not self._can_lock() or revision != self._lock_revision:
            return
        if in_grace and not self._grace_sent:
            self._grace_sent = True
            await self.bus.publish(GraceStarted(UsageMeter.GRACE, "quota_exhausted"))
        # The grace subscribers were awaited too, so the decision is checked once more.
        if reason is not None and revision == self._lock_revision and self._can_lock():
            await self._request_periodic_lock(reason, mono, set_by)

    def _can_lock(self) -> bool:
        """Wait for a visible tray and a resumed session before sending lock or grace events."""
        return self._started and self._gate.is_open and not self._suspended

    async def _request_periodic_lock(self, reason: TickLock, mono: float, set_by: str) -> None:
        request = LockRequested(reason, set_by, child_id=self._child)
        generation = self._gate.generation
        if self._last_lock is not None:
            previous, sent_at, previous_generation = self._last_lock
            # 1.5, not 2: a 1 s ticker then repeats every 2 s even when a command was sent off phase.
            if request == previous and generation == previous_generation and mono - sent_at < 1.5:
                return
        self._last_lock = (request, mono, generation)
        await self.bus.publish(request)

    def _outdate_lock_decisions(self) -> None:
        """A parent command changed what must be locked: drop older decisions and the repeat memory."""
        self._lock_revision += 1
        self._last_lock = None

    def _track_gate(self, mono: float) -> None:
        """Note when the gate closed, so a tray missing for a while can be told to the parent."""
        if self._gate.is_open:
            self._gate_closed_since = None
        elif self._gate_closed_since is None or self._suspended:
            # While the PC sleeps no tray can connect, so the 30 s count starts again on resume.
            self._gate_closed_since = mono

    def _tray_unavailable(self, mono: float) -> bool:
        since = self._gate_closed_since
        return since is not None and mono - since > TRAY_UNAVAILABLE_AFTER

    async def _report_flags(self, tampered: bool, tray_unavailable: bool = False) -> None:
        extra = {"clock_tamper"} if tampered else set()
        if tray_unavailable:
            extra.add("tray_unavailable")
        flags = self._state_flags | extra
        if flags == self._flags:
            return
        new_episode = tampered and "clock_tamper" not in self._flags
        self._flags = flags
        if new_episode:
            await self.bus.publish(ClockTamperDetected(int(self.ctx.trusted_time.skew_seconds())))
        await self.bus.publish(StatusChanged(flags, self._last_policy_error))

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
        self._try_save()

    def _try_save(self) -> bool:
        """Write the state file and say whether it worked; a failure is logged as a code and never raised."""
        self._last_save = self.ctx.clock.monotonic()
        if not self._present or self._store is None:
            return False
        try:
            self._store.save(
                AgentState(
                    version=1,
                    last_trusted_time=self.ctx.trusted_time.now().astimezone(UTC),
                    day=self._day,
                    used_today_sec=max(0, min(int(self._meter.used), _MAX_DAILY_SECONDS)),
                    budgets_used=self._budgets_for_save(),
                    mono_since_reset_sec=self._mono_since_reset,
                    warned_minutes=tuple(mark for mark in UsageMeter.WARN_AT if mark in self._sent_warnings),
                    extra_minutes_today=self._extra_minutes,
                    parent_lock_by=self._overrides.lock_by,
                    schedule_override_sec=int(self._overrides.schedule_sec),
                    usage_by_subject=self._usage.snapshot(),
                )
            )
        except Exception:
            log.warning("state_save_failed")
            return False
        self._left_at[self._child] = self._awake
        return True

    def _budgets_for_save(self) -> dict[str, int]:
        """Put policy counters first so the store's entry limit keeps them across restarts."""
        used = self._budgets.snapshot()
        if self._policy is None:
            return used
        configured = self._policy.budgets
        return {category: used[category] for category in sorted(used, key=lambda category: category not in configured)}

    def budget_usage(self) -> dict[str, int]:
        """Return the number of seconds counted today for each budget."""
        return self._budgets.snapshot() if self._counting() else {}

    def today_rows(self) -> list[UsageRow]:
        """Return today's per-program rows for the tray's "what I used today" tab (display only).

        A pure read: no await, no side effect. Limited categories (those with a finite budget) add up to
        exactly the budget counter the child already sees; the rest adds up to the meter total. When the
        state file was unreadable the total is unknown (`used` is a marker), so no residual row is added.
        """
        if not self._counting():
            return []  # the tray may already belong to the next child
        limited: dict[str, int] = {}
        if self._policy is not None:
            limited = {
                c: self._budgets.used_sec(c) for c in self._policy.budgets if self._budgets.left_sec(c) is not None
            }
        used = int(self._meter.used)
        # A corrupt start sets `used` to a full day. The first save writes it as an ordinary number, so after
        # a second restart only the value itself shows that it is the "quota spent" marker, not real use.
        total = None if self._loaded_corrupt or used >= _MAX_DAILY_SECONDS else used
        return self._usage.rows(limited, total)

    def clear_usage(self, child_id: str | None = None) -> None:
        """Forget the per-program ledger (purge) but keep `used_today_sec` and the budgets.

        `child_id` None means the active child. Clearing history must not grant free time. The
        cleared ledger is saved at once, and if that save fails this raises, so the signed purge
        command is not acknowledged while the old ledger is on disk.
        """
        if child_id is not None and child_id != self.active_child:
            self._clear_saved_usage(child_id)
            return
        self._buckets.discard()  # a parent who deletes the data must not see open buckets reappear (T-103)
        if not self._restored:
            # Default counters would overwrite the real ones on disk and hand out free time.
            raise OSError("ledger_not_restored")
        self._usage.clear()
        if not self._try_save():
            raise OSError("ledger_save_failed")

    def _clear_saved_usage(self, child_id: str) -> None:
        if self._store_for is None:
            raise OSError("ledger_not_restored")
        store = self._store_for(child_id)
        loaded = store.load()
        if loaded.corrupt:
            raise OSError("ledger_not_restored")
        if loaded.state is not None:
            store.save(replace(loaded.state, usage_by_subject={}))

    def snapshot(self) -> dict[str, object]:
        """Return only the operational fields accepted by the status writer."""
        return self._snapshot(self._effective_rules())

    def _blank_snapshot(self) -> dict[str, object]:
        """What is shown while nobody is counted: never the previous child's numbers."""
        return {
            "phase": Phase.IDLE.value,
            "used_sec": 0,
            "remaining_sec": _NO_QUOTA,
            "quota_sec": _NO_QUOTA,
            "flags": sorted(self._flags - {"tray_unavailable"}),
            "policy_version": 0,
            "last_policy_error": None,
            "offline_mode": None,
            "gate_open": self._gate.is_open,
            "budgets_left": {},
        }

    def _snapshot(self, rules: EffectiveRules) -> dict[str, object]:
        if not self._counting():
            return self._blank_snapshot()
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
            "last_policy_error": self._last_policy_error,
            "offline_mode": rules.mode if policy is not None else None,
            "gate_open": self._gate.is_open,
            "budgets_left": budgets_left,
        }

    async def _on_policy(self, event: PolicyActivated) -> None:
        if not self._is_for_this_child(event.policy.child_id):
            return  # a late announcement of the child who just left
        epoch = self._epoch
        self._flush_usage_buckets()  # seconds already counted keep the old policy id (and zone)
        policy = event.policy
        local_now = policy.local(self.ctx.trusted_time.now())
        if not self._day_known:
            # The initial UTC date was a placeholder. Keep use recorded before the policy arrived.
            self._day = self._meter.day = local_now.date()
            self._day_known = True
        old_exhausted = self._budgets.exhausted()
        self._budgets = self._budgets.with_limits(policy.budgets)
        self._policy = policy
        self._lock_revision += 1  # a tick waiting on a subscriber must not lock by the old rules
        corrected = self._day_correction_due
        if corrected:
            self._correct_accounting_day(self.ctx.trusted_time.now())
        self._meter.quota = self._quota_for_day()
        if self._awaiting_restore_quota:
            # Apply the saved progress to this quota. Only a verified policy (version > 0) ends the
            # wait: the engine may announce its built-in default (version 0, a larger quota) first,
            # and the real policy that follows must still find the spent quota LOCKED, not IDLE.
            self._meter.restore_progress(self._meter.used, self._sent_warnings)
            if policy.version > 0:
                self._awaiting_restore_quota = False
        elif self._meter.remaining() > 0 and self._meter.phase in (Phase.GRACE, Phase.LOCKED):
            self._meter.add_minutes(0)
            self._grace_sent = False
        if corrected:
            self._save()  # a module restart must not read the old, future day back
        exhausted = self._budgets.exhausted()
        child = self.active_child
        await self._set_policy_error(None)
        if exhausted != old_exhausted and epoch == self._epoch:
            await self.bus.publish(BudgetsChanged(exhausted, child_id=child))

    async def _on_policy_rejected(self, event: PolicyRejected) -> None:
        if not self._is_for_this_child(event.child_id):
            return
        await self._set_policy_error(event.code)

    async def _set_policy_error(self, code: str | None) -> None:
        if code != self._last_policy_error:
            self._last_policy_error = code
            await self.bus.publish(StatusChanged(self._flags, code))

    async def _on_input(self, event: UserInput) -> None:
        if type(event.idle_sec) is int and event.idle_sec >= 0:
            self._input = (self.ctx.clock.monotonic(), event.idle_sec)

    async def _on_session(self, event: SessionChanged) -> None:
        if self._session_filter is not None and not self._session_filter.accept(event):
            return
        if event.kind in ("lock", "logoff", "console_disconnect"):
            self._session_locked = True
        elif event.kind in ("unlock", "logon"):
            self._session_locked = False
        if event.kind == "unlock":
            # Input from before the unlock cannot prove the locked interval was active.
            self._input = None
            self._last_lock = None
            await self.tick_once()

    async def _on_power(self, event: PowerEvent) -> None:
        if event.kind == "suspend" and not self._suspended:
            self._advance_monotonic(self.ctx.clock.monotonic())
            self._suspended = True
            self._save()
            self._flush_usage_buckets()
        elif event.kind == "resume":
            # Re-anchor even if the service missed the suspend event.
            self._last_mono = self.ctx.clock.monotonic()
            self._meter.tick(301, True)
            self._input = None
            self._suspended = False

    async def _on_foreground(self, event: ForegroundChanged) -> None:
        self._category = event.category if _CATEGORY_CODE.fullmatch(event.category) else None
        self._subject = event.exe_name

    async def _on_command(self, event: CommandReceived) -> None:
        # The child may have changed between the command's check and this handler.
        if event.already_applied or self._policy is None or not self._is_for_this_child(event.child_id):
            return
        if event.kind == "lock":
            await self._parent_lock_now(_lock_author(event, self._policy))
        elif event.kind in ("add_minutes", "unlock"):
            await self._grant_time(event)

    async def apply_lock_command(self, event: CommandReceived) -> int | None:
        """Apply a verified lock or unlock and report its effect.

        Both work from memory when the disk fails: a parent's lock must not depend on a file.

        Owner: SV-Client · Task: T-075
        """
        if not self._started or self._policy is None or not self._is_for_this_child(event.child_id):
            return None
        if event.child_id is not None and self._refuses(event.child_id):
            return None
        if event.kind == "lock":
            await self._parent_lock_now(_lock_author(event, self._policy))
            return 0
        return await self._grant_time(event)

    async def _parent_lock_now(self, set_by: str) -> None:
        """Hold the lock until the parent lifts it, so the child cannot just unlock Windows."""
        self._overrides.lock(set_by)
        self._outdate_lock_decisions()
        self._save()
        if self._can_lock():  # with the tray hidden it is sent by the first tick after it opens
            await self._request_periodic_lock("parent_lock", self.ctx.clock.monotonic(), set_by)

    async def apply_request_minutes(self, cmd_id: str, minutes: int) -> int:
        """Return the minutes the ledger accepted so the tray shows the actual grant.

        At the daily cap nothing changes at all: a refused grant must not lift a parent lock.

        Owner: SV-Client · Task: T-100
        """
        if not self._started or self._policy is None or not self._gate.is_open:
            return 0
        if self._extra_minutes >= MAX_EXTRA_MINUTES or (self._child is not None and self._refuses(self._child)):
            return 0
        event = CommandReceived(cmd_id, "add_minutes", {"minutes": minutes})
        return (await self._grant_time(event, require_save=True)) or 0

    async def _grant_time(self, event: CommandReceived, *, require_save: bool = False) -> int | None:
        """Return the duration of a closed-slot override, or the minutes added to the daily quota.

        Owner: SV-Client · Task: T-075
        """
        minutes = event.params.get("minutes", 15 if event.kind == "unlock" else None)
        if type(minutes) is not int or not 1 <= minutes <= 240:
            return None
        previous = self._overrides.lock_by, self._overrides.schedule_sec
        granted = min(minutes, MAX_EXTRA_MINUTES - self._extra_minutes)
        self._extra_minutes += granted
        lifted = self._overrides.clear_lock()
        opens_slot = event.kind == "unlock" and self._slot_closed_now()
        if opens_slot:
            # An override is for the closed slot now. It must not skip a later closing.
            self._overrides.grant_schedule(minutes)
        changed = lifted or granted > 0 or opens_slot
        if changed and not self._try_save() and require_save:
            self._extra_minutes -= granted
            self._overrides.lock_by, self._overrides.schedule_sec = previous
            raise OSError("state_save_failed")
        self._outdate_lock_decisions()
        if granted:
            self._meter.add_minutes(granted)
        self._grace_sent = False
        # The lock screen can close even when the daily cap leaves no extra minutes to add.
        if event.kind == "unlock" or lifted:
            await self.bus.publish(UnlockGranted(event.cmd_id, child_id=self._child))
        return minutes if opens_slot else granted

    def _slot_closed_now(self) -> bool:
        policy = self._policy
        if policy is None:
            return False
        local_now = policy.local(self.ctx.trusted_time.now().astimezone(UTC))
        return self._closed_slot(policy, local_now, self._effective_rules()) is not None

    async def _on_offline_mode(self, _event: OfflineModeChanged) -> None:
        # The next tick reads the effective rules so every enforcement choice uses the same mode.
        return

    async def _on_server_contact(self, event: ServerContact) -> None:
        if event.server_time.utcoffset() is None:
            return
        server_time = event.server_time.astimezone(UTC)
        trusted = self.ctx.trusted_time
        before = trusted.now().astimezone(UTC)
        if not trusted.sync(server_time):
            return
        self._last_contact_mono = self.ctx.clock.monotonic()
        self._last_server_time = server_time
        moved_back = (before - trusted.now().astimezone(UTC)).total_seconds()
        if moved_back > trusted.TAMPER_THRESHOLD:
            self._correct_accounting_day(server_time)
        if moved_back > 0:
            self._save()

    def _correct_accounting_day(self, server_time: datetime) -> None:
        """Move usage to the earlier server day so the next midnight can reset it.

        Which day it is depends on the policy's time zone. Without a policy the correction
        waits: guessing with UTC could pick yesterday and then grant a second daily reset.
        """
        policy = self._policy
        self._day_correction_due = policy is None
        if policy is None:
            return
        server_day = policy.local(server_time).date()
        if server_day < self._day:
            self._day = server_day
            self._meter.correct_day(server_day, self._quota_for_day())
