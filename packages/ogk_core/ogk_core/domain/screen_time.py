"""Usage-time meter (F1.1, F1.3, F1.4). Owner: SV-Client · Task: T-004.

How it works, for a beginner
----------------------------
The meter answers one question every second: "how much of today's quota has the child used, and what should
happen now?" The answer depends on what the meter is currently doing. It can be waiting (IDLE), counting
(ACTIVE), counting after a warning (WARNING), in the 60-second grace period (GRACE), or locked (LOCKED).

A naive version keeps a `phase` variable and one long `if/elif` chain over it. Every new rule ("lock on an urgent
command", "unlock when a schedule slot opens") then edits that same chain, and one slip can break F1.1.

This module uses the **State pattern** (docs/en/02_ARCHITECTURE.md section 4.2) instead:

- each phase is its own small class (`IdleState`, `ActiveState`, `WarningState`, `GraceState`, `LockedState`);
- `UsageMeter` only keeps the data that survives a phase change (used time, quota, warning marks) and hands every
  tick to its current state: `self._state.on_tick(...)`;
- the rules for leaving a phase live INSIDE that phase's class, so the state decides what comes next and the meter
  never has to know. A new state is one new class; `UsageMeter.tick()` does not change (open/closed principle).

The behaviour is identical to the old single-method meter, with one deliberate exception: a grace period that
starts at monotonic 0.0 now expires (the old `_grace_start or mono` treated 0.0 as "not set"). A differential test
in `packages/ogk_core/tests/test_screen_time_states.py` proves the rest on random event streams.

This is pure domain code: no I/O, no Windows API, no `datetime.now()`. Time comes from the injected `TrustedTime`.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import date
from enum import StrEnum
from typing import ClassVar

from ogk_core.domain.clock import TrustedTime


class Phase(StrEnum):
    """The five phases a meter can report. The names are part of the IPC contract: do not rename them.

    Owner: SV-Client · Task: T-004.
    """

    IDLE = "IDLE"
    ACTIVE = "ACTIVE"
    WARNING = "WARNING"
    GRACE = "GRACE"
    LOCKED = "LOCKED"


@dataclass
class MeterOutput:
    """What one `tick()` tells the caller: warnings to show, whether to lock, and the phase now.

    Owner: SV-Client · Task: T-004.
    """

    warnings: list[int] = field(default_factory=list)  # minutes left: 10, 5, 1
    lock: bool = False
    phase: Phase = Phase.IDLE


@dataclass(frozen=True, slots=True)
class Tick:
    """One measurement handed to the current state. Frozen: a state reads it but can never change it.

    Owner: SV-Client · Task: T-004.
    """

    mono: float  # monotonic clock reading
    dt: float  # seconds since the previous tick, already clamped to 0..5
    idle_sec: float
    session_locked: bool
    idle_limit: float  # seconds without input after which the child counts as away

    @property
    def counts(self) -> bool:
        """True if this tick is real use: session not locked and input seen recently.

        Computed only when a counting state asks, so GRACE and LOCKED never look at `idle_sec`.
        """
        return (not self.session_locked) and self.idle_sec < self.idle_limit


@dataclass(frozen=True, slots=True)
class AddMinutes:
    """Command: give the child extra minutes today (a parent approved a request).

    Owner: SV-Client · Task: T-004.
    """

    minutes: int


MeterCommand = AddMinutes  # a union of command types later (for example "lock now")


class SessionState(ABC):
    """One phase of the meter, as its own class (the State pattern).

    Why a class per phase: the rules of a phase live next to each other, and the meter needs no `if` on the phase.
    Why transitions live inside the states: only the current state knows when it is finished, so it calls
    `meter._enter(next_state)` itself. A new state means one new subclass, not an edit of `UsageMeter.tick()`.

    Owner: SV-Client · Task: T-004.
    """

    phase: ClassVar[Phase]  # the phase this class represents; read through `UsageMeter.phase`

    @abstractmethod
    def on_tick(self, meter: UsageMeter, tick: Tick) -> MeterOutput:
        """Handle one tick: update the meter, maybe switch state, and return what to tell the caller."""

    def on_command(self, meter: UsageMeter, cmd: MeterCommand) -> None:
        """Handle a command. Default: add the minutes and re-arm warning marks; the phase does not change."""
        _add_minutes(meter, cmd)

    def on_new_day(self, meter: UsageMeter) -> None:  # noqa: B027 - an optional hook, empty on purpose
        """Called when trusted time crosses midnight, before the tick is handled. Default: stay as we are."""


def _add_minutes(meter: UsageMeter, cmd: AddMinutes) -> None:
    """Raise the quota, then keep only the warning marks that are still at or below the time left.

    A mark that is again in the future (more than `remaining()` away) is forgotten, so it can fire once more.

    Owner: SV-Client · Task: T-004.
    """
    meter.quota += cmd.minutes * 60
    meter._warned = {w for w in meter._warned if w * 60 >= meter.remaining()}


def _count(meter: UsageMeter, tick: Tick) -> MeterOutput:
    """Shared by the three counting states: add the time, fire warning marks, choose the next state.

    A mark fires only while time is left (`remaining() > 0`), so the tick that uses the last second adds no
    warning and goes straight to GRACE.

    Owner: SV-Client · Task: T-004.
    """
    meter.used += tick.dt
    out = MeterOutput()
    for w in meter.WARN_AT:
        if 0 < meter.remaining() <= w * 60 and w not in meter._warned:
            meter._warned.add(w)
            out.warnings.append(w)
    if meter.remaining() <= 0:
        meter._enter(GraceState(started_at=tick.mono))
    elif out.warnings:
        meter._enter(WarningState())
    else:
        meter._enter(ActiveState())
    out.phase = meter.phase
    return out


class IdleState(SessionState):
    """Nobody is using the PC (or the session is locked): nothing is counted until real use starts.

    Owner: SV-Client · Task: T-004.
    """

    phase = Phase.IDLE

    def on_tick(self, meter: UsageMeter, tick: Tick) -> MeterOutput:
        """Real use starts counting (and leaves IDLE); otherwise stay here."""
        if tick.counts:
            return _count(meter, tick)
        return MeterOutput(phase=Phase.IDLE)


class ActiveState(SessionState):
    """The child is using the PC: every tick adds its time to `used`.

    Owner: SV-Client · Task: T-004.
    """

    phase = Phase.ACTIVE

    def on_tick(self, meter: UsageMeter, tick: Tick) -> MeterOutput:
        """Count real use; an idle or locked tick moves to IDLE."""
        if tick.counts:
            return _count(meter, tick)
        meter._enter(IdleState())
        return MeterOutput(phase=Phase.IDLE)


class WarningState(ActiveState):
    """Counting, right after a warning mark fired. It behaves exactly like ACTIVE and lasts one tick.

    It is a separate class only so the meter can report the WARNING phase to the tray.

    Owner: SV-Client · Task: T-004.
    """

    phase = Phase.WARNING


class _BlockedState(SessionState):
    """Shared exits of GRACE and LOCKED: extra minutes or a new day free the child.

    Still abstract (no `on_tick`), so it is not a state of its own.

    Owner: SV-Client · Task: T-004.
    """

    def on_command(self, meter: UsageMeter, cmd: MeterCommand) -> None:
        """Add the minutes, then go back to ACTIVE (even for 0 minutes: the next tick decides again)."""
        _add_minutes(meter, cmd)
        meter._enter(ActiveState())

    def on_new_day(self, meter: UsageMeter) -> None:
        """A new trusted day gives a fresh quota, so leave the blocked phase."""
        meter._enter(IdleState())


class GraceState(_BlockedState):
    """The quota is spent: the child has `UsageMeter.GRACE` seconds to save work. No time is counted.

    It stores its own start time, so nothing outside has to remember it.

    Owner: SV-Client · Task: T-004.
    """

    phase = Phase.GRACE

    def __init__(self, started_at: float) -> None:
        self.started_at = started_at

    def on_tick(self, meter: UsageMeter, tick: Tick) -> MeterOutput:
        """After the grace period, switch to LOCKED and ask the caller to lock the session."""
        if tick.mono - self.started_at >= meter.GRACE:  # read from the meter so an override still works
            meter._enter(LockedState())
            return MeterOutput(lock=True, phase=Phase.LOCKED)
        return MeterOutput(phase=Phase.GRACE)


class LockedState(_BlockedState):
    """The session must stay locked: every tick asks for a lock, so an unlocked Windows is re-locked.

    Owner: SV-Client · Task: T-004.
    """

    phase = Phase.LOCKED

    def on_tick(self, meter: UsageMeter, tick: Tick) -> MeterOutput:
        """Always ask for the lock; nothing is counted."""
        return MeterOutput(lock=True, phase=Phase.LOCKED)


class UsageMeter:
    """Counts today's use against a quota and delegates every decision to the current `SessionState`.

    Owner: SV-Client · Task: T-004.
    """

    IDLE_LIMIT = 300
    GRACE = 60
    WARN_AT = (10, 5, 1)

    def __init__(self, tt: TrustedTime, quota_sec: int, today: Callable[[], date] | None = None) -> None:
        self.tt, self.quota = tt, quota_sec
        self.used = 0.0
        self._state: SessionState = IdleState()
        self._last_mono = tt.clock.monotonic()
        self._warned: set[int] = set()
        # A caller can hold the accounting day until it has enough evidence to reset usage.
        self._today = today if today is not None else lambda: self.tt.now().date()
        self.day = self._today()

    @property
    def phase(self) -> Phase:
        """The current phase. Read-only: only the states can change it, through `_enter`."""
        return self._state.phase

    def _enter(self, state: SessionState) -> None:
        """Switch to `state`. Called by the states themselves when they decide the next phase."""
        self._state = state

    def remaining(self) -> float:
        """Seconds of quota left today (never negative)."""
        return max(0.0, self.quota - self.used)

    def add_minutes(self, m: int) -> None:
        """Give extra minutes; the current state decides what else changes (GRACE and LOCKED become ACTIVE)."""
        self._state.on_command(self, AddMinutes(m))

    def restore_progress(self, used_sec: float, warned: Iterable[int]) -> None:
        """Resume saved usage and warnings so a restart cannot grant another grace period."""
        self.used = used_sec
        self._warned = {mark for mark in warned if mark in self.WARN_AT}
        self._enter(LockedState() if self.remaining() <= 0 else IdleState())

    def correct_day(self, day: date, quota_sec: int) -> None:
        """Apply the corrected day's quota while keeping usage and warning history."""
        self.day, self.quota = day, quota_sec
        if self.remaining() > 0 and self.phase in (Phase.GRACE, Phase.LOCKED):
            self._enter(ActiveState())

    def tick(self, idle_sec: float, session_locked: bool) -> MeterOutput:
        """Measure the time since the last tick, handle a new day, then let the current state decide."""
        mono = self.tt.clock.monotonic()
        dt = max(0.0, min(mono - self._last_mono, 5.0))  # sleep/hang: never credit more than 5 s
        self._last_mono = mono
        today = self._today()
        if today != self.day:
            self.day, self.used, self._warned = today, 0.0, set()
            self._state.on_new_day(self)
        tick = Tick(mono, dt, idle_sec, session_locked, self.IDLE_LIMIT)
        return self._state.on_tick(self, tick)
