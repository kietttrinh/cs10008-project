"""Owner: SV-Client — F1.1, F1.3, F1.4, T-004.

Tests for the STRUCTURE of the State-pattern refactor of `UsageMeter` (the behaviour itself is pinned by
`test_screen_time_states.py`, including the differential test against the frozen legacy meter).

What is checked here:
- every `Phase` has exactly one `SessionState` class;
- a transition table: for each phase and each kind of input, the next phase, the lock flag and the counted time;
- the exits from GRACE and LOCKED (`add_minutes`, a new trusted day);
- `phase` is read-only, `tick()` has no phase branching, and a brand-new state needs no change in `UsageMeter`.
"""

import inspect
from datetime import timedelta

import pytest
from ogk_agent.platform.fake.clock import FakeClock
from ogk_core.domain.clock import TrustedTime
from ogk_core.domain.screen_time import MeterOutput, Phase, SessionState, UsageMeter
from ogk_core.protocol.ipc import StatusUpdate


def make(quota):
    """Build a meter with its own fake clock and trusted time."""
    clk = FakeClock()
    tt = TrustedTime(clk)
    return UsageMeter(tt, quota), clk, tt


def run(meter, clk, secs, idle=0, locked=False):
    """Advance the fake clock by 1 s and tick the meter, `secs` times (an active child by default)."""
    for _ in range(secs):
        clk.advance(1)
        meter.tick(idle, locked)


# --- Builders: each one drives a fresh meter into a known start phase ---------------------------------------
# The quotas are chosen so that no unexpected warning mark fires on the way (see the comments).


def build_idle():
    return make(3600)


def build_active():
    """Quota 660: the 10-minute mark fires on tick 60 (WARNING), tick 61 is a plain ACTIVE with 599 s left."""
    m, clk, tt = make(660)
    run(m, clk, 61)
    return m, clk, tt


def build_active_near_mark():
    """ACTIVE with 601 s left: the next active tick leaves 600 s and the 10-minute mark fires."""
    m, clk, tt = make(660)
    run(m, clk, 59)
    return m, clk, tt


def build_active_near_quota():
    """Quota 3: tick 1 fires every mark (WARNING), tick 2 is ACTIVE with 1 s left, tick 3 would use it all."""
    m, clk, tt = make(3)
    run(m, clk, 2)
    return m, clk, tt


def build_warning():
    m, clk, tt = make(660)
    run(m, clk, 60)
    return m, clk, tt


def build_warning_near_quota():
    """Quota 2: tick 1 fires every mark and leaves 1 s: WARNING with the quota one tick away."""
    m, clk, tt = make(2)
    run(m, clk, 1)
    return m, clk, tt


def build_grace():
    """Quota 3, used non-stop: the grace period starts at the third tick."""
    m, clk, tt = make(3)
    run(m, clk, 3)
    return m, clk, tt


def build_locked():
    m, clk, tt = make(3)
    run(m, clk, 3 + 60)
    return m, clk, tt


BUILDERS = {
    "idle": (build_idle, Phase.IDLE),
    "active": (build_active, Phase.ACTIVE),
    "active_near_mark": (build_active_near_mark, Phase.ACTIVE),
    "active_near_quota": (build_active_near_quota, Phase.ACTIVE),
    "warning": (build_warning, Phase.WARNING),
    "warning_near_quota": (build_warning_near_quota, Phase.WARNING),
    "grace": (build_grace, Phase.GRACE),
    "locked": (build_locked, Phase.LOCKED),
}

# An input is (idle_sec, session_locked, seconds the clock moves before the tick).
ACTIVE_TICK = (0, False, 1)
IDLE_TICK = (400, False, 1)
LOCKED_SESSION_TICK = (0, True, 1)
BEFORE_GRACE_ENDS = (0, False, 59)  # 59 s after the grace period started
WHEN_GRACE_ENDS = (0, False, 60)  # exactly 60 s after it started


# --- 1. One class per phase ---------------------------------------------------------------------------------


def all_subclasses(cls):
    """Every direct and indirect subclass of `cls`."""
    found = []
    for sub in cls.__subclasses__():
        found.append(sub)
        found.extend(all_subclasses(sub))
    return found


def test_t004_one_state_class_per_phase():
    """Each Phase is owned by exactly one concrete state class (so a transition always has a target class)."""
    concrete = [
        c
        for c in all_subclasses(SessionState)
        if not inspect.isabstract(c) and c.__module__ == UsageMeter.__module__  # ignore test-only subclasses
    ]
    assert sorted(c.phase for c in concrete) == sorted(Phase)


# --- 2. Transition table ------------------------------------------------------------------------------------

TRANSITIONS = [
    # (start, input, next phase, lock flag, change in `used`, warnings returned by the tick)
    pytest.param("idle", ACTIVE_TICK, Phase.ACTIVE, False, 1.0, [], id="idle+active->active"),
    pytest.param("idle", IDLE_TICK, Phase.IDLE, False, 0.0, [], id="idle+idle->idle"),
    pytest.param("idle", LOCKED_SESSION_TICK, Phase.IDLE, False, 0.0, [], id="idle+session-locked->idle"),
    pytest.param("active", IDLE_TICK, Phase.IDLE, False, 0.0, [], id="active+idle->idle"),
    pytest.param("active", ACTIVE_TICK, Phase.ACTIVE, False, 1.0, [], id="active+active->active"),
    pytest.param("active_near_quota", ACTIVE_TICK, Phase.GRACE, False, 1.0, [], id="active+quota-reached->grace"),
    pytest.param("active_near_mark", ACTIVE_TICK, Phase.WARNING, False, 1.0, [10], id="active+mark-reached->warning"),
    pytest.param("warning", ACTIVE_TICK, Phase.ACTIVE, False, 1.0, [], id="warning+active->active"),
    pytest.param("warning", IDLE_TICK, Phase.IDLE, False, 0.0, [], id="warning+idle->idle"),
    pytest.param("warning_near_quota", ACTIVE_TICK, Phase.GRACE, False, 1.0, [], id="warning+quota-reached->grace"),
    pytest.param("grace", BEFORE_GRACE_ENDS, Phase.GRACE, False, 0.0, [], id="grace+before-60s->grace"),
    pytest.param("grace", WHEN_GRACE_ENDS, Phase.LOCKED, True, 0.0, [], id="grace+at-60s->locked"),
    pytest.param("locked", ACTIVE_TICK, Phase.LOCKED, True, 0.0, [], id="locked+tick->locked"),
]


@pytest.mark.parametrize(("start", "tick_input", "phase", "lock", "used_delta", "warnings"), TRANSITIONS)
def test_t004_transition_table(start, tick_input, phase, lock, used_delta, warnings):
    """From each start phase and input, the meter ends in the expected phase with the expected lock and time."""
    build, start_phase = BUILDERS[start]
    m, clk, _ = build()
    assert m.phase == start_phase  # the builder really reached the start phase
    used_before = m.used
    idle_sec, session_locked, advance = tick_input
    clk.advance(advance)
    out = m.tick(idle_sec, session_locked)
    assert out.phase == phase and m.phase == phase
    assert out.lock is lock
    assert out.warnings == warnings
    assert m.used - used_before == used_delta


# --- 3. Exits from GRACE and LOCKED -------------------------------------------------------------------------


@pytest.mark.parametrize("start", ["grace", "locked"])
def test_t004_exits_from_grace_and_locked(start):
    """GRACE and LOCKED can always be left: by extra minutes, and by a new trusted day (never locked for ever)."""
    build, _ = BUILDERS[start]
    m, _, _ = build()
    m.add_minutes(1)
    assert m.phase == Phase.ACTIVE

    m, clk, tt = build()
    tt.sync(tt.now() + timedelta(hours=24))  # trusted time crosses midnight
    clk.advance(1)
    out = m.tick(400, False)  # idle, so nothing is counted on the crossing tick
    assert out.phase == Phase.IDLE and not out.lock
    assert m.phase == Phase.IDLE


def test_t004_add_minutes_keeps_warning():
    """`add_minutes` raises the quota but does not move WARNING (it ends by itself on the next counting tick)."""
    m, _, _ = build_warning()
    m.add_minutes(5)
    assert m.phase == Phase.WARNING


# --- 4-6. Encapsulation and open/closed ---------------------------------------------------------------------


def test_t004_phase_is_read_only():
    """Nobody outside can force a phase that disagrees with the data: only states change phase."""
    m, _, _ = make(60)
    with pytest.raises(AttributeError):
        m.phase = Phase.ACTIVE


def test_t004_new_state_needs_no_change_in_meter():
    """A state class the meter has never heard of can be entered and ticked: a new state is one new class."""

    class CountingState(SessionState):
        phase = Phase.LOCKED
        calls = 0

        def on_tick(self, meter, tick):
            self.calls += 1
            return MeterOutput(lock=True, phase=Phase.LOCKED)

    m, _, _ = make(3600)
    state = CountingState()
    m._enter(state)
    out = m.tick(0, False)
    assert state.calls == 1
    assert out.lock is True and out.phase == Phase.LOCKED
    assert m.phase == Phase.LOCKED


def test_t004_tick_has_no_phase_branching():
    """`UsageMeter.tick()` only delegates: its source never looks at the phase."""
    source = inspect.getsource(UsageMeter.tick)
    # No look at the phase in any spelling: enum members, the property, a type test, a concrete state class.
    for forbidden in (
        "Phase",
        "phase",
        "isinstance",
        "IdleState",
        "ActiveState",
        "WarningState",
        "GraceState",
        "LockedState",
    ):
        assert forbidden not in source, forbidden


def test_t004_phase_values_match_contract_a():
    """The five phase names are wire values of Contract A (`StatusUpdate.phase`): renaming one breaks the tray.

    Both meters share the `Phase` enum, so the equivalence test cannot notice a rename; this test pins it.
    """
    assert [p.value for p in Phase] == ["IDLE", "ACTIVE", "WARNING", "GRACE", "LOCKED"]
    for phase in Phase:
        StatusUpdate(phase=phase.value, remaining_sec=0, quota_sec=0)  # raises if the tray would reject it
