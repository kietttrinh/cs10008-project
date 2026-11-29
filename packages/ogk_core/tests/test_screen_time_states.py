"""Owner: SV-Client — F1.1, F1.3, F1.4, T-004.

These tests PIN the behaviour of `UsageMeter` before the State-pattern refactor. They must be green on the old
code and stay green after the refactor. Two kinds of test live here:

- a differential (property) test: the current meter and a frozen copy of the old meter get the same random
  events and must always agree;
- small example tests, each documenting one quirk of today's behaviour that the refactor must keep.
"""

from datetime import timedelta

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from ogk_agent.platform.fake.clock import FakeClock
from ogk_core.domain.clock import TrustedTime
from ogk_core.domain.screen_time import Phase, UsageMeter

from ._legacy_usage_meter import LegacyUsageMeter


def run(meter, clk, secs, idle=0, locked=False):
    """Advance the fake clock by 1 s and tick the meter, `secs` times; return every output."""
    outs = []
    for _ in range(secs):
        clk.advance(1)
        outs.append(meter.tick(idle, locked))
    return outs


def make(quota):
    """Build a meter with its own fake clock and trusted time (small helper for the example tests)."""
    clk = FakeClock()
    tt = TrustedTime(clk)
    return UsageMeter(tt, quota), clk, tt


def warnings_of(outs):
    return [w for o in outs for w in o.warnings]


# --- Differential test: new meter vs frozen legacy meter ---------------------------------------------------

# 301/305/360 matter: one tick credits at most 5 s, so a stream of 150 ops can use about 750 s and reach the
# 5-minute and 1-minute marks on their own ticks (not only together with the 10-minute mark).
QUOTAS = st.sampled_from([1, 59, 60, 61, 180, 301, 305, 360, 601, 660, 3600])
OPERATIONS = st.one_of(
    st.tuples(
        st.just("tick"),
        st.sampled_from([0, 10, 299, 300, 301, 1000]),  # idle seconds, around the 300 s limit
        st.booleans(),  # session locked
        st.sampled_from([0, 0.5, 1, 1, 1, 5, 6, 7, 40, 3600]),  # clock advance, with rare big sleep gaps
    ),
    st.tuples(st.just("add"), st.sampled_from([-5, 0, 1, 5, 10, 60])),  # -5: equivalence holds for every int
    st.tuples(st.just("jump"), st.sampled_from([1, 12, 15, 24, 30])),  # trusted-time jump, hours
)


class Side:
    """One independent world: its own fake clock, its own trusted time, one meter."""

    def __init__(self, meter_cls, quota):
        self.clk = FakeClock()
        self.tt = TrustedTime(self.clk)
        self.meter = meter_cls(self.tt, quota)

    def apply(self, op):
        """Run one operation; return the MeterOutput for a tick, None otherwise."""
        kind = op[0]
        if kind == "tick":
            _, idle, locked, advance = op
            self.clk.advance(advance)
            return self.meter.tick(idle, locked)
        if kind == "add":
            self.meter.add_minutes(op[1])
        else:
            # Move TRUSTED time only: TrustedTime.now() ignores the wall clock (see test_f1_5 in test_domain.py).
            self.tt.sync(self.tt.now() + timedelta(hours=op[1]))
        return None


def assert_same_state(old, new):
    assert new.meter._warned == old.meter._warned  # marks already warned: a wrong re-arm shows up at once
    assert new.meter.day == old.meter.day
    assert new.meter.phase == old.meter.phase
    assert new.meter.used == old.meter.used
    assert new.meter.quota == old.meter.quota
    assert new.meter.remaining() == old.meter.remaining()


@settings(max_examples=300, deadline=None)
@given(quota=QUOTAS, ops=st.lists(OPERATIONS, max_size=150))
def test_t004_equivalent_to_legacy_meter(quota, ops):
    old, new = Side(LegacyUsageMeter, quota), Side(UsageMeter, quota)
    for op in ops:
        out_old, out_new = old.apply(op), new.apply(op)
        if op[0] == "tick":
            assert out_new.warnings == out_old.warnings
            assert out_new.lock == out_old.lock
            assert out_new.phase == out_old.phase
        assert_same_state(old, new)


# --- Quirk tests: each documents today's behaviour ---------------------------------------------------------


def test_t004_warning_phase_lasts_one_tick():
    """Today: WARNING is reported only on the tick a mark fires; the next active tick is ACTIVE again."""
    m, clk, _ = make(11 * 60)
    run(m, clk, 59)
    out = run(m, clk, 1)[0]  # used = 60 s, remaining = 600 s: the 10-minute mark fires here
    assert out.warnings == [10] and out.phase == Phase.WARNING
    nxt = run(m, clk, 1)[0]
    assert nxt.warnings == [] and nxt.phase == Phase.ACTIVE


def test_t004_exhausting_tick_appends_no_warning():
    """Today: a tick that lands on remaining 0 goes straight to GRACE and appends no warning (needs remaining > 0)."""
    m, clk, _ = make(1)
    out = run(m, clk, 1)[0]
    assert out.warnings == []
    assert out.phase == Phase.GRACE and not out.lock
    assert m.remaining() == 0


def test_t004_grace_time_is_not_counted():
    """Today: while in GRACE the meter does not add time to `used`; it only waits for the grace period."""
    m, clk, _ = make(3)
    run(m, clk, 3)
    assert m.phase == Phase.GRACE and m.used == 3.0
    for out in run(m, clk, 10):
        assert out.phase == Phase.GRACE
        assert m.used == 3.0


def reach(meter, clk, phase, quota):
    """Drive a meter with `quota` seconds to GRACE or LOCKED by using the PC non-stop."""
    run(meter, clk, quota)
    if phase == Phase.LOCKED:
        run(meter, clk, 60)
    assert meter.phase == phase


@pytest.mark.parametrize("start", [Phase.GRACE, Phase.LOCKED])
@pytest.mark.parametrize("active", [True, False])
def test_t004_midnight_from_grace_and_locked(start, active):
    """Today: a new trusted day resets `used` (never `quota`), leaves GRACE/LOCKED, then processes the SAME tick.

    The quota is 660 s on purpose: after the reset `remaining()` stays above 600 s, so no warning mark fires and
    an active tick ends plainly in ACTIVE (a tiny quota would end in WARNING).
    """
    m, clk, tt = make(660)
    reach(m, clk, start, 660)
    tt.sync(tt.now() + timedelta(hours=24))  # trusted time crosses midnight
    clk.advance(1)
    out = m.tick(0 if active else 400, False)
    assert m.quota == 660
    if active:
        assert m.used == 1.0 and out.phase == Phase.ACTIVE and not out.lock
    else:
        assert m.used == 0.0 and out.phase == Phase.IDLE and not out.lock


def test_t004_add_minutes_in_warning_stays_warning():
    """Today: add_minutes while in WARNING raises the quota but keeps WARNING until the next counting tick."""
    m, clk, _ = make(11 * 60)
    run(m, clk, 60)
    assert m.phase == Phase.WARNING
    m.add_minutes(5)
    assert m.phase == Phase.WARNING and m.quota == 11 * 60 + 300


@pytest.mark.parametrize("start", [Phase.GRACE, Phase.LOCKED])
def test_t004_add_minutes_zero_leaves_grace_and_locked(start):
    """Today: even add_minutes(0) frees GRACE/LOCKED at once (checked BEFORE the next tick).

    Nothing was added, so the very next tick finds no time left and goes back to GRACE.
    """
    m, clk, _ = make(3)
    reach(m, clk, start, 3)
    m.add_minutes(0)
    assert m.phase == Phase.ACTIVE
    out = run(m, clk, 1)[0]
    assert out.phase == Phase.GRACE and out.warnings == []


def test_t004_mark_equal_to_remaining_stays_warned():
    """Today: after add_minutes a mark is re-armed only if w*60 < remaining(); a mark equal to it stays warned."""
    m, clk, _ = make(11 * 60)
    assert warnings_of(run(m, clk, 60)) == [10]
    assert m.remaining() == 600
    m.add_minutes(0)
    nxt = run(m, clk, 1)[0]
    assert nxt.warnings == [] and nxt.phase == Phase.ACTIVE


def test_t004_mark_in_the_future_is_rearmed():
    """Today: add_minutes(10) pushes the 10-minute mark into the future, so it fires again later."""
    m, clk, _ = make(11 * 60)
    assert warnings_of(run(m, clk, 60)) == [10]
    m.add_minutes(10)
    assert m.remaining() == 1200
    assert warnings_of(run(m, clk, 600)) == [10]  # until remaining is 600 again
    assert m.remaining() == 600


def test_t004_sleep_gap_credits_exactly_five_seconds():
    """Today: a long gap is clamped to 5 s but still credited on the first active tick after it."""
    m, clk, _ = make(3600)
    run(m, clk, 10)
    clk.advance(3000)  # the PC slept for 50 minutes
    m.tick(0, False)
    assert m.used == 15.0


def test_t004_grace_started_at_monotonic_zero_still_locks():
    """The ONE intentional difference from the legacy meter, pinned on purpose.

    The old code wrote `_grace_start or mono`, which treats a start of exactly 0.0 as "not set", so a grace period
    that began at monotonic 0.0 never ended and the PC never locked. The new GraceState stores its start time
    explicitly, so it locks after 60 s. Real clocks do not read 0.0 while the service runs, which is why the
    random equivalence test (clock starts at 1000.0) cannot see this case.
    """
    outcomes = {}
    for name, meter_cls in (("legacy", LegacyUsageMeter), ("new", UsageMeter)):
        clk = FakeClock()
        clk.m = -1.0  # the first tick below happens at monotonic 0.0
        meter = meter_cls(TrustedTime(clk), 1)
        clk.advance(1)  # monotonic 0.0: the quota is spent here and the grace period starts at 0.0
        assert meter.tick(0, False).phase == Phase.GRACE
        clk.advance(60)
        outcomes[name] = meter.tick(0, False)
    assert outcomes["legacy"].lock is False and outcomes["legacy"].phase == Phase.GRACE  # the old bug
    assert outcomes["new"].lock is True and outcomes["new"].phase == Phase.LOCKED  # fixed


def test_t004_grace_length_is_read_from_the_meter():
    """A subclass (or a later per-policy setting) may change `GRACE`; the state must follow the meter, not the class.

    The legacy meter read `self.GRACE`. A state that read `UsageMeter.GRACE` directly would ignore the override
    and lock after 60 s instead of 10 s.
    """

    class ShortGrace(UsageMeter):
        GRACE = 10

    class ShortLegacyGrace(LegacyUsageMeter):
        GRACE = 10

    for meter_cls in (ShortLegacyGrace, ShortGrace):
        clk = FakeClock()
        meter = meter_cls(TrustedTime(clk), 3)
        run(meter, clk, 3)
        assert meter.phase == Phase.GRACE
        out = run(meter, clk, 10)[-1]
        assert out.lock is True and out.phase == Phase.LOCKED, meter_cls.__name__


def test_t004_warning_marks_fire_on_exact_ticks():
    """Each mark fires on exactly one tick: the first with `remaining() <= w*60`, never one second early.

    Quota 602 s and 1 s ticks: after tick k, remaining is 602 - k. So the 10-minute mark fires on tick 2
    (remaining 600), the 5-minute mark on tick 302 (remaining 300) and the 1-minute mark on tick 542
    (remaining 60). The last tick (602) lands on 0 and goes to GRACE without a warning.
    """
    m, clk, _ = make(602)
    outs = run(m, clk, 602)
    fired = {k: o.warnings for k, o in enumerate(outs, start=1) if o.warnings}
    assert fired == {2: [10], 302: [5], 542: [1]}
    assert outs[-1].phase == Phase.GRACE and outs[-1].warnings == []


def test_t004_midnight_re_arms_the_warning_marks():
    """A new trusted day clears the warned marks, so the same marks warn again on day two.

    Quota 61 s: after one second 60 s remain and all three marks fire together. Across midnight `used` restarts
    at 0, the first tick of day two uses one second again, and the three marks must fire again.
    """
    m, clk, tt = make(61)
    first = run(m, clk, 1)[0]
    assert first.warnings == [10, 5, 1] and first.phase == Phase.WARNING
    tt.sync(tt.now() + timedelta(hours=24))
    clk.advance(1)
    second = m.tick(0, False)
    assert second.warnings == [10, 5, 1] and second.phase == Phase.WARNING
    assert m.used == 1.0 and m.quota == 61


def test_restore_exhausted_progress_locks_without_grace() -> None:
    meter, clock, _ = make(60)
    meter.restore_progress(60.0, (10, 5, 1))
    assert meter.phase is Phase.LOCKED
    assert meter.used == 60
    output = run(meter, clock, 1)[0]
    assert output.lock and output.phase is Phase.LOCKED and output.warnings == []


def test_restore_replaces_warning_marks_and_returns_to_idle() -> None:
    meter, clock, _ = make(660)
    assert warnings_of(run(meter, clock, 60)) == [10]
    meter.restore_progress(400.0, iter((5, 123)))
    assert meter.phase is Phase.IDLE
    assert meter.remaining() == 260
    assert warnings_of(run(meter, clock, 1)) == [10]
