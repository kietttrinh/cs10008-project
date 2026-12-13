"""Owner: SV-Client — F1.1–F1.5, F1.2."""

from datetime import timedelta

from ogk_agent.platform.fake.clock import FakeClock
from ogk_core.domain.clock import TrustedTime
from ogk_core.domain.schedule import Schedule
from ogk_core.domain.screen_time import Phase, UsageMeter
from ogk_core.protocol.canonical import jcs


def run(meter, clk, secs, idle=0, locked=False):
    outs = []
    for _ in range(secs):
        clk.advance(1)
        outs.append(meter.tick(idle, locked))
    return outs


def test_jcs_stable():
    assert jcs({"b": 1, "a": [1, "x"]}) == jcs({"a": [1, "x"], "b": 1}) == b'{"a":[1,"x"],"b":1}'


def test_schedule_roundtrip():
    s = Schedule(b"\x00" * 42).with_slot(1, 19, True)  # Tuesday 9:30-10:00
    assert s.is_open(1, 19) and not s.is_open(1, 18)
    assert Schedule.from_b64(s.to_b64()).is_open(1, 19)
    assert len(s.to_b64()) == 56


def test_f1_1_quota_3_minutes_locks_after_grace():
    clk = FakeClock()
    m = UsageMeter(TrustedTime(clk), 180)
    outs = run(m, clk, 180)
    assert outs[-1].phase == Phase.GRACE and not outs[-1].lock
    outs = run(m, clk, 60)
    assert outs[-1].lock and m.phase == Phase.LOCKED


def test_f1_4_warnings():
    clk = FakeClock()
    m = UsageMeter(TrustedTime(clk), 11 * 60)
    ws = [w for o in run(m, clk, 11 * 60) for w in o.warnings]
    assert ws == [10, 5, 1]


def test_f1_3_idle_not_counted():
    clk = FakeClock()
    m = UsageMeter(TrustedTime(clk), 3600)
    run(m, clk, 600, idle=400)
    assert m.used == 0
    run(m, clk, 600, locked=True)
    assert m.used == 0
    run(m, clk, 600)
    assert abs(m.used - 600) <= 1


def test_f1_5_clock_rollback_does_not_reset_quota():
    clk = FakeClock()
    tt = TrustedTime(clk)
    m = UsageMeter(tt, 180)
    run(m, clk, 100)
    clk.w -= timedelta(hours=3)  # the child turns the clock back 3 hours
    run(m, clk, 10)
    assert tt.tampered() and m.used >= 110
    clk.w += timedelta(days=1)  # or forward 1 day to "reset" the quota
    run(m, clk, 10)
    assert m.used >= 120  # no reset because the day follows trusted time


def test_sleep_gap_not_counted():
    clk = FakeClock()
    m = UsageMeter(TrustedTime(clk), 3600)
    run(m, clk, 10)
    clk.advance(3000)  # PC asleep for 50 minutes
    m.tick(0, False)
    assert m.used < 20


def test_add_minutes_unlocks():
    clk = FakeClock()
    m = UsageMeter(TrustedTime(clk), 60)
    run(m, clk, 130)
    assert m.phase == Phase.LOCKED
    m.add_minutes(15)
    run(m, clk, 5)
    assert m.phase in (Phase.ACTIVE, Phase.WARNING)


def test_f4_2_trusted_time_has_server_time_after_sync() -> None:
    clk = FakeClock()
    tt = TrustedTime(clk)
    assert not tt.has_server_time()
    tt.raise_floor(clk.wall() + timedelta(minutes=1))
    assert not tt.has_server_time()  # a saved floor is not a live server sync
    assert tt.sync(clk.wall())
    assert tt.has_server_time()
    assert not tt.sync(clk.wall() - timedelta(seconds=10))
    assert tt.has_server_time()
