"""Tests for the hourly usage buckets that become `app_stop` events (T-103, Stage 1).

Owner: SV-Client · Task: T-103
"""

from __future__ import annotations

from collections import defaultdict
from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from ogk_core.domain.usage_buckets import (
    MAX_SUBJECTS,
    SUBJECT_OTHER,
    BucketContext,
    ClosedBucket,
    UsageBuckets,
    bucket_bounds,
)

HCM = "Asia/Ho_Chi_Minh"
CTX = BucketContext(child_id="child-1", policy_id="policy-1", zone=HCM)


def utc(text: str) -> datetime:
    return datetime.fromisoformat(text).replace(tzinfo=UTC)


def run_ticks(
    buckets: UsageBuckets, start: datetime, seconds: int, subject: str = "a.exe", ctx: BucketContext = CTX
) -> list[ClosedBucket]:
    """Charge one 1-second tick per second, like the meter does, and return what closed on the way."""
    closed: list[ClosedBucket] = []
    for i in range(1, seconds + 1):
        closed += buckets.charge(ctx, subject, 1.0, start + timedelta(seconds=i))
    return closed


def by_start(rows: list[ClosedBucket]) -> dict[datetime, int]:
    totals: dict[datetime, int] = defaultdict(int)
    for row in rows:
        totals[row.start] += row.seconds
    return dict(totals)


# --- bucket identity ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("zone", "moment", "start", "end"),
    [
        (HCM, "2026-12-20T09:30:00", "2026-12-20T09:00:00", "2026-12-20T10:00:00"),
        # Kathmandu is UTC+5:45: local midnight is 18:15 UTC, so a UTC hour is cut in two.
        ("Asia/Kathmandu", "2026-12-20T18:10:00", "2026-12-20T18:00:00", "2026-12-20T18:15:00"),
        ("Asia/Kathmandu", "2026-12-20T18:20:00", "2026-12-20T18:15:00", "2026-12-20T19:00:00"),
        # Kolkata is UTC+5:30: local midnight is 18:30 UTC.
        ("Asia/Kolkata", "2026-12-20T18:40:00", "2026-12-20T18:30:00", "2026-12-20T19:00:00"),
        # Los Angeles falls back on 2026-11-01: the two local 01:00 hours are different UTC hours.
        ("America/Los_Angeles", "2026-11-01T08:30:00", "2026-11-01T08:00:00", "2026-11-01T09:00:00"),
        ("America/Los_Angeles", "2026-11-01T09:30:00", "2026-11-01T09:00:00", "2026-11-01T10:00:00"),
        # Local midnight (07:00 UTC in PDT) is a bucket start, and the day before ends exactly there.
        ("America/Los_Angeles", "2026-11-01T06:59:59", "2026-11-01T06:00:00", "2026-11-01T07:00:00"),
    ],
)
def test_f3_1_bucket_identity(zone: str, moment: str, start: str, end: str) -> None:
    assert bucket_bounds(utc(moment), ZoneInfo(zone)) == (utc(start), utc(end))


# --- placing a delta on the clock ----------------------------------------------------------------------


def test_f3_1_app_stop_delta_split_at_boundary() -> None:
    """A 5 s tick ending at 00:00:02 local puts 3 s on the old day and 2 s on the new day."""
    buckets = UsageBuckets()
    buckets.charge(CTX, "a.exe", 1.0, utc("2026-12-19T16:59:57"))  # local 23:59:57, sets the previous instant
    closed = buckets.charge(CTX, "a.exe", 5.0, utc("2026-12-19T17:00:02"))  # interval 16:59:57 to 17:00:02
    closed += buckets.flush_all()
    assert by_start(closed) == {utc("2026-12-19T16:00:00"): 4, utc("2026-12-19T17:00:00"): 2}


def test_f3_1_idle_tick_sets_baseline_before_midnight() -> None:
    buckets = UsageBuckets()
    assert buckets.charge(CTX, "a.exe", 0, utc("2026-12-19T16:59:57")) == []
    closed = buckets.charge(CTX, "a.exe", 5, utc("2026-12-19T17:00:02"))
    closed += buckets.flush_all()
    assert by_start(closed) == {utc("2026-12-19T16:00:00"): 3, utc("2026-12-19T17:00:00"): 2}


def test_f1_5_idle_step_back_discards_open_buckets_and_carry() -> None:
    buckets = UsageBuckets()
    buckets.charge(CTX, "a.exe", 0.7, utc("2026-12-19T11:59:59"))
    assert buckets.close_due(utc("2026-12-19T12:00:00")) == []
    assert buckets.charge(CTX, "a.exe", 60, utc("2026-12-19T12:00:00")) == []
    assert buckets.charge(CTX, "a.exe", 0, utc("2026-12-19T10:00:00")) == []
    assert buckets.flush_all() == []
    # A new fraction would make a whole second if the pre-correction remainder survived.
    buckets.charge(CTX, "a.exe", 0.4, utc("2026-12-19T10:00:01"))
    assert buckets.flush_all() == []


def test_f3_1_single_charge_is_capped_at_one_hour() -> None:
    buckets = UsageBuckets()
    buckets.charge(CTX, "a.exe", 1, utc("2026-12-19T09:29:59"))
    closed = buckets.charge(CTX, "b.exe", 7200, utc("2026-12-19T11:30:00"))
    closed += buckets.flush_all()
    # A long interval could otherwise fill several buckets even though each row is capped.
    assert by_start([row for row in closed if row.subject == "b.exe"]) == {
        utc("2026-12-19T10:00:00"): 1800,
        utc("2026-12-19T11:00:00"): 1800,
    }


def test_f3_1_reanchored_charge_cannot_exceed_a_short_bucket() -> None:
    context = BucketContext("child-1", "policy-1", "Asia/Kathmandu")
    buckets = UsageBuckets()
    # The first charge is placed in one bucket, and this bucket ends at local midnight after 15 minutes.
    buckets.charge(context, "a.exe", 1200, utc("2026-12-19T18:10:00"))
    assert by_start(buckets.flush_all()) == {utc("2026-12-19T18:00:00"): 900}


def test_f1_5_bucket_reanchors_on_clock_jump() -> None:
    """A gap smaller than the delta puts the whole delta on the bucket of `now`; nothing is invented."""
    buckets = UsageBuckets()
    buckets.charge(CTX, "a.exe", 1.0, utc("2026-12-19T09:59:58"))
    closed = buckets.charge(CTX, "a.exe", 5.0, utc("2026-12-19T10:00:00"))  # gap is 2 s, delta is 5 s
    closed += buckets.flush_all()
    assert by_start(closed) == {utc("2026-12-19T09:00:00"): 1, utc("2026-12-19T10:00:00"): 5}


def test_f1_5_step_back_discards_open_buckets() -> None:
    """Trusted time moving backwards (first server sync) must not emit a bucket with a future `ts`."""
    buckets = UsageBuckets()
    run_ticks(buckets, utc("2026-12-19T12:00:00"), 30)
    closed = buckets.charge(CTX, "a.exe", 1.0, utc("2026-12-19T10:00:00"))  # two hours earlier
    assert closed == []
    closed = buckets.flush_all()
    assert by_start(closed) == {utc("2026-12-19T10:00:00"): 1}


# --- one row per exe per bucket ------------------------------------------------------------------------


def test_f3_1_app_stop_one_event_per_exe_per_bucket() -> None:
    buckets = UsageBuckets()
    start = utc("2026-12-19T02:00:00")  # 09:00 local
    closed = run_ticks(buckets, start, 2400, "minecraft.exe")
    closed += run_ticks(buckets, start + timedelta(seconds=2400), 900, "chrome.exe")
    closed += buckets.close_due(utc("2026-12-19T03:00:01"))
    rows = {(row.subject, row.start): row.seconds for row in closed}
    assert rows == {("minecraft.exe", start): 2400, ("chrome.exe", start): 900}
    assert {row.context for row in closed} == {CTX}


def test_f3_1_zero_second_bucket_writes_nothing() -> None:
    buckets = UsageBuckets()
    buckets.charge(CTX, "a.exe", 0.4, utc("2026-12-19T09:00:10"))
    assert buckets.close_due(utc("2026-12-19T10:00:01")) == []  # 0.4 s is under a whole second


def test_f3_1_remainder_is_carried_to_the_next_bucket() -> None:
    buckets = UsageBuckets()
    buckets.charge(CTX, "a.exe", 0.7, utc("2026-12-19T09:30:00"))
    closed = buckets.close_due(utc("2026-12-19T10:00:00"))
    assert closed == []  # 0.7 s, carried
    buckets.charge(CTX, "a.exe", 0.7, utc("2026-12-19T10:30:00"))
    closed = buckets.close_due(utc("2026-12-19T11:00:00"))
    assert [(row.start, row.seconds) for row in closed] == [(utc("2026-12-19T10:00:00"), 1)]  # 0.7 + 0.7 = 1.4


# --- local midnight -------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("zone", "start_utc", "expected_rows"),
    [
        (HCM, "2026-12-19T16:40:00", 2),  # 23:40 to 00:20 local: 17:00Z is both an hour and a midnight
        ("Asia/Kathmandu", "2026-12-19T17:55:00", 3),  # 23:40 to 00:20 local spans 17:00Z, 18:00Z, 18:15Z
        ("America/Los_Angeles", "2026-12-20T07:40:00", 2),
    ],
)
def test_f3_1_bucket_never_crosses_local_midnight(zone: str, start_utc: str, expected_rows: int) -> None:
    ctx = BucketContext("child-1", "policy-1", zone)
    buckets = UsageBuckets()
    start = utc(start_utc)
    closed = run_ticks(buckets, start, 2400, ctx=ctx)
    closed += buckets.flush_all()
    tz = ZoneInfo(zone)
    assert sum(row.seconds for row in closed) == 2400
    assert len(closed) == expected_rows
    for row in closed:
        first = row.start.astimezone(tz).date()
        last = (row.start + timedelta(seconds=row.seconds - 1)).astimezone(tz).date()
        assert first == last, row


# --- cap, context, discard --------------------------------------------------------------------------------


def test_f3_1_app_stop_cardinality_cap() -> None:
    buckets = UsageBuckets()
    now = utc("2026-12-19T09:00:00")
    closed: list[ClosedBucket] = []
    for i in range(10_000):
        now += timedelta(seconds=1)
        closed += buckets.charge(CTX, f"p{i}.exe", 1.0, now)
    # Fold happens on the way in, so memory stays bounded; closing yields at most 29 + other.
    closed += buckets.close_due(utc("2026-12-19T11:00:00"))
    first_hour = [row for row in closed if row.start == utc("2026-12-19T09:00:00")]
    assert len(first_hour) <= MAX_SUBJECTS + 1
    assert any(row.subject == SUBJECT_OTHER for row in first_hour)


def test_f3_1_first_subjects_keep_their_own_row_and_late_ones_fold() -> None:
    buckets = UsageBuckets()
    now = utc("2026-12-19T09:00:00")
    for i in range(MAX_SUBJECTS):
        now += timedelta(seconds=1)
        buckets.charge(CTX, f"early{i}.exe", 1.0, now)
    for _ in range(600):
        now += timedelta(seconds=1)
        buckets.charge(CTX, "late.exe", 1.0, now)  # large, but it arrived after the cap
    rows = {row.subject: row.seconds for row in buckets.flush_all()}
    assert "late.exe" not in rows
    assert rows[SUBJECT_OTHER] == 600
    assert len(rows) == MAX_SUBJECTS + 1


def test_f3_1_context_frozen_at_charge_time() -> None:
    """A policy change flushes the old context's seconds under the old policy id."""
    other = BucketContext("child-1", "policy-2", HCM)
    buckets = UsageBuckets()
    run_ticks(buckets, utc("2026-12-19T09:00:00"), 600)
    flushed = buckets.charge(other, "a.exe", 1.0, utc("2026-12-19T09:10:01"))
    assert [(row.context.policy_id, row.seconds) for row in flushed] == [("policy-1", 600)]
    rest = buckets.flush_all()
    assert [(row.context.policy_id, row.seconds) for row in rest] == [("policy-2", 1)]


def test_f3_1_subjects_are_case_folded() -> None:
    buckets = UsageBuckets()
    buckets.charge(CTX, "Chrome.exe", 2.0, utc("2026-12-19T09:00:02"))
    buckets.charge(CTX, "chrome.exe", 3.0, utc("2026-12-19T09:00:05"))
    assert [(row.subject, row.seconds) for row in buckets.flush_all()] == [("chrome.exe", 5)]


def test_nt2_discard_drops_open_buckets_and_carry() -> None:
    buckets = UsageBuckets()
    run_ticks(buckets, utc("2026-12-19T09:00:00"), 120)
    buckets.discard()
    assert buckets.flush_all() == []


def test_nt2_discard_by_child_keeps_the_other_child() -> None:
    other = BucketContext("child-2", "policy-9", HCM)
    buckets = UsageBuckets()
    buckets.charge(CTX, "a.exe", 1, utc("2026-12-19T09:00:01"))
    # Charging a new context flushes the old one, so only child-2 can still have open buckets.
    closed = buckets.charge(other, "b.exe", 3, utc("2026-12-19T09:00:04"))
    assert [(row.context.child_id, row.seconds) for row in closed] == [("child-1", 1)]
    buckets.discard("child-1")
    assert buckets.flush_all() == [ClosedBucket(other, "b.exe", utc("2026-12-19T09:00:00"), 3)]

    buckets.charge(other, "b.exe", 3, utc("2026-12-19T09:00:07"))
    buckets.discard("child-2")
    assert buckets.flush_all() == []


# --- property: conservation and day containment ------------------------------------------------------------


@settings(max_examples=60, deadline=None)
@given(
    st.lists(
        st.tuples(
            st.floats(min_value=0.05, max_value=5.0),  # delta
            st.integers(min_value=0, max_value=3),  # which program
            st.floats(min_value=0.0, max_value=4000.0),  # gap added before the tick
        ),
        min_size=1,
        max_size=200,
    ),
    st.sampled_from([HCM, "Asia/Kathmandu", "Asia/Kolkata", "America/Los_Angeles"]),
)
def test_f3_1_sum_of_rows_equals_credited_seconds(ticks: list[tuple[float, int, float]], zone: str) -> None:
    ctx = BucketContext("child-1", "policy-1", zone)
    tz = ZoneInfo(zone)
    buckets = UsageBuckets()
    now = utc("2026-12-19T16:50:00")
    closed: list[ClosedBucket] = []
    credited = 0.0
    for delta, program, gap in ticks:
        now += timedelta(seconds=gap + delta)  # the gap is at least the delta, so time never steps back
        closed += buckets.charge(ctx, f"p{program}.exe", delta, now)
        credited += delta
    closed += buckets.flush_all()
    emitted = sum(row.seconds for row in closed)
    assert emitted <= credited + 1e-6
    assert credited - emitted < 4 + 1e-6  # at most the fractional remainder of each of the 4 programs is held back
    for row in closed:
        assert row.seconds > 0
        end = row.start + timedelta(seconds=row.seconds)
        assert row.start.astimezone(tz).date() == (end - timedelta(microseconds=1)).astimezone(tz).date()
