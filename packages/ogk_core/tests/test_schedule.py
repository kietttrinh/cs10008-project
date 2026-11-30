"""Property and example tests for Schedule (F1.2).

Owner: SV-Client · Task: T-003
"""

from __future__ import annotations

import array
import base64
import itertools
from datetime import datetime, timedelta, timezone
from unittest import mock

import pytest
from hypothesis import given
from hypothesis import strategies as st
from ogk_core.domain.schedule import Schedule, snap_range

BITS = st.binary(min_size=42, max_size=42)
WEEKDAY = st.integers(min_value=0, max_value=6)
SLOT = st.integers(min_value=0, max_value=47)
VALID_B64 = base64.b64encode(b"\xa5" * 42).decode()


@given(BITS, WEEKDAY, SLOT, st.booleans())
def test_schedule_f1_2_with_slot_sets_only_that_cell(bits: bytes, weekday: int, slot: int, open_: bool) -> None:
    before = Schedule(bits)
    after = before.with_slot(weekday, slot, open_)
    assert after.is_open(weekday, slot) is open_
    for d in range(7):
        for s in range(48):
            if (d, s) != (weekday, slot):
                assert after.is_open(d, s) == before.is_open(d, s)


@given(BITS)
def test_schedule_f1_2_b64_roundtrip_equal(bits: bytes) -> None:
    s = Schedule(bits)
    text = s.to_b64()
    assert len(text) == 56
    back = Schedule.from_b64(text)
    assert back == s
    assert hash(back) == hash(s)


@given(st.binary(max_size=100).filter(lambda b: len(b) != 42))
def test_schedule_f1_2_rejects_wrong_length(bits: bytes) -> None:
    with pytest.raises(ValueError):
        Schedule(bits)


@given(
    st.one_of(st.integers(max_value=-1), st.integers(min_value=7)),
    st.one_of(st.integers(max_value=-1), st.integers(min_value=48)),
    WEEKDAY,
    SLOT,
)
def test_schedule_f1_2_rejects_out_of_range(bad_weekday: int, bad_slot: int, weekday: int, slot: int) -> None:
    s = Schedule()
    for d, sl in ((bad_weekday, slot), (weekday, bad_slot), (bad_weekday, bad_slot)):
        with pytest.raises(ValueError):
            s.is_open(d, sl)
        with pytest.raises(ValueError):
            s.with_slot(d, sl, True)


def test_schedule_f1_2_from_b64_rejects_non_strict_base64() -> None:
    assert Schedule.from_b64(VALID_B64).to_b64() == VALID_B64
    bad = [
        VALID_B64[:10] + " " + VALID_B64[10:],  # space inserted
        VALID_B64[:10] + "\n" + VALID_B64[10:],  # newline inserted
        VALID_B64[:10] + "!" + VALID_B64[11:],  # character outside the alphabet
        base64.b64encode(b"\x00" * 41).decode(),  # valid base64, wrong decoded length
        base64.b64encode(b"\x00" * 43).decode(),
    ]
    for text in bad:
        with pytest.raises(ValueError):
            Schedule.from_b64(text)


def test_schedule_f1_2_from_b64_rejects_non_canonical_and_non_str() -> None:
    """Extra padding and non-str input are rejected on every Python 3.12.x.

    CPython up to 3.12.3 decodes ``VALID + "="`` even with ``validate=True``, so the
    canonical form is enforced by re-encoding (42 bytes <-> exactly 56 characters).
    """
    bad_text = [VALID_B64 + "=", VALID_B64 + "==", VALID_B64[:-1], "", "đ" * 56]
    for text in bad_text:
        with pytest.raises(ValueError):
            Schedule.from_b64(text)
    for not_a_str in (None, VALID_B64.encode(), bytearray(VALID_B64.encode()), 56):
        with pytest.raises(ValueError):
            Schedule.from_b64(not_a_str)  # type: ignore[arg-type]


def test_schedule_f1_2_from_b64_checks_length_before_decoding() -> None:
    """A huge or oversized string is refused without allocating a decoded copy (availability)."""
    with mock.patch("ogk_core.domain.schedule.base64.b64decode", side_effect=AssertionError("decoded")):
        for text in ("A" * 57, "A" * 55, "A" * 10_000_000):
            with pytest.raises(ValueError):
                Schedule.from_b64(text)


class _LyingBytes(bytes):
    def __len__(self) -> int:
        return 42


def test_schedule_f1_2_constructor_keeps_the_42_byte_invariant() -> None:
    """The length is checked on the stored copy, never on the argument."""
    wide = memoryview(array.array("I", [0xFFFFFFFF] * 42))  # 42 items but 168 bytes
    for bad in (wide, _LyingBytes(), 42, "x" * 42, None):
        with pytest.raises(ValueError):
            Schedule(bad)  # type: ignore[arg-type]
    source = bytearray(b"\xff" * 42)
    s = Schedule(source)
    source[0] = 0  # a later change of the caller's buffer must not leak in
    assert s.is_open(0, 0) and len(s.to_b64()) == 56


def test_schedule_f1_2_rejects_non_bool_open_flag() -> None:
    """A truthy string such as "false" must never open time (fail closed)."""
    for bad in ("false", "0", "", 1, 0, None):
        with pytest.raises(ValueError):
            Schedule.all_closed().with_slot(0, 0, bad)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            Schedule.all_closed().with_range(0, 0, 60, bad)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            snap_range(0, 60, open_=bad)  # type: ignore[arg-type]


def test_schedule_f1_2_rejects_non_int_weekday_slot_and_minutes() -> None:
    """One failure type (ValueError) for floats, bool, None and str, so callers need one except."""
    s = Schedule.all_closed()
    for bad in (1.5, 30.0, True, None, "1"):
        with pytest.raises(ValueError):
            s.is_open(bad, 0)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            s.is_open(0, bad)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            s.with_slot(bad, 0, True)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            s.open_ranges(bad)  # type: ignore[arg-type]
        for open_ in (True, False):
            with pytest.raises(ValueError):
                snap_range(bad, 120, open_=open_)  # type: ignore[arg-type]
            with pytest.raises(ValueError):
                snap_range(0, bad, open_=open_)  # type: ignore[arg-type]
            with pytest.raises(ValueError):
                s.with_range(0, bad, 120, open_)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            s.copy_day(bad, [1])  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            s.copy_day(0, [bad])  # type: ignore[arg-type]


def _guarded(items: object, limit: int = 8) -> object:
    """Yield from ``items`` but fail the test promptly if more than ``limit`` items are pulled."""
    for n, item in enumerate(items, start=1):  # type: ignore[call-overload]
        if n > limit:
            raise AssertionError("copy_day pulled more items than its bound allows")
        yield item


def test_schedule_f1_2_copy_day_bounds_the_number_of_targets() -> None:
    """At most 7 entries are accepted (duplicates count); an 8th is read only to detect the excess."""
    s = Schedule.all_open()
    assert s.copy_day(0, [0, 0, 1, 1, 2, 2, 3]) == s  # 7 entries, duplicates allowed
    for too_many in (itertools.repeat(0), itertools.count(), range(8), [0] * 8):
        with pytest.raises(ValueError):
            s.copy_day(0, _guarded(too_many))  # type: ignore[arg-type]


def test_schedule_f1_2_copy_day_validates_each_target_before_deduplicating() -> None:
    """``True`` and ``1.0`` hash like ``1``: a set must not hide them (order must not matter)."""
    s = Schedule.all_open()
    for bad in ([1, True], [True, 1], [1.0, 1], [[]], [None], ["1"]):
        with pytest.raises(ValueError):
            s.copy_day(0, bad)  # type: ignore[arg-type]
    for not_iterable in (None, 1, 1.5):
        with pytest.raises(ValueError):
            s.copy_day(0, not_iterable)  # type: ignore[arg-type]


def test_schedule_f1_2_wire_format_is_msb_first() -> None:
    """Pin the bit order: a consistent but reversed order would still pass every round-trip test."""
    s = Schedule(b"\x80" + b"\x00" * 41)  # the very first bit set
    assert [(d, c) for d in range(7) for c in range(48) if s.is_open(d, c)] == [(0, 0)]
    assert Schedule.all_closed().with_slot(0, 0, True) == s
    tuesday_0930 = bytearray(42)  # index 1*48 + 19 = 67 -> byte 8, bit mask 0x10
    tuesday_0930[8] = 0x10
    assert Schedule.all_closed().with_slot(1, 19, True) == Schedule(bytes(tuesday_0930))
    assert Schedule.all_closed().with_slot(6, 47, True) == Schedule(b"\x00" * 41 + b"\x01")  # the last bit


def test_schedule_f1_2_decodes_the_shared_ui_fixture() -> None:
    """Same value as ``weekday_b64`` in the Server/UI ``schedule.json`` fixture (PR #11): 06:00-22:00 open daily."""
    s = Schedule.from_b64("AA/////w" * 7)
    assert s == Schedule.night_lock()
    assert all(s.open_ranges(d) == [(360, 1320)] for d in range(7))


class _SneakyBytes(bytes):
    def __bytes__(self) -> bytes:
        return _LyingBytes()


class _LyingInt(int):
    def __neg__(self) -> int:
        return 0


class _FakeBool:
    @property
    def __class__(self) -> type:  # type: ignore[override]
        return bool


class _LongStr(str):
    def __len__(self) -> int:
        return 56


def test_schedule_f1_2_buffers_are_snapshotted_by_content_not_by_claims() -> None:
    """Any real byte buffer of 42 bytes works; objects that lie about their length or bytes do not."""
    assert Schedule(array.array("B", [0] * 42)) == Schedule.all_closed()
    assert Schedule(memoryview(bytes(42))) == Schedule.all_closed()
    with pytest.raises(ValueError):
        Schedule(_SneakyBytes())


def test_schedule_f1_2_validated_values_are_plain_builtins() -> None:
    """The checked value is the one used, so an int subclass cannot change the arithmetic."""
    assert snap_range(_LyingInt(31), 90, open_=True) == (60, 90)
    assert Schedule.all_closed().with_range(0, _LyingInt(31), 90, True).open_ranges(0) == [(60, 90)]
    with pytest.raises(ValueError):
        Schedule.all_closed().with_slot(0, 0, _FakeBool())  # type: ignore[arg-type]


def test_schedule_f1_2_from_b64_accepts_only_an_exact_str() -> None:
    """A str subclass cannot lie about its length to get past the pre-decode size guard."""
    with mock.patch("ogk_core.domain.schedule.base64.b64decode", side_effect=AssertionError("decoded")):
        with pytest.raises(ValueError):
            Schedule.from_b64(_LongStr("A" * 60))


def test_schedule_f1_2_from_b64_rejects_text_the_decoder_does_not_reproduce() -> None:
    """Defence in depth: even if a lax decoder returned other bytes, the text must re-encode identically."""
    other_text = base64.b64encode(b"\x5a" * 42).decode()
    with mock.patch("ogk_core.domain.schedule.base64.b64decode", return_value=b"\xa5" * 42):
        with pytest.raises(ValueError):
            Schedule.from_b64(other_text)


def test_schedule_f1_2_time_arguments_must_be_datetime() -> None:
    s = Schedule()
    for bad in (None, "2026-11-28T12:00", datetime(2026, 11, 28).date(), 1_700_000_000):
        with pytest.raises(ValueError):
            s.is_open_at(bad)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            s.next_change(bad)  # type: ignore[arg-type]


def test_schedule_f1_2_slot_boundaries_are_half_open() -> None:
    s = Schedule(b"\x00" * 42).with_slot(0, 3, True)  # Monday 01:30-02:00 only
    monday = (2026, 11, 23)
    assert not s.is_open_at(datetime(*monday, 1, 29, 59))
    assert s.is_open_at(datetime(*monday, 1, 30, 0))
    assert s.is_open_at(datetime(*monday, 1, 45, 0))
    assert s.is_open_at(datetime(*monday, 1, 57, 0))
    assert s.is_open_at(datetime(*monday, 1, 59, 59))
    assert not s.is_open_at(datetime(*monday, 2, 0, 0))


# --- next_change (T-003 step 2) ---------------------------------------------

UTC7 = timezone(timedelta(hours=7))
ALL_OPEN = b"\xff" * 42
ALL_CLOSED = b"\x00" * 42

DENSE = st.binary(min_size=42, max_size=42).map(Schedule)


@st.composite
def _sparse(draw: st.DrawFn) -> Schedule:
    """All-open or all-closed base with 0..3 flipped cells (reaches None and long horizons)."""
    sched = Schedule(draw(st.sampled_from([ALL_OPEN, ALL_CLOSED])))
    for weekday, slot, open_ in draw(st.lists(st.tuples(WEEKDAY, SLOT, st.booleans()), max_size=3)):
        sched = sched.with_slot(weekday, slot, open_)
    return sched


SCHEDULES = st.one_of(DENSE, _sparse())
NOWS = st.datetimes(
    min_value=datetime(2000, 1, 1),
    max_value=datetime(2100, 1, 1),
    timezones=st.one_of(st.none(), st.just(UTC7)),
)


def _floor_slot(t: datetime) -> datetime:
    return t.replace(minute=t.minute // 30 * 30, second=0, microsecond=0)


def _oracle(sched: Schedule, now: datetime) -> datetime | None:
    """Brute force: step slot starts upward from floor(now) + 30 min, at most 336 steps."""
    state = sched.is_open_at(now)
    start = _floor_slot(now)
    for _ in range(336):
        start += timedelta(minutes=30)
        if sched.is_open_at(start) != state:
            return start
    return None


@given(SCHEDULES, NOWS)
def test_schedule_f1_2_next_change_none_iff_uniform(sched: Schedule, now: datetime) -> None:
    cells = {sched.is_open(d, s) for d in range(7) for s in range(48)}
    assert (sched.next_change(now) is None) == (len(cells) == 1)


@given(SCHEDULES, NOWS)
def test_schedule_f1_2_next_change_invariants(sched: Schedule, now: datetime) -> None:
    result = sched.next_change(now)
    assert result == _oracle(sched, now)
    if result is None:
        return
    assert result > now
    assert result - now <= timedelta(days=7)
    assert result.minute in (0, 30)
    assert result.second == 0 and result.microsecond == 0
    assert result.tzinfo is now.tzinfo
    assert sched.is_open_at(result) != sched.is_open_at(now)
    probe = _floor_slot(now) + timedelta(minutes=30)
    while probe < result:
        assert sched.is_open_at(probe) == sched.is_open_at(now)
        probe += timedelta(minutes=30)


def test_schedule_f1_2_next_change_all_open_and_all_closed() -> None:
    samples = [
        datetime(2026, 11, 23, 0, 0),
        datetime(2026, 11, 28, 13, 37, 12),
        datetime(2026, 11, 29, 23, 59, 59, 999999),
        datetime(2026, 11, 30, 8, 5, tzinfo=UTC7),
    ]
    for bits in (ALL_OPEN, ALL_CLOSED):
        for now in samples:
            assert Schedule(bits).next_change(now) is None


def test_schedule_f1_2_next_change_wraps_sunday_to_monday() -> None:
    only_monday_open = Schedule(ALL_CLOSED).with_slot(0, 0, True)  # Monday 00:00-00:30
    assert only_monday_open.next_change(datetime(2026, 11, 29, 23, 45)) == datetime(2026, 11, 30, 0, 0)

    sunday_last_closed = Schedule(ALL_OPEN).with_slot(6, 47, False)  # Sunday 23:30-24:00
    assert sunday_last_closed.next_change(datetime(2026, 11, 29, 23, 10)) == datetime(2026, 11, 29, 23, 30)
    assert sunday_last_closed.next_change(datetime(2026, 11, 29, 23, 45)) == datetime(2026, 11, 30, 0, 0)


def test_schedule_f1_2_next_change_long_horizon() -> None:
    sunday_noon_open = Schedule(ALL_CLOSED).with_slot(6, 24, True)  # Sunday 12:00-12:30
    assert sunday_noon_open.next_change(datetime(2026, 11, 23, 0, 10)) == datetime(2026, 11, 29, 12, 0)
    assert sunday_noon_open.next_change(datetime(2026, 11, 29, 12, 10)) == datetime(2026, 11, 29, 12, 30)


def test_schedule_f1_2_next_change_single_cell_at_every_distance() -> None:
    """A lone differing cell is found at the extreme distances (1 and 335) for all 336 cells,
    and at every distance 1..335 for a few representative cells (a scan one step short must fail)."""
    monday = datetime(2026, 11, 23)  # a Monday: cell j starts at monday + 30*j minutes
    for c in range(336):
        sched = Schedule(ALL_CLOSED).with_slot(c // 48, c % 48, True)
        distances = range(1, 336) if c in (0, 47, 167, 335) else (1, 335)
        for distance in distances:
            j = (c - distance) % 336
            now = monday + timedelta(minutes=30 * j + 10)
            assert sched.next_change(now) == monday + timedelta(minutes=30 * j + 30 * distance)


def test_schedule_f1_2_next_change_keeps_tzinfo() -> None:
    sched = Schedule(ALL_OPEN).with_slot(0, 44, False)  # Monday 22:00-22:30 closed
    result = sched.next_change(datetime(2026, 11, 23, 21, 45, 10, tzinfo=UTC7))
    assert result == datetime(2026, 11, 23, 22, 0, tzinfo=UTC7)
    assert result is not None
    assert result.tzinfo is UTC7
    assert result.utcoffset() == timedelta(hours=7)
    assert (result.hour, result.minute) == (22, 0)


# --- snap_range and with_range (T-003 step 3) -------------------------------


@st.composite
def _ranges(draw: st.DrawFn) -> tuple[int, int]:
    """A valid typed range: 0 <= start < end <= 1440."""
    start = draw(st.integers(min_value=0, max_value=1439))
    end = draw(st.integers(min_value=start + 1, max_value=1440))
    return start, end


RANGES = _ranges()


def _has_whole_cell(start: int, end: int) -> bool:
    """Independent check: does an aligned 30-minute cell fit inside [start, end)?"""
    return any(start <= 30 * k and 30 * (k + 1) <= end for k in range(48))


def test_schedule_f1_2_snap_examples() -> None:
    assert snap_range(970, 1305, open_=True) == (990, 1290)  # open 16:10-21:45 -> 16:30-21:30
    assert snap_range(1305, 1330, open_=False) == (1290, 1350)  # close 21:45-22:10 -> 21:30-22:30
    assert snap_range(960, 1290, open_=True) == (960, 1290)  # aligned, unchanged
    assert snap_range(960, 1290, open_=False) == (960, 1290)
    assert snap_range(30, 60, open_=True) == (30, 60)  # exactly one cell
    assert snap_range(0, 1440, open_=True) == (0, 1440)  # full day
    assert snap_range(0, 1440, open_=False) == (0, 1440)
    assert snap_range(1, 29, open_=False) == (0, 30)  # a tiny lock grows to a whole cell


@given(RANGES, st.booleans())
def test_schedule_f1_2_snap_range_never_grants_extra_open_time(rng: tuple[int, int], open_: bool) -> None:
    start, end = rng
    if open_ and not _has_whole_cell(start, end):
        with pytest.raises(ValueError):
            snap_range(start, end, open_=True)
        return
    s, e = snap_range(start, end, open_=open_)
    assert s % 30 == 0 and e % 30 == 0
    assert 0 <= s < e <= 1440
    if open_:  # tightest aligned cover inside the typed range
        assert start <= s and e <= end
        assert s - start < 30 and end - e < 30
    else:  # tightest aligned cover around the typed range
        assert s <= start and e >= end
        assert start - s < 30 and e - end < 30


def test_schedule_f1_2_open_range_without_full_cell_rejected() -> None:
    for start, end in ((970, 980), (970, 1000), (1, 29)):
        with pytest.raises(ValueError):
            snap_range(start, end, open_=True)
        with pytest.raises(ValueError):
            Schedule(ALL_CLOSED).with_range(0, start, end, True)
        lo, hi = snap_range(start, end, open_=False)  # the same range is fine for closing
        assert lo < hi
        Schedule(ALL_OPEN).with_range(0, start, end, False)


def test_schedule_f1_2_range_inputs_rejected() -> None:
    bad = [(-1, 60), (-30, -10), (60, 60), (90, 60), (0, 1441), (1440, 1441), (0, 0), (1440, 1440), (0, 2000)]
    sched = Schedule()
    for open_ in (True, False):
        for start, end in bad:
            with pytest.raises(ValueError):
                snap_range(start, end, open_=open_)
            with pytest.raises(ValueError):
                sched.with_range(0, start, end, open_)
        for weekday in (-1, 7):
            with pytest.raises(ValueError):
                sched.with_range(weekday, 0, 60, open_)


@given(SCHEDULES, WEEKDAY, RANGES, st.booleans())
def test_schedule_f1_2_with_range_changes_only_snapped_cells(
    sched: Schedule, weekday: int, rng: tuple[int, int], open_: bool
) -> None:
    start, end = rng
    if open_ and not _has_whole_cell(start, end):
        with pytest.raises(ValueError):
            sched.with_range(weekday, start, end, open_)
        return
    result = sched.with_range(weekday, start, end, open_)
    for d in range(7):
        for slot in range(48):
            cell_start, cell_end = 30 * slot, 30 * slot + 30
            if d != weekday:
                expected = sched.is_open(d, slot)
            elif open_ and cell_start >= start and cell_end <= end:
                expected = True  # opening: only cells wholly inside the typed range
            elif not open_ and cell_start < end and start < cell_end:
                expected = False  # closing: every cell the typed range touches
            else:
                expected = sched.is_open(d, slot)
            assert result.is_open(d, slot) is expected, (d, slot)


@given(SCHEDULES, WEEKDAY, RANGES, st.booleans())
def test_schedule_f1_2_with_range_is_immutable_and_idempotent(
    sched: Schedule, weekday: int, rng: tuple[int, int], open_: bool
) -> None:
    start, end = rng
    before = Schedule.from_b64(sched.to_b64())  # independent copy taken before the call
    if open_ and not _has_whole_cell(start, end):
        with pytest.raises(ValueError):
            sched.with_range(weekday, start, end, open_)
        assert sched == before
        return
    once = sched.with_range(weekday, start, end, open_)
    assert sched == before
    assert once.with_range(weekday, start, end, open_) == once


# --- open_ranges, copy_day and presets (T-003 step 4) ------------------------


def _day(sched: Schedule, weekday: int) -> list[bool]:
    return [sched.is_open(weekday, slot) for slot in range(48)]


def test_schedule_f1_2_open_ranges_examples() -> None:
    day_06_22 = Schedule.all_closed().with_range(2, 360, 1320, True)
    assert day_06_22.open_ranges(2) == [(360, 1320)]
    assert Schedule.all_closed().open_ranges(0) == []
    assert Schedule.all_open().open_ranges(6) == [(0, 1440)]
    two = Schedule.all_closed().with_range(1, 480, 540, True).with_range(1, 960, 1110, True)
    assert two.open_ranges(1) == [(480, 540), (960, 1110)]
    assert two.open_ranges(0) == []  # other days are not affected
    for bad in (-1, 7):
        with pytest.raises(ValueError):
            Schedule.all_open().open_ranges(bad)


@given(SCHEDULES)
def test_schedule_f1_2_open_ranges_roundtrip(sched: Schedule) -> None:
    rebuilt = Schedule.all_closed()
    for d in range(7):
        for start, end in sched.open_ranges(d):
            rebuilt = rebuilt.with_range(d, start, end, True)
    assert rebuilt == sched


@given(SCHEDULES, WEEKDAY)
def test_schedule_f1_2_open_ranges_are_maximal_sorted_aligned(sched: Schedule, weekday: int) -> None:
    ranges = sched.open_ranges(weekday)
    covered: set[int] = set()
    for start, end in ranges:
        assert start % 30 == 0 and end % 30 == 0
        assert 0 <= start < end <= 1440
        first, last = start // 30, end // 30  # cells first .. last - 1
        assert all(sched.is_open(weekday, c) for c in range(first, last))
        if first > 0:
            assert not sched.is_open(weekday, first - 1)
        if last < 48:
            assert not sched.is_open(weekday, last)
        covered.update(range(first, last))
    for (_, end_a), (start_b, _) in itertools.pairwise(ranges):
        assert end_a < start_b  # sorted, never overlapping, never touching
    assert covered == {c for c in range(48) if sched.is_open(weekday, c)}


@given(SCHEDULES, WEEKDAY, st.lists(WEEKDAY, max_size=7))
def test_schedule_f1_2_copy_day_property(sched: Schedule, source: int, targets: list[int]) -> None:
    before = Schedule.from_b64(sched.to_b64())
    result = sched.copy_day(source, targets)
    assert sched == before
    for d in range(7):
        expected = _day(sched, source) if d in targets else _day(sched, d)
        assert _day(result, d) == expected, d


def test_schedule_f1_2_copy_day() -> None:
    base = Schedule.all_closed().with_range(0, 480, 1020, True).with_range(3, 0, 60, True)
    monday = _day(base, 0)

    def check(result: Schedule, targets: set[int]) -> None:
        for d in range(7):
            assert _day(result, d) == (monday if d in targets else _day(base, d)), d

    check(base.copy_day(0, (d for d in range(1, 3))), {0, 1, 2})  # generator
    check(base.copy_day(0, {4, 5, 6}), {0, 4, 5, 6})  # set
    check(base.copy_day(0, range(1, 5)), {0, 1, 2, 3, 4})  # range overwrites Thursday's own hours
    check(base.copy_day(0, [0, 1, 1, 1]), {0, 1})  # source in targets, duplicates
    assert base.copy_day(0, []) == base  # empty targets
    assert base.copy_day(0, ()) == base

    snapshot = base.to_b64()
    for source, targets in ((-1, [1]), (7, [1]), (0, [7]), (0, [-1]), (0, [1, 2, 7]), (0, iter([1, -1]))):
        with pytest.raises(ValueError):
            base.copy_day(source, targets)
        assert base.to_b64() == snapshot  # original untouched after a failing call


def test_schedule_f1_2_presets() -> None:
    assert Schedule.all_open() == Schedule(b"\xff" * 42)
    assert Schedule.all_closed() == Schedule(b"\x00" * 42)
    night = Schedule.night_lock()
    for d in range(7):
        for slot in range(48):
            assert night.is_open(d, slot) is (12 <= slot <= 43), (d, slot)
        assert night.open_ranges(d) == [(360, 1320)]
    assert len(night.to_b64()) == 56
