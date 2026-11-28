"""Property and example tests for Schedule (F1.2).

Owner: SV-Client · Task: T-003
"""

from __future__ import annotations

import base64
from datetime import datetime

import pytest
from hypothesis import given
from hypothesis import strategies as st
from ogk_core.domain.schedule import Schedule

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


def test_schedule_f1_2_slot_boundaries_are_half_open() -> None:
    s = Schedule(b"\x00" * 42).with_slot(0, 3, True)  # Monday 01:30-02:00 only
    monday = (2026, 11, 23)
    assert not s.is_open_at(datetime(*monday, 1, 29, 59))
    assert s.is_open_at(datetime(*monday, 1, 30, 0))
    assert s.is_open_at(datetime(*monday, 1, 45, 0))
    assert s.is_open_at(datetime(*monday, 1, 57, 0))
    assert s.is_open_at(datetime(*monday, 1, 59, 59))
    assert not s.is_open_at(datetime(*monday, 2, 0, 0))
