"""Check when a policy day can start a fresh quota.

Owner: SV-Client · Task: T-021
"""

from datetime import date, timedelta

import pytest
from hypothesis import given
from hypothesis import strategies as st
from ogk_core.domain.day_rule import MONO_RESET_SEC, DayInputs, ResetDecision, should_reset

SAVED_DAY = date(2026, 11, 29)
NEXT_DAY = SAVED_DAY + timedelta(days=1)


@pytest.mark.parametrize(
    ("saved_day", "trusted_day", "online", "elapsed", "standalone", "tamper", "reset", "reason"),
    [
        (None, SAVED_DAY, False, 0, False, True, True, "first_run"),
        (SAVED_DAY, SAVED_DAY, True, 80_000, True, False, False, "same_or_earlier_day"),
        (SAVED_DAY, SAVED_DAY - timedelta(days=1), True, 80_000, True, False, False, "same_or_earlier_day"),
        (SAVED_DAY, NEXT_DAY, True, 80_000, True, True, True, "server_day"),
        (SAVED_DAY, NEXT_DAY, False, 71_999, False, False, False, "unconfirmed_new_day"),
        (SAVED_DAY, NEXT_DAY, False, 72_000, True, False, True, "monotonic_20h"),
        (SAVED_DAY, NEXT_DAY, False, 72_000, False, True, True, "monotonic_20h"),
        (SAVED_DAY, NEXT_DAY, False, 0, True, False, True, "standalone_day"),
        (SAVED_DAY, NEXT_DAY, False, 0, True, True, False, "unconfirmed_new_day"),
    ],
)
def test_f1_5_day_reset_rules(
    saved_day: date | None,
    trusted_day: date,
    online: bool,
    elapsed: float,
    standalone: bool,
    tamper: bool,
    reset: bool,
    reason: str,
) -> None:
    assert MONO_RESET_SEC == 72_000
    decision = should_reset(DayInputs(saved_day, trusted_day, online, elapsed, standalone, tamper))
    assert (decision.reset, decision.reason) == (reset, reason)


def test_f1_5_forward_does_not_reset_day() -> None:
    inp = DayInputs(SAVED_DAY, NEXT_DAY, False, 2 * 3600, False, True)

    assert should_reset(inp) == ResetDecision(False, "unconfirmed_new_day")


def test_f1_5_clock_back_no_reset_no_gain() -> None:
    earlier_day = SAVED_DAY - timedelta(days=1)
    inp = DayInputs(SAVED_DAY, earlier_day, False, 2 * 3600, True, True)

    # Keeping the saved day tells the caller to carry forward the existing usage.
    assert should_reset(inp) == ResetDecision(False, "same_or_earlier_day")


def test_f1_5_standalone_resets_unless_tampered() -> None:
    assert should_reset(DayInputs(SAVED_DAY, NEXT_DAY, False, 0, True, False)) == ResetDecision(True, "standalone_day")
    assert should_reset(DayInputs(SAVED_DAY, NEXT_DAY, False, 0, True, True)) == ResetDecision(
        False, "unconfirmed_new_day"
    )


@given(
    st.one_of(st.none(), st.dates()),
    st.dates(),
    st.booleans(),
    st.floats(),
    st.booleans(),
    st.booleans(),
)
def test_f1_5_day_rule_is_total_and_never_resets_an_earlier_or_same_day(
    saved_day: date | None,
    trusted_day: date,
    online: bool,
    elapsed: float,
    standalone: bool,
    tamper: bool,
) -> None:
    decision = should_reset(DayInputs(saved_day, trusted_day, online, elapsed, standalone, tamper))

    assert isinstance(decision, ResetDecision)
    if saved_day is not None and trusted_day <= saved_day:
        assert decision == ResetDecision(False, "same_or_earlier_day")
