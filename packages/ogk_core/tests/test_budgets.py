"""Unit and property tests for CategoryBudgets (F1.6).

Owner: SV-Client · Task: T-054
"""

from __future__ import annotations

import math

import pytest
from hypothesis import given
from hypothesis import strategies as st
from ogk_core.domain.budgets import BudgetView, CategoryBudgets


def test_f1_6_budget_independent() -> None:
    """Two categories run on separate counters; spending one never touches the other."""
    budgets = CategoryBudgets({"games": 45, "education": None})

    assert not budgets.is_exhausted("games")
    assert not budgets.is_exhausted("education")
    assert budgets.used_sec("games") == 0
    assert budgets.used_sec("education") == 0
    assert budgets.left_sec("games") == 45 * 60
    assert budgets.left_sec("education") is None
    assert budgets.minutes_left("games") == 45
    assert budgets.minutes_left("education") is None

    newly_exhausted = budgets.charge("games", 45 * 60)

    assert newly_exhausted is True
    assert budgets.is_exhausted("games") is True
    assert budgets.used_sec("games") == 45 * 60
    assert budgets.left_sec("games") == 0
    assert budgets.minutes_left("games") == 0
    assert budgets.exhausted() == frozenset({"games"})

    # Education stays completely unaffected.
    assert budgets.is_exhausted("education") is False
    assert budgets.used_sec("education") == 0
    assert budgets.left_sec("education") is None
    assert budgets.minutes_left("education") is None


def test_f1_6_charge_returns_true_once() -> None:
    """charge() returns True only on the transition from available to exhausted."""
    budgets = CategoryBudgets({"games": 10})  # 600 seconds

    assert budgets.charge("games", 300) is False
    assert budgets.minutes_left("games") == 5
    assert budgets.left_sec("games") == 300

    # 1 second left -> ceiling is still 1 minute.
    assert budgets.charge("games", 299) is False
    assert budgets.left_sec("games") == 1
    assert budgets.minutes_left("games") == 1

    # Reaching the exact limit crosses the threshold for the first time.
    assert budgets.charge("games", 1) is True
    assert budgets.is_exhausted("games") is True
    assert budgets.left_sec("games") == 0
    assert budgets.minutes_left("games") == 0

    # Further charges on an already-exhausted category return False.
    assert budgets.charge("games", 60) is False
    assert budgets.used_sec("games") == 660
    assert budgets.left_sec("games") == 0
    assert budgets.minutes_left("games") == 0


def test_f1_6_unlimited_never_exhausted() -> None:
    """Explicit None or unmentioned categories are unlimited and never exhaust."""
    budgets = CategoryBudgets({"education": None, "games": 30})

    for _ in range(10):
        assert budgets.charge("education", 3600) is False
        assert budgets.charge("tools", 3600) is False

    assert budgets.is_exhausted("education") is False
    assert budgets.is_exhausted("tools") is False
    assert budgets.left_sec("education") is None
    assert budgets.left_sec("tools") is None
    assert budgets.minutes_left("education") is None
    assert budgets.minutes_left("tools") is None
    assert budgets.used_sec("education") == 36000
    assert budgets.used_sec("tools") == 36000
    assert budgets.exhausted() == frozenset()


def test_f1_6_with_limits_keeps_used_time() -> None:
    """Policy refresh returns a new object, keeping used time for surviving categories."""
    budgets = CategoryBudgets({"games": 45, "social": 30, "education": None})
    budgets.charge("games", 1200)  # 20 minutes used
    budgets.charge("social", 600)  # 10 minutes used
    budgets.charge("education", 1800)

    # Lower games limit to 15 min (already exceeded!), drop social, cap education at 60 min.
    updated = budgets.with_limits({"games": 15, "education": 60})

    # Original object is untouched.
    assert budgets.left_sec("games") == 25 * 60
    assert budgets.used_sec("social") == 600

    # Surviving categories keep their accumulated time.
    assert updated.used_sec("games") == 1200
    assert updated.is_exhausted("games") is True
    assert updated.left_sec("games") == 0
    assert updated.minutes_left("games") == 0

    assert updated.used_sec("education") == 1800
    assert updated.left_sec("education") == 1800
    assert updated.minutes_left("education") == 30

    # Removed category is dropped from used counters.
    assert updated.used_sec("social") == 0
    assert updated.left_sec("social") is None
    assert "social" not in updated.snapshot()


def test_f1_6_restore_clamps_and_ignores_garbage() -> None:
    """Corrupt state files cannot crash the agent, grant negative time, or inject junk."""
    budgets = CategoryBudgets({"games": 45, "social": 30, "education": None})
    budgets.charge("games", 100)

    corrupt_snapshot: dict[object, object] = {
        "games": -500,  # clamped to 0
        "social": 999_999,  # clamped to 86400
        "education": True,  # bool is a subclass of int in Python; must be rejected!
        "unknown_cat": 1200,  # unknown category ignored
        "bad_type": "1200",  # string ignored
        "float_val": 45.5,  # float ignored
        123: 400,  # non-str key ignored
    }
    budgets.restore(corrupt_snapshot)  # type: ignore[arg-type]

    assert budgets.used_sec("games") == 0
    assert budgets.used_sec("social") == 86400
    assert budgets.is_exhausted("social") is True
    assert budgets.used_sec("education") == 0
    assert budgets.used_sec("unknown_cat") == 0
    assert budgets.snapshot() == {"games": 0, "social": 86400, "education": 0}


def test_f1_6_negative_and_nan_charge_ignored() -> None:
    """Negative, zero, NaN, and infinite charges are ignored; huge single ticks clamp to 3600s."""
    budgets = CategoryBudgets({"games": 120})  # 7200s
    budgets.charge("games", 600)

    for bad_dt in (-1.0, -3600.0, 0.0, math.nan, math.inf, -math.inf):
        assert budgets.charge("games", bad_dt) is False
        assert budgets.used_sec("games") == 600

    # A single tick larger than 1 hour is clamped to 3600s so a clock hiccup cannot wipe out a whole day.
    assert budgets.charge("games", 10_000.0) is False
    assert budgets.used_sec("games") == 4200


def test_f1_6_reset_zeroes_all_counters_and_satisfies_protocol() -> None:
    """reset() clears all used counters for a new day, and CategoryBudgets satisfies BudgetView."""
    budgets = CategoryBudgets({"games": 10})
    assert isinstance(budgets, BudgetView)

    assert budgets.charge("games", 600) is True
    assert budgets.is_exhausted("games") is True

    budgets.reset()
    assert budgets.used_sec("games") == 0
    assert budgets.is_exhausted("games") is False
    assert budgets.left_sec("games") == 600
    assert budgets.exhausted() == frozenset()
    # After reset, crossing the limit again returns True.
    assert budgets.charge("games", 600) is True


def test_f1_6_invalid_limits_rejected() -> None:
    """Limits must be non-negative integers or None."""
    for bad_limit in (-1, -60, True, False, 12.5, "45"):
        with pytest.raises(ValueError):
            CategoryBudgets({"games": bad_limit})  # type: ignore[dict-item]


@given(
    limit_min=st.one_of(st.none(), st.integers(min_value=0, max_value=1440)),
    charges=st.lists(
        st.floats(allow_nan=True, allow_infinity=True),
        max_size=50,
    ),
)
def test_f1_6_hypothesis_used_monotonic_and_bounded(
    limit_min: int | None,
    charges: list[float],
) -> None:
    """Used seconds never decrease (except on reset) and never exceed total clamped positive charges."""
    budgets = CategoryBudgets({"games": limit_min})
    prev_used = 0
    total_valid_charged = 0.0
    true_count = 0

    for dt in charges:
        if budgets.charge("games", dt):
            true_count += 1
        curr_used = budgets.used_sec("games")
        assert curr_used >= prev_used
        prev_used = curr_used
        if math.isfinite(dt) and dt > 0:
            total_valid_charged += min(dt, 3600.0)

    # Because fractional seconds are rounded/accumulated consistently, used_sec never exceeds ceil(total_valid_charged).
    assert budgets.used_sec("games") <= math.ceil(total_valid_charged)
    # charge() can return True at most once before a reset.
    assert true_count <= 1
    if limit_min is None:
        assert true_count == 0
        assert not budgets.is_exhausted("games")

    budgets.reset()
    assert budgets.used_sec("games") == 0
