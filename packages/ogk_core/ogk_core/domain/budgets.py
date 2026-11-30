"""Per-category usage budgets (F1.6). Owner: SV-Client · Task: T-054.

How it works, for a beginner
----------------------------
In addition to a daily total screen-time quota, parents can set time limits per app or website category
(for example: 45 minutes of "games" per day, while "education" is unlimited).

Why independent counters:
Each category has its own stopwatch. Spending time in an "education" app must never drain the "games"
budget, and playing a game must not block a homework site.

Why a structural protocol (`BudgetView`):
When the policy evaluates whether an app or domain with verdict `LIMIT` is allowed right now, it only
needs to ask two questions: "is this category out of time?" (`is_exhausted`) and "how many minutes are
left to show in a notification?" (`minutes_left`). Defining `BudgetView` as a `Protocol` lets `Policy`
accept `CategoryBudgets` (or a lightweight test stub) without creating a circular import between
`policy.py` and `budgets.py`.

Why float accumulation with integer views:
Ticks arrive as `float` seconds from the monotonic clock. We accumulate exact `float` seconds internally
so sub-second ticks do not lose time, and convert to integer seconds (`used_sec`, `left_sec`) and ceiling
minutes (`minutes_left`) for display, decisions, and disk snapshots.
"""

from __future__ import annotations

import math
from collections.abc import Mapping
from typing import Protocol, runtime_checkable

MAX_CHARGE_SEC = 3600.0  # One tick is clamped to at most 1 hour so a clock hiccup cannot wipe out a day.
MAX_RESTORE_SEC = 86400  # A day has 86,400 seconds; persisted counters are clamped to [0, 86400].
SECONDS_PER_MINUTE = 60


@runtime_checkable
class BudgetView(Protocol):
    """Read-only structural view of category budgets consumed by policy evaluation.

    Owner: SV-Client · Task: T-054.
    """

    def is_exhausted(self, category: str) -> bool:
        """Return True when `category` has a finite limit and no time remains."""
        ...

    def minutes_left(self, category: str) -> int | None:
        """Return whole minutes left (rounded up), 0 when exhausted, or None if unlimited."""
        ...


def _validate_category(category: object) -> str:
    """Ensure a category name is a non-empty plain `str`."""
    if type(category) is not str or not category:
        raise ValueError(f"category must be a non-empty str, got {type(category).__name__}")
    return category


def _validate_limit_minutes(category: str, minutes: object) -> int | None:
    """Validate that a category limit is either None (unlimited) or a non-negative integer of minutes.

    In Python `bool` is a subclass of `int`, so we explicitly reject `bool` to prevent `True` from
    silently turning into a 1-minute limit.
    """
    if minutes is None:
        return None
    if isinstance(minutes, bool) or not isinstance(minutes, int):
        raise ValueError(f"limit for {category!r} must be an int or None, got {type(minutes).__name__}")
    plain = int.__index__(minutes)
    if plain < 0:
        raise ValueError(f"limit for {category!r} must be >= 0, got {plain}")
    return plain * SECONDS_PER_MINUTE


class CategoryBudgets:
    """Independent per-category daily time counters (F1.6).

    `limits` maps category names to a daily allowance in minutes (`None` means unlimited;
    any category not present in `limits` is also treated as unlimited).

    Owner: SV-Client · Task: T-054.
    """

    def __init__(self, limits: Mapping[str, int | None] | None = None) -> None:
        """Create counters from a mapping of `{category: minutes_or_none}`."""
        self._limits_sec: dict[str, int | None] = {}
        self._used_sec: dict[str, float] = {}
        if limits is not None:
            if not isinstance(limits, Mapping):
                raise ValueError(f"limits must be a Mapping, got {type(limits).__name__}")
            for raw_cat, raw_min in limits.items():
                cat = _validate_category(raw_cat)
                self._limits_sec[cat] = _validate_limit_minutes(cat, raw_min)
                self._used_sec[cat] = 0.0

    def _limit_for(self, category: str) -> int | None:
        """Return the limit in seconds for `category`, or None if unlimited."""
        return self._limits_sec.get(category)

    def charge(self, category: str, dt_sec: float) -> bool:
        """Add `dt_sec` of active usage to `category`.

        Negative values, zero, NaN, and infinities are ignored so a faulty clock reading can never
        grant free time or corrupt the counter. A single charge is clamped to `MAX_CHARGE_SEC` (3600 s).
        Returns `True` only when this charge causes `category` to become exhausted for the first time.
        """
        cat = _validate_category(category)
        if isinstance(dt_sec, bool) or not isinstance(dt_sec, (int, float)):
            return False
        val = float(dt_sec)
        if not math.isfinite(val) or val <= 0.0:
            return False

        clamped = min(val, MAX_CHARGE_SEC)
        was_exhausted = self.is_exhausted(cat)
        self._used_sec[cat] = self._used_sec.get(cat, 0.0) + clamped
        return (not was_exhausted) and self.is_exhausted(cat)

    def used_sec(self, category: str) -> int:
        """Return the whole seconds used today in `category` (rounded down to an int)."""
        cat = _validate_category(category)
        return int(self._used_sec.get(cat, 0.0))

    def left_sec(self, category: str) -> int | None:
        """Return remaining seconds for `category`, or `None` if `category` is unlimited."""
        cat = _validate_category(category)
        limit = self._limit_for(cat)
        if limit is None:
            return None
        remaining = limit - self.used_sec(cat)
        return max(0, remaining)

    def minutes_left(self, category: str) -> int | None:
        """Return remaining minutes rounded up (`ceil(left_sec / 60)`), 0 when exhausted, or `None` if unlimited.

        Why ceiling: when 15 seconds remain, showing "1 minute left" is friendlier and avoids saying
        "0 minutes left" while the app is still allowed to run.
        """
        left = self.left_sec(category)
        if left is None:
            return None
        if left <= 0:
            return 0
        return (left + SECONDS_PER_MINUTE - 1) // SECONDS_PER_MINUTE

    def is_exhausted(self, category: str) -> bool:
        """Return `True` if `category` has a finite limit and used time has reached or exceeded it."""
        cat = _validate_category(category)
        limit = self._limit_for(cat)
        if limit is None:
            return False
        return self.used_sec(cat) >= limit

    def exhausted(self) -> frozenset[str]:
        """Return the set of all configured categories that are currently exhausted."""
        return frozenset(cat for cat, limit in self._limits_sec.items() if limit is not None and self.is_exhausted(cat))

    def reset(self) -> None:
        """Zero all usage counters at the start of a new trusted day."""
        for cat in list(self._used_sec):
            if cat in self._limits_sec:
                self._used_sec[cat] = 0.0
            else:
                del self._used_sec[cat]

    def with_limits(self, limits: Mapping[str, int | None]) -> CategoryBudgets:
        """Return a new `CategoryBudgets` for a refreshed policy without forgiving already-spent time.

        Categories that exist in the new `limits` keep their accumulated seconds from `self`;
        categories removed from `limits` are dropped so old state does not build up forever.
        """
        updated = CategoryBudgets(limits)
        for cat in updated._limits_sec:
            if cat in self._used_sec:
                updated._used_sec[cat] = self._used_sec[cat]
        return updated

    def snapshot(self) -> dict[str, int]:
        """Export used seconds per known category for saving to disk (`state.json`)."""
        keys = set(self._limits_sec) | set(self._used_sec)
        return {cat: self.used_sec(cat) for cat in sorted(keys)}

    def restore(self, snapshot: Mapping[str, int]) -> None:
        """Restore used seconds from a persisted dictionary, clamping each value to `[0, 86400]`.

        Why defensive parsing: if `state.json` on disk is damaged or hand-edited, the service must
        not crash and must not accept negative numbers (which would grant extra time). Unknown categories
        and non-integer values (including booleans and floats) are silently ignored.
        """
        if not isinstance(snapshot, Mapping):
            return
        for raw_cat, raw_val in snapshot.items():
            if type(raw_cat) is not str or raw_cat not in self._limits_sec:
                continue
            if isinstance(raw_val, bool) or not isinstance(raw_val, int):
                continue
            clamped = max(0, min(int.__index__(raw_val), MAX_RESTORE_SEC))
            self._used_sec[raw_cat] = float(clamped)
