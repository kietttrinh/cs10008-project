"""Per-program usage ledger for "what I used today" (F3.3, NT2). Owner: SV-Client · Task: T-090.

How it works, for a beginner
----------------------------
The screen-time meter knows HOW LONG the child used the PC today, and the category budgets know how long
each limited category (for example "games") was used. Neither knows WHICH program the time belongs to.
This ledger keeps that missing detail: one stopwatch per (program, category) pair.

Why a separate small class: the ledger is display-only. Nothing in the policy, the quota, the budgets or
the locks reads it, so a bug or tampering here can change what the child SEES but never what is ENFORCED.

Why float seconds: ticks are fractions of a second. Rounding each tick would lose or invent time, so the
ledger keeps floats and only turns them into whole seconds when a report is built (`rows`).

Why the report is forced to match the budgets: the child's screen shows "games: 12 min used" in one place
and a per-program list in another. If the two disagreed, the child would (rightly) distrust the app (NT5).
`rows` therefore apportions whole seconds so every limited category adds up to exactly the budget counter,
and the rest adds up to the meter total.

Why the number of keys is capped: a fake tray could announce 10 000 different program names. The ledger
keeps at most `MAX_KEYS` (100) keys: up to 80 program keys, and the rest for one "other" key per category.
A charge for a NEW program when 80 program keys exist is added to the "other" key of ITS OWN category, so no
seconds are lost and each category still reconciles. A real program literally named "other" folds into the
same bucket, which is acceptable for a display.

Data kept: exe file name (never a path, title or URL), category code and seconds, nothing else (NT2).
"""

from __future__ import annotations

import math
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from itertools import islice

from ogk_core.domain.budgets import MAX_CHARGE_SEC, MAX_RESTORE_SEC

SUBJECT_UNKNOWN = "unknown"  # time counted while no foreground program or category is known
SUBJECT_OTHER = "other"  # bucket for overflow, shortfall and rows merged away by the report cap
MAX_KEYS = 100  # distinct (subject, category) keys kept
MAX_ITEMS = 50  # rows in one report
_MAX_ORDINARY_KEYS = 80  # program keys; the other slots of MAX_KEYS hold the "other" keys of each category
_MAX_SCAN = 2_000  # entries looked at while decoding, so a huge file cannot keep the service busy
_SUBJECT = re.compile(r"[A-Za-z0-9._\- ]{1,253}")  # fullmatch, so a trailing newline is rejected
_CATEGORY = re.compile(r"[a-z][a-z0-9_]{0,31}")
_OVERFLOW: tuple[str, str] = (SUBJECT_OTHER, "")

Key = tuple[str, str]  # (subject, category)


@dataclass(frozen=True, slots=True)
class UsageRow:
    """One line of the report: whole seconds spent in one program of one category.

    Owner: SV-Client · Task: T-090
    """

    subject: str
    category: str
    seconds: int


# ---------------------------------------------------------------- validation (shared with the state file)


def _clean_subject(raw: object) -> str:
    """Return the case-folded exe name, or `unknown` when it is not a plain safe file name."""
    if type(raw) is str and _SUBJECT.fullmatch(raw):
        return raw.casefold()
    return SUBJECT_UNKNOWN


def _clean_category(raw: object) -> str | None:
    """Return a valid category code, `""` for the uncategorised bucket, or None when invalid."""
    if raw is None or raw == "":
        return ""
    if type(raw) is str and _CATEGORY.fullmatch(raw):
        return raw
    return None


def _clean_seconds(raw: object) -> float | None:
    """Return a persisted value clamped to one day, or None when it is not a usable number."""
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        return None
    value = float(raw)
    if not math.isfinite(value):
        return None
    return max(0.0, min(value, float(MAX_RESTORE_SEC)))


def _is_other(key: Key) -> bool:
    return key[0] == SUBJECT_OTHER


def _place(acc: Mapping[Key, float], key: Key) -> Key:
    """Choose the key a charge is stored under, so the ledger never grows past `MAX_KEYS`.

    A program that has no room is folded into `("other", <its own category>)`, never into another category:
    the report reconciles each category on its own, so a second counted under the wrong category would be
    erased or counted twice. If even the "other" keys are full (which needs 20 busy categories) the second
    goes to the smallest existing "other" key, so no second is lost.
    """
    if key in acc:
        return key
    if not _is_other(key) and sum(1 for known in acc if not _is_other(known)) >= _MAX_ORDINARY_KEYS:
        key = (SUBJECT_OTHER, key[1])
        if key in acc:
            return key
    if len(acc) < MAX_KEYS:
        return key
    return min(known for known in acc if _is_other(known))


def _collect(raw: object) -> dict[Key, float]:
    """Walk a `{category: {subject: seconds}}` mapping and keep only valid, bounded entries."""
    acc: dict[Key, float] = {}
    if not isinstance(raw, dict):
        return acc
    budget = _MAX_SCAN
    for raw_category, inner in islice(raw.items(), _MAX_SCAN):
        category = _clean_category(raw_category) if type(raw_category) is str else None
        if category is None or not isinstance(inner, dict) or budget <= 0:
            continue
        for raw_subject, raw_value in islice(inner.items(), budget):
            budget -= 1
            _add_restored(acc, category, raw_subject, raw_value)
    return acc


def _add_restored(acc: dict[Key, float], category: str, raw_subject: object, raw_value: object) -> None:
    """Add one persisted entry; surplus ordinary keys are dropped, never raised on."""
    value = _clean_seconds(raw_value)
    if value is None or value <= 0.0 or type(raw_subject) is not str or not _SUBJECT.fullmatch(raw_subject):
        return
    key = _place(acc, (raw_subject.casefold(), category))
    acc[key] = min(acc.get(key, 0.0) + value, float(MAX_RESTORE_SEC))


def _nested(acc: Mapping[Key, float]) -> dict[str, dict[str, float]]:
    """Group a flat ledger as `{category: {subject: seconds}}` in a stable order."""
    nested: dict[str, dict[str, float]] = {}
    for (subject, category), seconds in sorted(acc.items(), key=lambda item: (item[0][1], item[0][0])):
        nested.setdefault(category, {})[subject] = seconds
    return nested


def clean_usage(raw: object) -> dict[str, dict[str, float]]:
    """Decode a persisted ledger leniently: it never raises and never reports "tampering".

    Why lenient: this data is display-only. A damaged ledger must never make the service treat the whole
    state file as corrupt, because that would start the child's day with the quota spent. Bad entries are
    dropped, values are clamped to 0..86 400, keys are re-validated and case-folded, and at most `MAX_KEYS`
    keys are kept (see `_place` for the layout).
    """
    try:
        return _nested(_collect(raw))
    except (RecursionError, MemoryError, ValueError, TypeError, AttributeError):
        return {}


# ---------------------------------------------------------------- apportioning whole seconds


def _apportion(items: Mapping[Key, float], target: int | None) -> tuple[dict[Key, int], int]:
    """Turn float seconds into whole seconds that add up to `target` (largest remainder method).

    Returns the rows and a shortfall: the seconds the target has that the ledger cannot explain (a restart
    or an old state file). With `target=None` there is no constraint and the floors are returned.
    """
    floors = {key: int(value) for key, value in items.items()}
    if target is None:
        target = int(math.fsum(items.values()))  # no outside total: the whole seconds the rows add up to
    floor_total = sum(floors.values())
    if target < floor_total:
        return _remove_from_smallest(floors, floor_total - target), 0
    whole_seconds = int(math.fsum(items.values()))
    extra = min(target, whole_seconds) - floor_total
    by_fraction = sorted(items, key=lambda key: (-(items[key] - floors[key]), key))
    for key in by_fraction[: max(0, min(extra, len(by_fraction)))]:
        floors[key] += 1
    return floors, target - sum(floors.values())


def _remove_from_smallest(rows: dict[Key, int], excess: int) -> dict[Key, int]:
    """Take `excess` seconds away, emptying the smallest rows first."""
    for key in sorted(rows, key=lambda key: (rows[key], key)):
        taken = min(rows[key], excess)
        rows[key] -= taken
        excess -= taken
        if excess == 0:
            break
    return rows


def _fill(out: dict[Key, int], items: Mapping[Key, float], target: int | None, spill: Key) -> None:
    """Apportion `items` to `target` and add the result and any shortfall (under `spill`) to `out`."""
    rows, shortfall = _apportion(items, target)
    for key, seconds in rows.items():
        out[key] = out.get(key, 0) + seconds
    if shortfall > 0:
        out[spill] = out.get(spill, 0) + shortfall


def _limited_targets(budget_used: Mapping[str, int]) -> dict[str, int]:
    """Keep only well-formed `{category: whole seconds}` pairs of limited categories."""
    targets: dict[str, int] = {}
    for category, used in budget_used.items():
        if type(category) is str and _CATEGORY.fullmatch(category) and type(used) is int and used >= 0:
            targets[category] = used
    return targets


# ---------------------------------------------------------------- ordering and the report cap


def _order_key(limited: frozenset[str]) -> Callable[[UsageRow], tuple[bool, str, int, str, str]]:
    """Limited categories first (by name), then the biggest rows first, then by name."""

    def key(row: UsageRow) -> tuple[bool, str, int, str, str]:
        is_limited = row.category in limited
        return (not is_limited, row.category if is_limited else "", -row.seconds, row.subject, row.category)

    return key


def _cap_once(rows: list[UsageRow], limited: frozenset[str], max_items: int, *, reserve_blank: bool) -> list[UsageRow]:
    """Keep the biggest detail rows and merge everything else into per-category `other` rows."""
    categories = sorted({row.category for row in rows if row.category in limited})
    aggregates = dict.fromkeys(categories[: max(0, max_items - 1)], 0)
    blank = 0
    pool: list[UsageRow] = []
    for row in rows:
        if row.category in aggregates and row.subject == SUBJECT_OTHER:
            aggregates[row.category] += row.seconds
        elif (row.subject, row.category) == _OVERFLOW or (row.category in limited and row.category not in aggregates):
            blank += row.seconds
        else:
            pool.append(row)
    slots = max(0, max_items - len(aggregates) - (1 if reserve_blank else 0))
    pool.sort(key=lambda row: (-row.seconds, row.category, row.subject))
    for row in pool[slots:]:
        if row.category in aggregates:
            aggregates[row.category] += row.seconds
        else:
            blank += row.seconds
    kept = pool[:slots]
    kept += [UsageRow(SUBJECT_OTHER, category, secs) for category, secs in aggregates.items() if secs > 0]
    if blank > 0:
        kept.append(UsageRow(SUBJECT_OTHER, "", blank))
    return sorted(kept, key=_order_key(limited))


def _cap(rows: list[UsageRow], limited: frozenset[str], max_items: int) -> list[UsageRow]:
    """Shrink the report to `max_items` rows without losing any second or any category total.

    One slot per limited category is reserved for its `other` row first. If there are more limited
    categories than slots, the surplus categories are merged into the uncategorised `other` row (a policy
    allows up to 64 budgets but a real family has a handful), so the row limit always wins.
    """
    max_items = max(1, max_items)
    if len(rows) <= max_items:
        return rows
    first = _cap_once(rows, limited, max_items, reserve_blank=True)
    if any(row.subject == SUBJECT_OTHER and row.category == "" for row in first):
        return first
    # The slot kept for the uncategorised `other` row stayed empty, so one more detail row fits.
    second = _cap_once(rows, limited, max_items, reserve_blank=False)
    return second if len(second) <= max_items else first


# ---------------------------------------------------------------- the ledger


class TodayUsage:
    """Seconds spent today per (program, category), kept as floats and shown as whole seconds.

    Owner: SV-Client · Task: T-090.
    """

    def __init__(self) -> None:
        """Start with an empty ledger."""
        self._acc: dict[Key, float] = {}

    def charge(self, subject: str | None, category: str | None, delta: float) -> None:
        """Add `delta` seconds to the program in the foreground.

        Like `CategoryBudgets.charge`, a delta that is not a finite number, is zero or negative, or is a
        bool is ignored, and one charge is clamped to `MAX_CHARGE_SEC`, so the two counters stay in step.
        With no category the subject becomes `unknown`: we cannot say which program the time belongs to.
        A NEW program beyond the 80 program keys goes to the "other" key of its category (see `_place`).
        """
        if isinstance(delta, bool) or not isinstance(delta, (int, float)):
            return
        seconds = float(delta)
        if not math.isfinite(seconds) or seconds <= 0.0:
            return
        clean_category = _clean_category(category)
        if not clean_category:
            key = (SUBJECT_UNKNOWN, "")
        else:
            key = (_clean_subject(subject), clean_category)
        key = _place(self._acc, key)
        self._acc[key] = self._acc.get(key, 0.0) + min(seconds, MAX_CHARGE_SEC)

    def reset(self) -> None:
        """Forget everything: a new trusted day has started."""
        self._acc.clear()

    def clear(self) -> None:
        """Forget everything on purge. Same effect as `reset`, kept apart so the intent is visible."""
        self._acc.clear()

    def snapshot(self) -> dict[str, dict[str, float]]:
        """Return `{category: {subject: seconds}}` (seconds rounded to 3 decimals) for `state.json`.

        Nested maps, not a joined `"category|subject"` key, so a subject can never be confused with a category.
        """
        return {
            category: {subject: round(seconds, 3) for subject, seconds in subjects.items()}
            for category, subjects in _nested(self._acc).items()
        }

    def restore(self, raw: object) -> None:
        """Load a persisted snapshot. Never raises; garbage gives an empty ledger (see `clean_usage`)."""
        self._acc = {
            (subject, category): seconds
            for category, subjects in clean_usage(raw).items()
            for subject, seconds in subjects.items()
        }

    def rows(
        self, budget_used: Mapping[str, int], total_used: int | None, max_items: int = MAX_ITEMS
    ) -> list[UsageRow]:
        """Build the report rows so they agree with the numbers the child already sees.

        - Each limited category (a key of `budget_used`) adds up to EXACTLY `budget_used[category]`; time
          the ledger cannot explain becomes ("other", category).
        - All other rows share `total_used - sum(limited)`; any shortfall becomes ("other", ""). With
          `total_used=None` (the state file was unreadable, so the meter holds a "quota spent" marker and
          not real use) no total constraint and no residual row apply.
        - Empty rows are omitted. At most `max_items` rows are returned; omitted rows are merged into the
          `other` row of their category, so no second is dropped by the cap.
        - Known limits: the budget counters win. If the limited counters alone exceed `total_used`, the rows
          add up to the counters. Fractions are not carried between the limited and the other group, so a
          1-second `other` row can appear. With more than `max_items - 1` limited categories that have rows,
          the surplus categories merge into the uncategorised `other` row (the row limit wins).
        """
        limited_targets = _limited_targets(budget_used)
        limited = frozenset(limited_targets)
        out: dict[Key, int] = {}
        for category, target in limited_targets.items():
            items = {key: value for key, value in self._acc.items() if key[1] == category}
            _fill(out, items, target, (SUBJECT_OTHER, category))
        rest = {key: value for key, value in self._acc.items() if key[1] not in limited}
        rest_target = None if total_used is None else max(0, total_used - sum(limited_targets.values()))
        _fill(out, rest, rest_target, _OVERFLOW)
        rows = [UsageRow(subject, category, seconds) for (subject, category), seconds in out.items() if seconds > 0]
        return _cap(sorted(rows, key=_order_key(limited)), limited, max_items)
