"""Unit and property tests for the TodayUsage ledger (F3.3, NT2).

Owner: SV-Client · Task: T-090
"""

from __future__ import annotations

import json
import math
from collections import defaultdict

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from ogk_core.domain.budgets import MAX_CHARGE_SEC, CategoryBudgets
from ogk_core.domain.today_usage import (
    MAX_ITEMS,
    MAX_KEYS,
    SUBJECT_OTHER,
    SUBJECT_UNKNOWN,
    TodayUsage,
    UsageRow,
    clean_usage,
)
from ogk_core.protocol import ipc


def _sums(rows: list[UsageRow]) -> dict[str, int]:
    by_category: dict[str, int] = defaultdict(int)
    for row in rows:
        by_category[row.category] += row.seconds
    return dict(by_category)


# ---------------------------------------------------------------- charge


def test_f3_3_charge_accumulates_float_seconds() -> None:
    usage = TodayUsage()
    for _ in range(4):
        usage.charge("minecraft.exe", "games", 0.25)
    assert usage.snapshot() == {"games": {"minecraft.exe": 1.0}}


@pytest.mark.parametrize("bad", [0, -1.0, math.nan, math.inf, -math.inf, True, "5", None])
def test_f3_3_charge_ignores_unusable_deltas(bad: object) -> None:
    usage = TodayUsage()
    usage.charge("minecraft.exe", "games", bad)  # type: ignore[arg-type]
    assert usage.snapshot() == {}


def test_f3_3_charge_clamps_one_tick_like_budgets() -> None:
    usage, budgets = TodayUsage(), CategoryBudgets({"games": None})
    usage.charge("minecraft.exe", "games", 10**6)
    budgets.charge("games", 10**6)
    assert usage.snapshot() == {"games": {"minecraft.exe": MAX_CHARGE_SEC}}
    assert budgets.used_sec("games") == int(MAX_CHARGE_SEC)


def test_nt2_subject_is_validated_and_case_folded() -> None:
    usage = TodayUsage()
    usage.charge("Chrome.exe", "web", 1)
    usage.charge("chrome.exe", "web", 2)
    assert usage.snapshot() == {"web": {"chrome.exe": 3.0}}


@pytest.mark.parametrize(
    "bad",
    [None, "", "café.exe", "a‮b.exe", "bell\x07.exe", "chrome.exe\n", "a" * 254, "a/b.exe", 5],
)
def test_nt2_invalid_subject_becomes_unknown(bad: object) -> None:
    usage = TodayUsage()
    usage.charge(bad, "games", 1)  # type: ignore[arg-type]
    assert usage.snapshot() == {"games": {SUBJECT_UNKNOWN: 1.0}}


def test_nt2_longest_valid_subject_is_kept() -> None:
    usage = TodayUsage()
    usage.charge("A" * 253, "games", 1)
    assert usage.snapshot() == {"games": {"a" * 253: 1.0}}


def test_f3_3_no_category_means_unknown_subject() -> None:
    usage = TodayUsage()
    usage.charge("minecraft.exe", None, 2)
    assert usage.snapshot() == {"": {SUBJECT_UNKNOWN: 2.0}}


def test_f3_3_bad_category_is_treated_as_missing() -> None:
    usage = TodayUsage()
    usage.charge("minecraft.exe", "Not A Category", 2)
    assert usage.snapshot() == {"": {SUBJECT_UNKNOWN: 2.0}}


def test_f3_3_reset_and_clear_empty_the_ledger() -> None:
    usage = TodayUsage()
    usage.charge("minecraft.exe", "games", 5)
    usage.reset()
    assert usage.snapshot() == {}
    usage.charge("minecraft.exe", "games", 5)
    usage.clear()
    assert usage.snapshot() == {}


# ---------------------------------------------------------------- cap


def test_f3_3_ledger_cardinality_cap_in_the_class() -> None:
    usage = TodayUsage()
    for i in range(10_000):
        usage.charge(f"prog{i}.exe", "games", 1.5)
    snap = usage.snapshot()
    keys = [(s, c) for c, subjects in snap.items() for s in subjects]
    assert len(keys) <= MAX_KEYS
    assert snap["games"]["prog0.exe"] == 1.5  # the first 80 keep their own row
    assert (SUBJECT_OTHER, "games") in keys  # the rest is folded into "other" of the SAME category
    assert sum(sum(s.values()) for s in snap.values()) == pytest.approx(10_000 * 1.5, abs=0.01 * 100)


def test_f3_3_existing_key_still_charged_after_the_cap() -> None:
    usage = TodayUsage()
    for i in range(200):
        usage.charge(f"prog{i}.exe", "games", 1)
    usage.charge("prog0.exe", "games", 4)
    assert usage.snapshot()["games"]["prog0.exe"] == 5.0


# ---------------------------------------------------------------- snapshot / restore


def test_f3_3_snapshot_round_trip() -> None:
    usage = TodayUsage()
    usage.charge("minecraft.exe", "games", 1.23456)
    usage.charge("chrome.exe", None, 2)
    snap = usage.snapshot()
    assert snap == {"games": {"minecraft.exe": 1.235}, "": {"unknown": 2.0}}
    other = TodayUsage()
    other.restore(json.loads(json.dumps(snap)))
    assert other.snapshot() == snap


@pytest.mark.parametrize("garbage", [None, 5, "x", [], [1, 2], {"games": 5}, {"games": [1]}, {1: {"a.exe": 1}}])
def test_f3_3_restore_garbage_gives_empty_ledger(garbage: object) -> None:
    usage = TodayUsage()
    usage.charge("minecraft.exe", "games", 1)
    usage.restore(garbage)
    assert usage.snapshot() == {}


def test_f3_3_restore_drops_bad_entries_and_clamps_values() -> None:
    raw = {
        "games": {"Minecraft.EXE": 10**9, "neg.exe": -5, "nan.exe": math.nan, "bool.exe": True, "badé": 3},
        "Bad Category": {"a.exe": 1},
        "": {"unknown": 7},
        5: {"a.exe": 1},
    }
    usage = TodayUsage()
    usage.restore(raw)
    assert usage.snapshot() == {"games": {"minecraft.exe": 86400.0}, "": {"unknown": 7.0}}


def test_f3_3_restore_keeps_at_most_100_keys_and_folds_the_surplus() -> None:
    raw = {"games": {f"p{i}.exe": 1 for i in range(500)}}
    raw[""] = {SUBJECT_OTHER: 9}
    usage = TodayUsage()
    usage.restore(raw)
    snap = usage.snapshot()
    keys = [(s, c) for c, subjects in snap.items() for s in subjects]
    assert len(keys) <= MAX_KEYS
    assert snap[""][SUBJECT_OTHER] == 9.0
    assert sum(sum(subjects.values()) for subjects in snap.values()) == 509  # nothing is lost


def test_f3_3_restore_never_raises_on_hostile_input() -> None:
    deep: object = {}
    for _ in range(10_000):
        deep = {"games": deep}
    huge = {"games": {f"p{i}.exe": 1 for i in range(50_000)}, "x" * 1_000_000: {}}
    for raw in (deep, huge, [deep], {"games": {"a.exe": deep}}):
        usage = TodayUsage()
        usage.restore(raw)
        assert len(clean_usage(raw)) <= MAX_KEYS


def test_f3_3_clean_usage_merges_case_variants() -> None:
    assert clean_usage({"games": {"A.exe": 1, "a.EXE": 2}}) == {"games": {"a.exe": 3.0}}


# ---------------------------------------------------------------- rows


def test_f3_3_limited_category_rows_match_budget_exactly() -> None:
    usage = TodayUsage()
    for _ in range(1000):
        for exe in ("a.exe", "b.exe", "c.exe"):
            usage.charge(exe, "games", 0.9998 / 3)
    used = int(1000 * 0.9998)  # 999 whole seconds, as the budget counter reports
    rows = usage.rows({"games": used}, used)
    assert _sums(rows) == {"games": used}
    assert sum(r.seconds for r in rows) == used


def test_f3_3_shortfall_goes_to_other_row_of_the_category() -> None:
    usage = TodayUsage()
    usage.charge("a.exe", "games", 10)
    rows = usage.rows({"games": 25}, 25)
    assert rows == [UsageRow("other", "games", 15), UsageRow("a.exe", "games", 10)]


def test_f3_3_empty_ledger_old_state_shows_category_totals_as_other() -> None:
    rows = TodayUsage().rows({"games": 300}, 300)
    assert rows == [UsageRow("other", "games", 300)]


def test_f3_3_excess_is_removed_from_the_smallest_rows_first() -> None:
    usage = TodayUsage()
    usage.charge("big.exe", "games", 10)
    usage.charge("mid.exe", "games", 5)
    usage.charge("tiny.exe", "games", 2)
    rows = usage.rows({"games": 11}, 11)
    assert rows == [UsageRow("big.exe", "games", 10), UsageRow("mid.exe", "games", 1)]


def test_f3_3_unlimited_rows_share_the_rest_of_the_total() -> None:
    usage = TodayUsage()
    usage.charge("a.exe", "games", 10)
    usage.charge("n.exe", "education", 20.5)
    usage.charge("x.exe", None, 4.5)
    # total 36 -> limited 10, the rest 26 is shared; the ledger holds 25 whole seconds.
    rows = usage.rows({"games": 10}, 36)
    assert sum(r.seconds for r in rows) == 36
    assert UsageRow("other", "", 1) in rows


def test_f3_3_residual_row_is_skipped_when_total_is_unknown() -> None:
    usage = TodayUsage()
    usage.charge("a.exe", "games", 10.9)
    usage.charge("x.exe", None, 4.9)
    rows = usage.rows({}, None)
    assert sum(row.seconds for row in rows) == 15  # the whole seconds 10.9 + 4.9 add up to
    assert {row.subject for row in rows} == {"a.exe", "unknown"}


def test_f3_3_zero_rows_are_omitted_and_order_is_stable() -> None:
    usage = TodayUsage()
    usage.charge("z.exe", "games", 3)
    usage.charge("a.exe", "games", 3)
    usage.charge("m.exe", "edu", 9)
    usage.charge("tiny.exe", "other_cat", 0.4)
    usage.charge("u.exe", None, 5)
    rows = usage.rows({"games": 6, "edu": 9}, None)
    assert [(r.category, r.subject) for r in rows] == [
        ("edu", "m.exe"),
        ("games", "a.exe"),
        ("games", "z.exe"),
        ("", "unknown"),
    ]


def test_f3_3_negative_remainder_is_clamped_to_zero() -> None:
    usage = TodayUsage()
    usage.charge("a.exe", "games", 10)
    usage.charge("x.exe", None, 5)
    rows = usage.rows({"games": 10}, 8)  # tampered counters: limited targets exceed the total
    assert rows == [UsageRow("a.exe", "games", 10)]


def test_f3_3_cap_merges_omitted_rows_and_keeps_every_total() -> None:
    usage = TodayUsage()
    for i in range(60):
        usage.charge(f"g{i:02}.exe", "games", 10 + i)
    for i in range(40):
        usage.charge(f"e{i:02}.exe", "edu", 1 + i)
    for i in range(30):
        usage.charge(f"f{i:02}.exe", None if i % 2 else "misc", 1 + i)
    games, edu = sum(10 + i for i in range(60)), sum(1 + i for i in range(40))
    full = usage.rows({"games": games, "edu": edu}, None, max_items=1000)
    capped = usage.rows({"games": games, "edu": edu}, None)
    assert len(capped) <= MAX_ITEMS
    assert sum(r.seconds for r in capped) == sum(r.seconds for r in full)
    assert _sums(capped) == _sums(full)
    assert UsageRow("other", "games", _other(capped, "games")) in capped  # aggregate row exists


def _other(rows: list[UsageRow], category: str) -> int:
    return next(r.seconds for r in rows if r.subject == SUBJECT_OTHER and r.category == category)


def test_f3_3_cap_never_duplicates_a_key() -> None:
    usage = TodayUsage()
    for i in range(80):
        usage.charge(f"g{i}.exe", "games", 5)
    usage.charge("other", "games", 7)  # a real exe called "other" folds into the bucket
    rows = usage.rows({"games": 80 * 5 + 7 + 20}, None, max_items=10)
    keys = [(r.subject, r.category) for r in rows]
    assert len(keys) == len(set(keys)) <= 10
    assert _sums(rows) == {"games": 80 * 5 + 7 + 20}


def test_f3_3_cap_with_more_limited_categories_than_slots_still_fits() -> None:
    usage = TodayUsage()
    budgets = {f"c{i:02}": 5 for i in range(20)}
    for category in budgets:
        usage.charge("a.exe", category, 5)
    rows = usage.rows(budgets, 100, max_items=10)
    assert len(rows) <= 10
    assert sum(r.seconds for r in rows) == 100


# ---------------------------------------------------------------- frame


def test_f3_3_report_fits_frame_worst_case() -> None:
    usage = TodayUsage()
    categories = [f"cat_{'x' * 26}{i:02}" for i in range(25)]
    assert all(len(c) == 32 for c in categories)
    for i in range(100):
        subject = f"{i:03}" + "s" * 250
        usage.charge(subject, categories[i % 25], 100 + i)
    totals = {c: int(sum(v.values())) for c, v in usage.snapshot().items()}
    limited = {c: totals[c] for c in categories}
    rows = usage.rows(limited, None)
    assert len(rows) == MAX_ITEMS
    assert max(len(r.subject) for r in rows) == 253
    report = ipc.TodayReport(
        items=[ipc.TodayItem(subject=r.subject, category=r.category, seconds=r.seconds) for r in rows]
    )
    assert len(ipc.frame(report)) <= ipc.MAX_FRAME
    sums = _sums(rows)
    assert {c: sums[c] for c in categories} == limited
    assert sum(sums.values()) == sum(limited.values())  # the folded programs are still counted


# ---------------------------------------------------------------- property


@settings(max_examples=150, deadline=None)
@given(
    ticks=st.lists(
        st.tuples(
            st.sampled_from(["a.exe", "b.exe", "c.exe", "d.exe"]),
            st.sampled_from([None, "games", "edu", "misc"]),
            st.integers(min_value=1, max_value=4096).map(lambda n: n / 1024),  # exact binary fractions
        ),
        max_size=120,
    ),
    limited=st.sets(st.sampled_from(["games", "edu", "misc"])),
)
def test_f3_3_report_sums_match_budgets_and_meter_property(
    ticks: list[tuple[str, str | None, float]], limited: set[str]
) -> None:
    usage, budgets = TodayUsage(), CategoryBudgets(dict.fromkeys(limited))
    total = 0.0
    for subject, category, delta in ticks:
        usage.charge(subject, category, delta)
        total += delta
        if category in limited and category is not None:
            budgets.charge(category, delta)
    targets = {c: budgets.used_sec(c) for c in limited}
    rows = usage.rows(targets, int(total))
    sums = _sums(rows)
    for category, target in targets.items():
        assert sums.get(category, 0) == target
    assert sum(r.seconds for r in rows) == int(total)
    capped = usage.rows(targets, int(total), max_items=7)
    assert len(capped) <= 7
    assert sum(r.seconds for r in capped) == int(total)
    for category, target in targets.items():
        assert _sums(capped).get(category, 0) == target


def test_f3_3_more_limited_categories_than_rows_keeps_every_second_but_merges_the_surplus() -> None:
    """Documented limit: the row limit wins, so categories beyond `max_items - 1` merge into the blank `other` row."""
    usage = TodayUsage()
    limits = {f"cat{n:02d}": 10 for n in range(60)}
    for category in limits:
        usage.charge("app.exe", category, 10.0)
    rows = usage.rows(limits, 600)
    assert len(rows) <= 50
    assert sum(row.seconds for row in rows) == 600
    assert sum(row.seconds for row in rows if row.category == "cat00") == 10


def test_f3_3_overflow_keeps_its_category_so_no_other_usage_is_erased() -> None:
    """A full ledger folds a new program into "other" OF ITS OWN CATEGORY, so each second is reconciled once."""
    usage = TodayUsage()
    for n in range(98):
        usage.charge(f"game{n}.exe", "games", 1.0)
    usage.charge("notes.exe", "education", 5.0)
    usage.charge("newgame.exe", "games", 10.0)  # no room for a new program: lands in ("other", "games")
    rows = usage.rows({"games": 108}, 113)
    assert sum(row.seconds for row in rows) == 113
    assert sum(row.seconds for row in rows if row.category == "games") == 108
    assert sum(row.seconds for row in rows if row.category != "games") == 5  # notes.exe is not erased


def test_f3_3_overflow_never_exceeds_the_key_limit_even_with_many_categories() -> None:
    usage = TodayUsage()
    for n in range(500):
        usage.charge(f"p{n}.exe", f"cat{n % 40:02d}", 1.0)
    assert sum(len(subjects) for subjects in usage.snapshot().values()) <= MAX_KEYS
    assert sum(sum(v.values()) for v in usage.snapshot().values()) == 500


def test_f3_3_unknown_total_keeps_whole_seconds_that_fractions_add_up_to() -> None:
    """With no known meter total (a corrupt start) two rows of 0.75 s are still one second, not an empty report."""
    usage = TodayUsage()
    usage.charge("a.exe", "games", 0.75)
    usage.charge("b.exe", "education", 0.75)
    rows = usage.rows({}, None)
    assert sum(row.seconds for row in rows) == 1
