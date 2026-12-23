"""Pure helpers of the daily/weekly report: local day, category lookup, top N (spec T-041 §3.4).

Owner: SV-Server · Task: T-041
"""

from __future__ import annotations

from datetime import UTC, date, datetime

from ogk_server.application.reports import CATEGORIES, CategoryIndex, local_day, top_n

HCM = "Asia/Ho_Chi_Minh"  # UTC+7, no daylight saving


def test_f3_2_local_day_boundary_in_the_policy_time_zone() -> None:
    """16:59:59Z is still the 18th in Ho Chi Minh; one second later it is the 19th."""
    assert local_day(datetime(2026, 12, 18, 16, 59, 59, tzinfo=UTC), HCM) == date(2026, 12, 18)
    assert local_day(datetime(2026, 12, 18, 17, 0, 0, tzinfo=UTC), HCM) == date(2026, 12, 19)


def test_f3_2_local_day_follows_the_tz_not_the_server() -> None:
    at = datetime(2026, 12, 18, 23, 30, tzinfo=UTC)
    assert local_day(at, "UTC") == date(2026, 12, 18)
    assert local_day(at, "Pacific/Auckland") == date(2026, 12, 19)  # UTC+13 in December
    assert local_day(at, "America/Los_Angeles") == date(2026, 12, 18)


def test_f3_2_local_day_unknown_tz_falls_back_to_the_default() -> None:
    """A policy body is validated, but a name the server's tz database lacks must not stop the rollup."""
    at = datetime(2026, 12, 18, 17, 0, tzinfo=UTC)
    assert local_day(at, "Nowhere/Land") == date(2026, 12, 19)


def _body() -> dict[str, object]:
    return {
        "apps": [{"name": "Minecraft.exe", "category": "games"}, {"name": "winword.exe", "category": "education"}],
        "domains": [
            {"suffix": "example.test", "category": "social"},
            {"suffix": "learn.example.test", "category": "education"},
        ],
    }


def test_f3_2_category_app_name_is_case_folded() -> None:
    index = CategoryIndex.from_body(_body())
    assert index.app("minecraft.exe") == "games"
    assert index.app("MINECRAFT.EXE") == "games"
    assert index.app("notepad.exe") == "uncategorized"


def test_f3_2_category_longest_domain_suffix_wins() -> None:
    index = CategoryIndex.from_body(_body())
    assert index.domain("example.test") == "social"
    assert index.domain("www.example.test") == "social"
    assert index.domain("learn.example.test") == "education"
    assert index.domain("a.learn.example.test") == "education"
    assert index.domain("notexample.test") == "uncategorized"  # a suffix match needs a label boundary
    assert index.domain("other.invalid") == "uncategorized"


def test_f3_2_category_without_policy_is_uncategorized() -> None:
    index = CategoryIndex.from_body(None)
    assert index.app("minecraft.exe") == "uncategorized"
    assert index.domain("example.test") == "uncategorized"


def test_f3_2_category_ignores_malformed_rules() -> None:
    """The body was validated on publish; a bad row must still not break the dashboard."""
    index = CategoryIndex.from_body({"apps": [{"name": 3}, "x"], "domains": [{}, {"suffix": "a.test"}]})
    assert index.domain("a.test") == "uncategorized"


def test_f3_2_six_categories() -> None:
    assert set(CATEGORIES) == {"education", "entertainment", "social", "games", "adult", "uncategorized"}


def test_f3_2_top_n_orders_by_seconds_then_subject() -> None:
    totals = {"b.test": 50, "a.test": 50, "c.test": 90, "d.test": 10}
    assert top_n(totals, 3) == [("c.test", 90), ("a.test", 50), ("b.test", 50)]


def test_f3_2_top_n_fewer_than_n_and_empty() -> None:
    assert top_n({"a.test": 1}, 10) == [("a.test", 1)]
    assert top_n({}, 10) == []
