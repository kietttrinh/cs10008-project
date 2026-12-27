"""Pure-Python unit tests for RulesPresenter (NT5, NT4, F6).

Owner: SV-UI · Task: T-115
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

from ogk_core.domain.schedule import Schedule
from ogk_core.i18n.translator import Translator
from ogk_core.protocol import ipc
from tray.windows.rules_presenter import RulesPresenter

_VN_TZ = timezone(timedelta(hours=7))


def _sample_summary(
    *,
    weekday_b64: str | None = None,
    weekend_b64: str | None = None,
    set_by: str = "Mẹ",
    sites: list[ipc.RuleItemView] | None = None,
    apps: list[ipc.RuleItemView] | None = None,
    sites_hidden: int = 0,
    apps_hidden: int = 0,
) -> ipc.RulesSummary:
    wd = weekday_b64 or Schedule.all_closed().with_range(0, 7 * 60, 21 * 60, True).to_b64()
    we = weekend_b64 or Schedule.all_open().to_b64()
    return ipc.RulesSummary(
        quota_weekday_min=90,
        quota_weekend_min=150,
        weekday_b64=wd,
        weekend_b64=we,
        category_budgets={"games": 45, "education": None},
        category_verdicts={"education": "allow", "games": "limit", "adult": "block"},
        safesearch="strict",
        set_by=set_by,
        updated_at=datetime(2026, 4, 15, 12, 30, tzinfo=UTC),
        sites=sites or [],
        apps=apps or [],
        sites_hidden=sites_hidden,
        apps_hidden=apps_hidden,
    )


def test_nt5_rules_presenter_loading_and_waiting_timeout() -> None:
    tr = Translator(locale="vi")
    p = RulesPresenter(tr, display_tz=_VN_TZ)

    snap_initial = p.snapshot()
    assert not snap_initial.has_rules
    assert snap_initial.empty_text == tr.t("common.loading")

    snap_timeout = p.mark_wait_timeout()
    assert not snap_timeout.has_rules
    assert snap_timeout.empty_text == tr.t("rules.waiting")

    # Receiving a RulesSummary clears the waiting state
    snap_loaded = p.update(_sample_summary())
    assert snap_loaded.has_rules
    assert p.loaded is True
    assert not tr.missing


def test_nt5_rules_presenter_renders_quotas_categories_safesearch_vi_en() -> None:
    tr = Translator(locale="vi")
    p = RulesPresenter(tr, display_tz=_VN_TZ)
    snap_vi = p.update(_sample_summary())

    assert snap_vi.title == "Luật của bố mẹ"
    assert snap_vi.back_label == "Quay lại"
    assert "Mẹ" in snap_vi.meta_text and "2026-04-15 19:30" in snap_vi.meta_text
    assert "90" in snap_vi.weekday_quota_text
    assert "150" in snap_vi.weekend_quota_text
    assert snap_vi.safesearch_value == tr.t("changes.safesearch.strict")
    cats_vi = {row.category: row for row in snap_vi.category_rows}
    assert cats_vi["games"].verdict_code == "limit"
    assert "45" in cats_vi["games"].budget_text
    assert cats_vi["adult"].verdict_code == "block"
    assert cats_vi["education"].verdict_code == "allow"
    assert cats_vi["education"].budget_text == "Không giới hạn riêng"
    assert not tr.missing

    tr.set_locale("en")
    snap_en = p.snapshot()
    assert snap_en.title == "My parents' rules"
    assert snap_en.back_label == "Back"
    assert "Mẹ" in snap_en.meta_text
    assert snap_en.safesearch_value == tr.t("changes.safesearch.strict")
    cats_en = {row.category: row for row in snap_en.category_rows}
    assert cats_en["games"].verdict_label == "Limited"
    assert cats_en["adult"].verdict_label == "Blocked"
    assert cats_en["education"].budget_text == "No separate limit"
    assert not tr.missing


def test_nt5_rules_presenter_decodes_schedule_ranges_and_edge_cases() -> None:
    wd = Schedule.all_closed().with_range(0, 7 * 60, 11 * 60 + 30, True).with_range(0, 14 * 60, 21 * 60, True)
    we = Schedule.all_open()
    tr = Translator(locale="en")
    p = RulesPresenter(tr, display_tz=_VN_TZ)
    snap = p.update(_sample_summary(weekday_b64=wd.to_b64(), weekend_b64=we.to_b64(), set_by=""))

    assert "System" in snap.meta_text
    assert len(snap.schedule_rows) == 7
    assert snap.schedule_rows[0].hours_text == "07:00–11:30, 14:00–21:00"
    assert snap.schedule_rows[1].hours_text == "Closed all day"
    assert snap.schedule_rows[5].hours_text == "All day"
    assert snap.schedule_rows[6].hours_text == "All day"
    assert not tr.missing


def test_nt5_rules_presenter_unknown_category_and_bad_schedule_fallback() -> None:
    bad_b64 = "!" * 56
    tr = Translator(locale="en")
    p = RulesPresenter(tr, display_tz=_VN_TZ)
    summary = _sample_summary(
        weekday_b64=bad_b64,
        weekend_b64=bad_b64,
        sites=[
            ipc.RuleItemView(subject="a" * 80 + ".example", category="weird_cat", verdict="block"),
        ],
    )
    snap = p.update(summary)
    assert snap.schedule_rows == ()
    assert len(snap.site_rows) == 1
    assert snap.site_rows[0].category_label == "Uncategorized"
    assert snap.site_rows[0].subject.endswith("…")
    assert len(snap.site_rows[0].subject) == 60
    assert not tr.missing


def test_nt5_rules_presenter_items_and_hidden_counts() -> None:
    tr = Translator(locale="en")
    p = RulesPresenter(tr, display_tz=_VN_TZ)
    summary = _sample_summary(
        sites=[
            ipc.RuleItemView(subject="example-game.test", category="games", verdict="block"),
            ipc.RuleItemView(subject="study.example", category="education", verdict="allow"),
        ],
        apps=[
            ipc.RuleItemView(subject="minecraft.exe", category="games", verdict="limit"),
        ],
        sites_hidden=3,
        apps_hidden=1,
    )
    snap = p.update(summary)
    assert [r.subject for r in snap.site_rows] == ["example-game.test", "study.example"]
    assert snap.site_rows[0].verdict_code == "block"
    assert snap.site_rows[1].verdict_code == "allow"
    assert [r.subject for r in snap.app_rows] == ["minecraft.exe"]
    assert "3" in snap.sites_hidden_text
    assert "1" in snap.apps_hidden_text
    assert not tr.missing
