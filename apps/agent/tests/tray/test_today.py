"""Owner: SV-UI · Task: T-042 — Pure-Python tests for TodayPresenter (6 categories, budgets, VI/EN)."""

from __future__ import annotations

from ogk_core.i18n.translator import Translator
from ogk_core.protocol import ipc
from tray.windows.today_presenter import ALL_CATEGORIES, TodayPresenter


def _status() -> ipc.StatusUpdate:
    return ipc.StatusUpdate(phase="ACTIVE", remaining_sec=2280, quota_sec=5400, budgets={"games": 900})


def _report() -> ipc.TodayReport:
    return ipc.TodayReport(
        items=[
            ipc.TodayItem(subject="study.example", category="education", seconds=1200),
            ipc.TodayItem(subject="winword.exe", category="education", seconds=480),
            ipc.TodayItem(subject="minecraft.exe", category="games", seconds=1800),
            ipc.TodayItem(subject="msedge.exe", category="uncategorized", seconds=900),
        ]
    )


def test_f3_3_today_presenter_aggregates_all_six_categories() -> None:
    tr = Translator(locale="vi")
    presenter = TodayPresenter(tr)
    presenter.update_status(_status())
    snap = presenter.update_report(_report())

    assert snap.has_items
    assert snap.title == "Hôm nay em đã dùng gì"
    assert snap.summary_text == "Đã dùng 52 / 90 phút hôm nay"
    assert snap.remaining_text == "Còn 38 phút hôm nay"
    assert snap.used_pct == 58
    assert snap.back_label == "Quay lại"
    assert {row.category for row in snap.rows} == set(ALL_CATEGORIES)
    assert [row.category for row in snap.rows[:3]] == ["games", "education", "uncategorized"]
    assert len(snap.rows) == 6
    assert len({row.icon_glyph for row in snap.rows}) == 6
    assert next(r for r in snap.rows if r.category == "adult").icon_glyph == "🚫"
    assert not tr.missing


def test_f3_3_today_presenter_budget_and_study_note_vi_en() -> None:
    tr = Translator(locale="vi")
    presenter = TodayPresenter(tr)
    presenter.update_status(_status())
    snap_vi = presenter.update_report(_report())

    rows_vi = {row.category: row for row in snap_vi.rows}
    assert "study.example, winword.exe" == rows_vi["education"].subjects_text
    assert rows_vi["education"].usage_text == "28 phút"
    assert rows_vi["education"].note_text == "Tuyệt vời!"
    assert rows_vi["games"].usage_text == "30 / 45 phút (còn 15 phút)"
    assert rows_vi["games"].has_budget
    assert not tr.missing

    tr.set_locale("en")
    snap_en = presenter.snapshot()
    rows_en = {row.category: row for row in snap_en.rows}
    assert rows_en["education"].usage_text == "28 minutes"
    assert rows_en["education"].note_text == "Great job!"
    assert rows_en["games"].usage_text == "30 / 45 min (15 min left)"
    assert snap_en.back_label == "Back"
    assert not tr.missing


def test_f6_2_today_presenter_retranslates_live() -> None:
    tr = Translator(locale="en")
    presenter = TodayPresenter(tr)
    presenter.update_status(_status())
    presenter.update_report(
        ipc.TodayReport(items=[ipc.TodayItem(subject="study.example", category="education", seconds=60)])
    )
    en_rows = {row.category: row for row in presenter.snapshot().rows}
    assert en_rows["education"].usage_text == "1 minute"

    tr.set_locale("vi")
    vi_rows = {row.category: row for row in presenter.snapshot().rows}
    assert vi_rows["education"].usage_text == "1 phút"
    assert not tr.missing


def test_f3_3_today_presenter_empty_state() -> None:
    tr = Translator(locale="vi")
    presenter = TodayPresenter(tr)
    snap = presenter.snapshot()
    assert not snap.has_items
    assert snap.used_pct == 0
    assert snap.empty_text == "Chưa có dữ liệu sử dụng hôm nay."
    assert len(snap.rows) == 6
    assert not tr.missing

    # Sentinel quota_sec=10**9 ("no policy") must show loading, not "16666666 minutes"
    presenter.update_status(ipc.StatusUpdate(phase="ACTIVE", remaining_sec=10**9, quota_sec=10**9))
    no_pol = presenter.snapshot()
    assert no_pol.summary_text == tr.t("common.loading")
    assert no_pol.remaining_text == ""
    assert no_pol.used_pct == 0
    assert not tr.missing
