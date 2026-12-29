"""Owner: SV-UI · Task: T-042 — Pure-Python tests for TodayPresenter (F3.3, F6.2, F6.4, F6.5, NT5)."""

from __future__ import annotations

from ogk_core.i18n.translator import Translator
from ogk_core.protocol import ipc
from tray.windows.today_presenter import TodayPresenter


def _sample_status() -> ipc.StatusUpdate:
    return ipc.StatusUpdate(phase="ACTIVE", remaining_sec=2280, quota_sec=5400, budgets={"games": 900})


def _sample_report() -> ipc.TodayReport:
    return ipc.TodayReport(
        items=[
            ipc.TodayItem(subject="study.example", category="education", seconds=1200),
            ipc.TodayItem(subject="winword.exe", category="education", seconds=600),
            ipc.TodayItem(subject="minecraft.exe", category="games", seconds=1800),
            ipc.TodayItem(subject="custom-app.exe", category="unknown_cat", seconds=780),
        ]
    )


def test_f3_3_today_presenter_aggregates_fixed_order_and_hides_empty_adult() -> None:
    tr = Translator(locale="vi")
    presenter = TodayPresenter(tr)
    presenter.update_status(_sample_status())
    snap = presenter.update_report(_sample_report())

    assert snap.has_items
    assert snap.title == "Hôm nay con đã dùng gì"
    assert snap.summary_text == "Đã dùng 52 / 90 phút hôm nay"
    assert snap.remaining_text == "Còn 38 phút hôm nay"
    assert snap.used_pct == 58
    # Fixed order (no re-sorting) and adult hidden when 0 minutes & no budget.
    assert [row.category for row in snap.rows] == [
        "education",
        "entertainment",
        "social",
        "games",
        "uncategorized",
    ]
    assert not tr.missing


def test_f3_3_today_presenter_budget_and_study_note_vi_en() -> None:
    tr = Translator(locale="vi")
    presenter = TodayPresenter(tr)
    presenter.update_status(_sample_status())
    presenter.update_report(_sample_report())

    rows_vi = {row.category: row for row in presenter.snapshot().rows}
    assert rows_vi["education"].note_text == "Tuyệt vời!"
    assert "study.example, winword.exe" == rows_vi["education"].subjects_text
    assert rows_vi["education"].usage_text == "30 phút"
    # Separate used and left figures — no derived limit.
    assert rows_vi["games"].usage_text == "30 phút · còn 15 phút"
    assert rows_vi["games"].show_bar
    assert rows_vi["uncategorized"].usage_text == "13 phút"
    assert rows_vi["uncategorized"].subjects_text == "custom-app.exe"
    assert not tr.missing

    tr.set_locale("en")
    rows_en = {row.category: row for row in presenter.snapshot().rows}
    assert rows_en["education"].note_text == "Great job!"
    assert rows_en["education"].usage_text == "30 minutes"
    assert rows_en["games"].usage_text == "30 min · 15 min left"
    assert not tr.missing


def test_f3_3_status_only_budget_rounding_exhausted_and_unknown_budget_key() -> None:
    tr = Translator(locale="en")
    presenter = TodayPresenter(tr)
    # Point 1 (status-only, no TodayReport), Point 2 (ceil 20 s -> 1 min), Point 3 (0 s -> 100% full),
    # unknown budget key ("news") folded into uncategorized, adult shown without domain names.
    snap = presenter.update_status(
        ipc.StatusUpdate(
            phase="ACTIVE",
            remaining_sec=1200,
            quota_sec=3600,
            budgets={"games": 20, "adult": 0, "news": 600},
        )
    )
    rows = {row.category: row for row in snap.rows}
    assert rows["games"].usage_text == "1 min left"
    assert not rows["games"].show_bar
    assert rows["adult"].icon_glyph == "info"
    assert rows["adult"].usage_text == "0 min left"
    assert rows["adult"].progress_pct == 100 and rows["adult"].show_bar
    assert rows["adult"].subjects_text == ""
    assert rows["uncategorized"].usage_text == "10 min left"
    assert not rows["uncategorized"].show_bar
    assert not tr.missing

    # Even with TodayReport, adult never displays domain names.
    snap2 = presenter.update_report(
        ipc.TodayReport(items=[ipc.TodayItem(subject="blocked.example", category="adult", seconds=60)])
    )
    rows2 = {row.category: row for row in snap2.rows}
    assert rows2["adult"].subjects_text == ""
    assert rows2["adult"].progress_pct == 100
    assert not tr.missing


def test_f6_2_today_presenter_retranslates_live() -> None:
    tr = Translator(locale="en")
    presenter = TodayPresenter(tr)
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
    assert snap.empty_text == "Chưa có bảng tóm tắt thời gian sử dụng."
    assert len(snap.rows) == 5  # adult hidden when unused
    assert not tr.missing

    # Sentinel quota_sec=10**9 ("no policy") must show loading, not "16666666 minutes"
    presenter.update_status(ipc.StatusUpdate(phase="ACTIVE", remaining_sec=10**9, quota_sec=10**9))
    no_pol = presenter.snapshot()
    assert no_pol.summary_text == tr.t("common.loading")
    assert no_pol.remaining_text == ""
    assert no_pol.used_pct == 0
    assert not tr.missing
