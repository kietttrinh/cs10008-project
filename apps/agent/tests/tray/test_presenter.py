"""Owner: SV-UI · Task: T-016 — tray presenter logic without Qt (NT1, NT3, NT5, F1.4, F6.x)."""

from ogk_core.i18n.translator import Translator
from ogk_core.protocol import ipc
from tray.presenter import TrayPresenter


def _status(remaining_sec: int, quota_sec: int = 5400) -> ipc.StatusUpdate:
    return ipc.StatusUpdate(phase="ACTIVE", remaining_sec=remaining_sec, quota_sec=quota_sec)


def test_nt1_tooltip_shows_remaining_minutes_vi_en():
    for loc, expected in (("vi", "Còn 42 phút hôm nay"), ("en", "42 minutes left today")):
        effect = TrayPresenter(Translator(locale=loc)).handle(_status(41 * 60 + 1))
        assert effect is not None and effect.tooltip == expected


def test_f6_5_tooltip_plural_en_one_vs_other():
    p = TrayPresenter(Translator(locale="en"))
    p.handle(_status(60))
    assert p.tooltip() == "1 minute left today"
    p.handle(_status(300))
    assert p.tooltip() == "5 minutes left today"


def test_nt1_startup_toast_shown_once():
    p = TrayPresenter(Translator(locale="vi"))
    first, second = p.handle(_status(3000)), p.handle(_status(2940))
    assert first is not None and first.toast == ("OGK", "OGK đang bật. Bố mẹ đã đặt 90 phút mỗi ngày.")
    assert second is not None and second.toast is None


def test_f1_4_warn_toast_10_5_1():
    p = TrayPresenter(Translator(locale="en"))
    for minutes, text in (
        (10, "10 minutes left for today."),
        (5, "5 minutes left for today."),
        (1, "1 minute left for today."),
    ):
        effect = p.handle(ipc.Warn(minutes_left=minutes))
        assert effect is not None and effect.toast == ("OGK", text)


def test_nt3_nt5_menu_labels_complete_and_translated():
    labels = TrayPresenter(Translator(locale="vi")).menu_labels()
    assert set(labels) == {
        "today",
        "rules",
        "changes",
        "more_time",
        "wrong_block",
        "language",
        "lang_vi",
        "lang_en",
        "lang_short_vi",
        "lang_short_en",
    }
    assert labels["more_time"] == "Xin thêm giờ"
    assert labels["lang_vi"] == "Tiếng Việt" and labels["lang_en"] == "English"
    assert labels["lang_short_vi"] == "VI" and labels["lang_short_en"] == "EN"


def test_f6_2_labels_change_after_set_locale():
    tr = Translator(locale="vi")
    p = TrayPresenter(tr)
    assert p.menu_labels()["today"] == "Hôm nay em đã dùng gì"
    tr.set_locale("en")
    assert p.menu_labels()["today"] == "What I used today"


def test_f6_6_no_missing_keys():
    for loc in ("vi", "en"):
        tr = Translator(locale=loc)
        p = TrayPresenter(tr)
        p.handle(_status(600))
        p.handle(ipc.Warn(minutes_left=5))
        p.menu_labels()
        assert not tr.missing, (loc, tr.missing)


def test_other_messages_have_no_effect_yet():
    d = ipc.DecisionView(
        kind="domain", subject="example-game.test", reason_code="category_blocked", category="games", set_by="Me"
    )
    assert TrayPresenter(Translator()).handle(ipc.ShowBlocked(decision=d)) is None


def test_nt1_popup_snapshot_before_and_after_status():
    for loc, expected_used, expected_badge in (
        ("vi", "Đã dùng 48 / 90 phút hôm nay", "🟢 Đang dùng máy"),
        ("en", "Used 48 of 90 minutes today", "🟢 Ready to use"),
    ):
        tr = Translator(locale=loc)
        p = TrayPresenter(tr)
        initial = p.popup_snapshot()
        assert initial.headline == tr.t("common.loading")
        assert initial.subtext == tr.t("common.loading") and initial.remaining_pct == 100
        assert p.tooltip() == tr.t("common.loading")

        # Sentinel quota_sec=10**9 ("no policy") must also show loading, not "16666666 minutes"
        no_policy_eff = p.handle(_status(10**9, quota_sec=10**9))
        assert no_policy_eff is not None and no_policy_eff.toast is None
        assert no_policy_eff.tooltip == tr.t("common.loading")
        assert p.popup_snapshot().headline == tr.t("common.loading")

        p.handle(_status(42 * 60, quota_sec=90 * 60))
        snap = p.popup_snapshot()
        assert snap.phase_badge == expected_badge
        assert snap.subtext == expected_used
        assert snap.remaining_pct == 47
        assert not tr.missing, (loc, tr.missing)


def test_f3_3_popup_segments_split_study_play_other():
    tr = Translator(locale="vi")
    p = TrayPresenter(tr)
    p.handle(ipc.StatusUpdate(phase="ACTIVE", remaining_sec=660, quota_sec=5400, budgets={"games": 900}))
    # Breakdown stays hidden until TodayReport arrives; budgets are shown as received.
    before_today = p.popup_snapshot()
    assert before_today.segments == ()
    assert before_today.budget_labels == ("⏱ Trò chơi: còn 15p",)

    p.handle(
        ipc.TodayReport(
            items=[
                ipc.TodayItem(subject="study.example", category="education", seconds=2400),
                ipc.TodayItem(subject="minecraft.exe", category="games", seconds=1800),
                ipc.TodayItem(subject="msedge.exe", category="uncategorized", seconds=540),
            ]
        )
    )
    snap = p.popup_snapshot()
    assert [(s.kind, s.minutes, s.limit_minutes, s.permille) for s in snap.segments] == [
        ("study", 40, None, 444),
        ("play", 30, None, 333),
        ("other", 9, None, 100),
    ]
    assert snap.segments[0].label == "📚 Học tập: 40p"
    assert snap.segments[1].label == "🎮 Chơi: 30p"
    assert snap.remaining_label == "⚪ Còn lại: 11p"

    tr.set_locale("en")
    en_snap = p.popup_snapshot()
    assert en_snap.segments[0].label == "📚 Study: 40m"
    assert en_snap.segments[1].label == "🎮 Play: 30m"
    assert en_snap.budget_labels == ("⏱ Games: 15m left",)
    assert en_snap.remaining_label == "⚪ Remaining: 11m"
    assert not tr.missing
