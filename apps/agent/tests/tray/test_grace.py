"""Owner: SV-UI · Task: T-023 — Pure-Python tests for GracePresenter and TrayPresenter grace/lock flow."""

from __future__ import annotations

from ogk_core.i18n.translator import Translator
from ogk_core.protocol import ipc
from tray.presenter import TrayPresenter
from tray.windows.grace_presenter import GracePresenter


def _grace_msg(
    seconds: int = 60,
    reason_code: str = "budget_exhausted",
    category: str = "games",
    set_by: str = "Mẹ",
    minutes: int | None = 45,
) -> ipc.GraceStart:
    return ipc.GraceStart(
        seconds=seconds,
        decision=ipc.DecisionView(
            kind="quota",
            subject="daily",
            category=category,
            reason_code=reason_code,
            set_by=set_by,
            minutes=minutes,
        ),
    )


def test_f1_4_grace_presenter_counts_down_to_zero() -> None:
    tr = Translator(locale="en")
    now = [100.0]
    presenter = GracePresenter(tr, clock=lambda: now[0])

    snap = presenter.start(_grace_msg(seconds=3))
    assert presenter.active
    assert snap.remaining_sec == 3
    assert snap.total_sec == 3
    assert snap.remaining_pct == 100
    assert "3" in snap.body

    now[0] += 1.0
    assert presenter.tick().remaining_sec == 2
    now[0] += 1.0
    snap_one = presenter.tick()
    assert snap_one.remaining_sec == 1
    assert snap_one.body == "The computer will lock in 1 second."
    now[0] += 1.0
    snap_zero = presenter.tick()
    assert snap_zero.remaining_sec == 0
    assert snap_zero.body == "The computer will lock in 0 seconds."
    assert snap_zero.remaining_pct == 0
    now[0] += 5.0
    assert presenter.tick().remaining_sec == 0

    tr.set_locale("vi")
    presenter.start(_grace_msg(seconds=1))
    assert presenter.snapshot().body == "Máy sẽ khóa sau 1 giây."

    # A stalled UI timer still catches up to monotonic time in a single tick.
    presenter.start(_grace_msg(seconds=60))
    now[0] += 12.0
    assert presenter.tick().remaining_sec == 48

    presenter.stop()
    assert not presenter.active


def test_f6_4_grace_reason_translated_vi_en() -> None:
    tr = Translator(locale="vi")
    presenter = GracePresenter(tr)

    snap_vi = presenter.start(_grace_msg(reason_code="budget_exhausted", category="games", set_by="Mẹ", minutes=45))
    assert "Trò chơi" in snap_vi.reason
    assert "45" in snap_vi.reason
    assert "Mẹ" in snap_vi.reason
    assert not tr.missing

    tr.set_locale("en")
    snap_en = presenter.snapshot()
    assert "Games" in snap_en.reason
    assert "45" in snap_en.reason
    assert "Mẹ" in snap_en.reason
    assert not tr.missing

    snap_sched = presenter.start(_grace_msg(reason_code="schedule_closed", set_by="Bố", minutes=None))
    assert "Bố" in snap_sched.reason
    assert not tr.missing

    for loc, expected_anon in (
        ("vi", "Bây giờ là giờ nghỉ theo lịch."),
        ("en", "It's a break time on your schedule."),
    ):
        tr.set_locale(loc)
        snap_anon = presenter.start(_grace_msg(reason_code="schedule_closed", category="", set_by="", minutes=None))
        assert snap_anon.reason == expected_anon
        assert not tr.missing, (loc, tr.missing)

    for code in ("quota_exhausted", "parent_lock", "degraded_night"):
        for loc in ("vi", "en"):
            tr.set_locale(loc)
            snap = presenter.start(_grace_msg(reason_code=code, category="", set_by="", minutes=None))
            assert not snap.reason.startswith("reason.")
            assert not tr.missing, (loc, code, tr.missing)


def test_f6_2_grace_retranslate_keeps_countdown() -> None:
    tr = Translator(locale="vi")
    now = [0.0]
    presenter = GracePresenter(tr, clock=lambda: now[0])
    presenter.start(_grace_msg(seconds=60))

    now[0] += 17.0
    presenter.tick()

    vi_snap = presenter.snapshot()
    assert vi_snap.remaining_sec == 43
    assert vi_snap.title == "Lưu bài nhé!"
    assert "43" in vi_snap.body
    assert vi_snap.done_label == "Con lưu bài xong rồi"
    assert vi_snap.more_time_label == "Xin thêm giờ"
    assert "43s" in vi_snap.compact_countdown
    assert vi_snap.minimize_tip == "Thu gọn"
    assert vi_snap.expand_tip == "Mở rộng"

    tr.set_locale("en")
    en_snap = presenter.snapshot()
    assert en_snap.remaining_sec == 43
    assert en_snap.title == "Save your work!"
    assert "43" in en_snap.body
    assert en_snap.done_label == "I've saved my work"
    assert en_snap.more_time_label == "Ask for more time"
    assert "43s" in en_snap.compact_countdown
    assert en_snap.minimize_tip == "Minimize"
    assert en_snap.expand_tip == "Expand"
    assert not tr.missing


def test_f1_4_tray_presenter_emits_grace_and_lock_effects() -> None:
    tr = Translator(locale="en")
    tray = TrayPresenter(tr)
    msg = _grace_msg(seconds=60)

    grace_effect = tray.handle(msg)
    assert grace_effect is not None
    assert grace_effect.grace == msg
    assert not grace_effect.close_grace
    assert tray.phase == "GRACE"

    lock_effect = tray.handle(ipc.LockNow(decision=msg.decision))
    assert lock_effect is not None
    assert lock_effect.close_grace
    assert lock_effect.grace is None
    assert tray.phase == "LOCKED"

    # Extra time approved: StatusUpdate leaving GRACE must close the grace card.
    tray.handle(msg)
    assert tray.phase == "GRACE"
    status_effect = tray.handle(ipc.StatusUpdate(phase="ACTIVE", remaining_sec=900, quota_sec=5400))
    assert status_effect is not None and status_effect.close_grace
    assert tray.phase == "ACTIVE"

    # Overlay lock messages (real ipc.ShowLockScreen / ipc.ClearLockScreen) must close grace and reset phase.
    tray.handle(msg)
    show_eff = tray.handle(ipc.ShowLockScreen(generation=1, decision=msg.decision))
    assert show_eff is not None and show_eff.close_grace
    assert tray.phase == "LOCKED"

    clear_eff = tray.handle(ipc.ClearLockScreen(generation=1))
    assert clear_eff is not None and clear_eff.close_grace
    assert tray.phase == "IDLE"
