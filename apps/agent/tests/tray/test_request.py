"""Owner: SV-UI · Task: T-049 — Pure-Python tests for RequestPresenter and RequestUpdate (NT3, F6.2, F6.5)."""

from __future__ import annotations

from ogk_core.i18n.translator import Translator
from ogk_core.protocol import ipc
from tray.presenter import TrayPresenter
from tray.windows.request_presenter import (
    MINUTE_PRESETS,
    REASONS,
    RequestPresenter,
    format_update_message,
    is_valid_subject,
    sanitize_subject,
)


def test_nt3_request_presenter_builds_valid_more_time_and_wrong_block() -> None:
    tr = Translator(locale="vi")
    p = RequestPresenter(tr)

    snap = p.open("more_time")
    assert snap.kind == "more_time"
    assert snap.can_send is True
    assert snap.cancel_label == "Hủy"
    assert snap.selected_minutes == 15
    assert snap.selected_reason == "homework"
    assert [m for m, _ in snap.minute_options] == list(MINUTE_PRESETS)
    assert [r for r, _ in snap.reason_options] == list(REASONS)

    p.set_minutes(30)
    p.set_reason("unfinished")
    req, after = p.submit()
    assert req == ipc.ChildRequest(kind="more_time", minutes=30, reason="unfinished")
    assert after.status_kind == "pending"
    assert after.can_send is False
    assert after.inputs_enabled is False
    assert after.cancel_label == "Đóng"

    # Re-opening while more_time is still pending keeps the pending lock (only 1 at a time)
    reopened = p.open("more_time")
    assert reopened.status_kind == "pending"
    assert reopened.can_send is False
    assert reopened.inputs_enabled is False
    assert reopened.cancel_label == "Đóng"
    assert p.submit()[0] is None

    # Once parent approves/rejects, more_time unlocks and clamps out-of-range minutes to 1..120
    p.apply_update(ipc.RequestUpdate(request_id="r1", status="approved", kind="more_time", minutes=30))
    p.open("more_time")
    p.set_minutes(0)
    req_min, _ = p.submit()
    assert req_min is not None and req_min.minutes == 1 and req_min.reason is not None

    p.apply_update(ipc.RequestUpdate(request_id="r2", status="rejected", kind="more_time"))
    p.open("more_time")
    p.set_minutes(999)
    req_max, _ = p.submit()
    assert req_max is not None and req_max.minutes == 120

    # wrong_block mode enforces bare hostname or *.exe, shows success note, switches button to Close, and resets input
    wb = p.open("wrong_block", subject="  Study.Example\r\n ")
    assert wb.kind == "wrong_block"
    assert wb.subject == "Study.Example"
    assert wb.can_send is True
    assert wb.cancel_label == "Hủy"
    req_wb, wb_after = p.submit()
    assert req_wb == ipc.ChildRequest(kind="wrong_block", subject="study.example", minutes=0, reason=None)
    assert wb_after.status_kind == "sent"
    assert "study.example" in wb_after.status_text
    assert wb_after.subject == ""
    assert wb_after.inputs_enabled is True
    assert wb_after.can_send is False
    assert wb_after.cancel_label == "Đóng"
    assert not tr.missing


def test_nt3_request_presenter_rejects_urls_free_text_and_double_submit() -> None:
    tr = Translator(locale="en")
    p = RequestPresenter(tr)

    # Bare domains and strict_exe names are accepted; URLs, paths, spaces, non-ASCII, and punctuation are rejected
    assert is_valid_subject("study.example") is True
    assert is_valid_subject("sub.school.edu.vn") is True
    assert is_valid_subject("calc.exe") is True
    assert is_valid_subject("Minecraft_1.2-beta.EXE") is True
    for bad in (
        "",
        " \r\n\t\x00\x7f ",
        "https://study.example/page?x=1#top",
        "study.example/path",
        "please unblock this site",
        "user@study.example",
        "localhost",
        r"C:\Windows\notepad.exe",
        "a,b.exe",
        "a@b.exe",
        ".hidden.exe",
        "-flag.exe",
        "tệp.exe",
        "\u212a.exe",
    ):
        assert is_valid_subject(bad) is False, bad

    snap = p.open("wrong_block")
    assert snap.can_send is False
    assert snap.subject_hint == ""
    assert p.submit()[0] is None

    url_snap = p.set_subject("https://study.example/homework?id=1")
    assert url_snap.can_send is False
    assert url_snap.subject_hint != ""
    assert p.build_request() is None

    exe_snap = p.set_subject("calc.exe")
    assert exe_snap.can_send is True
    assert exe_snap.subject_hint == ""
    assert p.build_request() == ipc.ChildRequest(kind="wrong_block", subject="calc.exe", minutes=0, reason=None)

    # Double-submit prevention in more_time mode
    p.open("more_time")
    first_req, after_first = p.submit()
    assert first_req is not None
    assert after_first.can_send is False
    assert p.submit()[0] is None

    # Control, C1, BiDi override, and Unicode separator chars stripped and truncated to 253 chars
    assert sanitize_subject("a\nb\rc\x07\x85\u202e\u2028\u2029\u2066" + "x" * 300) == ("abc" + "x" * 250)
    assert not tr.missing


def test_nt3_request_presenter_pending_ttl_disconnect_and_request_id_matching() -> None:
    now = [100.0]
    tr = Translator(locale="en")
    p = RequestPresenter(tr, clock=lambda: now[0], ack_ttl_sec=60.0)

    # 1) Submit more_time -> pending lock with TTL
    p.open("more_time")
    req, _ = p.submit()
    assert req is not None and p.more_time_pending is True

    # 2) Updates with kind=None or wrong_block must NEVER unlock more_time_pending
    p.apply_update(ipc.RequestUpdate(request_id="k0", status="rejected", kind=None))
    assert p.more_time_pending is True
    p.apply_update(ipc.RequestUpdate(request_id="k1", status="approved", kind=None, minutes=15))
    assert p.more_time_pending is True
    p.apply_update(ipc.RequestUpdate(request_id="w1", status="approved", kind="wrong_block", subject="study.example"))
    assert p.more_time_pending is True

    # 3) Server binds request_id on pending; a replayed/old request_id cannot unlock it
    p.apply_update(ipc.RequestUpdate(request_id="req-new", status="pending", kind="more_time"))
    p.apply_update(ipc.RequestUpdate(request_id="req-old", status="approved", kind="more_time", minutes=15))
    assert p.more_time_pending is True
    p.apply_update(ipc.RequestUpdate(request_id="req-new", status="approved", kind="more_time", minutes=15))
    assert p.more_time_pending is False

    # 4) Pending TTL expiry unlocks with a helpful timeout hint
    p.open("more_time")
    p.submit()
    assert p.more_time_pending is True
    now[0] += 59.0
    assert p.check_timeout() is None
    now[0] += 2.0
    timed_out = p.check_timeout()
    assert timed_out is not None
    assert p.more_time_pending is False
    assert timed_out.status_kind == "timeout"
    assert timed_out.can_send is True
    assert "No reply yet" in timed_out.status_text

    # 5) Bridge disconnect releases pending lock immediately and clears stale pending banner
    p.submit()
    assert p.more_time_pending is True
    p.apply_update(ipc.RequestUpdate(request_id="req-disc", status="pending", kind="more_time"))
    disconnected = p.on_disconnected()
    assert p.more_time_pending is False
    assert disconnected.can_send is True
    assert disconnected.inputs_enabled is True
    assert disconnected.status_kind == ""

    # 6) Send failure releases lock and shows retryable error
    p.submit()
    assert p.more_time_pending is True
    failed = p.mark_send_failed("more_time")
    assert p.more_time_pending is False
    assert failed.can_send is True
    assert failed.status_kind == "error"
    assert "Cannot reach OGK" in failed.status_text
    assert not tr.missing


def test_nt3_request_update_formatting_and_sanitization() -> None:
    for loc in ("vi", "en"):
        tr = Translator(locale=loc)
        pending = format_update_message(tr, ipc.RequestUpdate(request_id="r0", status="pending"))
        approved_1 = format_update_message(tr, ipc.RequestUpdate(request_id="r1", status="approved", minutes=1))
        approved_15 = format_update_message(tr, ipc.RequestUpdate(request_id="r2", status="approved", minutes=15))
        approved_1200 = format_update_message(tr, ipc.RequestUpdate(request_id="r6", status="approved", minutes=1200))
        approved_zero = format_update_message(
            tr, ipc.RequestUpdate(request_id="r3", status="approved", minutes=0, subject="  study.example\r\n")
        )
        approved_neg = format_update_message(tr, ipc.RequestUpdate(request_id="r4", status="approved", minutes=-5))
        rejected = format_update_message(tr, ipc.RequestUpdate(request_id="r5", status="rejected"))

        assert pending and not pending.startswith("request.")
        assert "1" in approved_1 and "15" in approved_15
        assert tr.number(1200) in approved_1200
        assert "study.example" in approved_zero and "\n" not in approved_zero and "\r" not in approved_zero
        assert "+0" not in approved_zero and "-5" not in approved_neg
        assert rejected and not rejected.startswith("request.")
        if loc == "en":
            assert "1 minute!" in approved_1
            assert "15 minutes!" in approved_15
        assert not tr.missing, (loc, tr.missing)


def test_nt3_request_update_maps_reason_codes_with_safe_fallback() -> None:
    codes = ("refused", "expired", "unsent", "not_blocked", "rate_limited", "unavailable", "not_applied")
    for loc in ("vi", "en"):
        tr = Translator(locale=loc)
        fallback = format_update_message(tr, ipc.RequestUpdate(request_id="r0", status="rejected", reason_code=""))
        unknown = format_update_message(
            tr, ipc.RequestUpdate(request_id="r1", status="rejected", reason_code="future_unknown_code")
        )
        assert unknown == fallback
        for code in codes:
            msg = format_update_message(tr, ipc.RequestUpdate(request_id="r", status="rejected", reason_code=code))
            assert msg and not msg.startswith("request."), (loc, code, msg)
            if code != "refused":
                assert msg != fallback, (loc, code, msg)
        assert not tr.missing, (loc, tr.missing)


def test_f6_2_request_presenter_retranslates_live_preserving_selection() -> None:
    tr = Translator(locale="vi")
    p = RequestPresenter(tr)
    p.open("more_time")
    p.set_minutes(45)
    p.set_reason("other")
    req, vi_snap = p.submit()
    assert req is not None
    assert vi_snap.title == "Xin thêm giờ"
    assert vi_snap.selected_minutes == 45
    assert vi_snap.selected_reason == "other"
    assert vi_snap.status_kind == "pending"
    assert "Bố mẹ" in vi_snap.subtitle

    tr.set_locale("en")
    en_snap = p.snapshot()
    assert en_snap.title == "Ask for more time"
    assert "parents" in en_snap.subtitle.lower()
    assert en_snap.selected_minutes == 45
    assert en_snap.selected_reason == "other"
    assert en_snap.status_kind == "pending"
    assert en_snap.can_send is False
    assert "Waiting" in en_snap.status_text
    assert not tr.missing


def test_nt3_tray_presenter_handles_request_update_toast() -> None:
    tr = Translator(locale="en")
    tp = TrayPresenter(tr)

    eff_pending = tp.handle(ipc.RequestUpdate(request_id="r1", status="pending", kind="more_time"))
    assert eff_pending is not None
    assert eff_pending.toast is None  # no redundant Windows toast for pending
    assert eff_pending.request_update is not None and eff_pending.request_update.status == "pending"

    eff_approved = tp.handle(ipc.RequestUpdate(request_id="r1", status="approved", kind="more_time", minutes=15))
    assert eff_approved is not None
    assert eff_approved.toast == ("OGK", "Your parents approved +15 minutes!")
    assert eff_approved.request_update is not None

    eff_rejected = tp.handle(ipc.RequestUpdate(request_id="r2", status="rejected", kind="more_time"))
    assert eff_rejected is not None
    assert eff_rejected.toast == ("OGK", "Your parents did not approve this request right now.")
    assert not tr.missing


def test_nt3_more_time_waits_as_long_as_the_server_keeps_it() -> None:
    """T-127: 2 minutes for the service to confirm, then the server's 30 minutes plus 2 for its worker."""
    now = [0.0]
    p = RequestPresenter(Translator(locale="vi"), clock=lambda: now[0])
    p.open("more_time")
    p.submit()
    now[0] = 5.0
    p.apply_update(ipc.RequestUpdate(request_id="r1", status="pending", kind="more_time"))
    now[0] = 240.0  # minute 4: the form used to say "send again" by now
    assert p.check_timeout() is None
    assert p.open("more_time").can_send is False
    answered = p.apply_update(ipc.RequestUpdate(request_id="r1", status="approved", kind="more_time", minutes=15))
    assert (answered.status_kind, answered.can_send) == ("approved", True)

    p.open("more_time")
    p.submit()
    p.apply_update(ipc.RequestUpdate(request_id="r2", status="pending", kind="more_time"))
    now[0] = 240.0 + 32 * 60 - 1
    assert p.check_timeout() is None
    now[0] += 2.0
    timed_out = p.check_timeout()
    assert timed_out is not None and timed_out.status_kind == "timeout" and timed_out.can_send is True


def test_nt3_unconfirmed_more_time_unlocks_after_two_minutes() -> None:
    now = [0.0]
    p = RequestPresenter(Translator(locale="vi"), clock=lambda: now[0])
    p.open("more_time")
    p.submit()
    now[0] = 119.0
    assert p.check_timeout() is None
    now[0] = 121.0
    assert p.check_timeout() is not None
