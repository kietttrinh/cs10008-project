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
    sanitize_subject,
)


def test_nt3_request_presenter_builds_valid_more_time_and_wrong_block() -> None:
    tr = Translator(locale="vi")
    p = RequestPresenter(tr)

    snap = p.open("more_time")
    assert snap.kind == "more_time"
    assert snap.can_send is True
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

    # Re-opening while more_time is still pending keeps the pending lock (only 1 at a time)
    reopened = p.open("more_time")
    assert reopened.status_kind == "pending"
    assert reopened.can_send is False
    assert reopened.inputs_enabled is False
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

    # wrong_block mode enforces sanitized non-empty subject, shows success note, and resets input
    wb = p.open("wrong_block", subject="  study.example\r\n ")
    assert wb.kind == "wrong_block"
    assert wb.subject == "study.example"
    assert wb.can_send is True
    req_wb, wb_after = p.submit()
    assert req_wb == ipc.ChildRequest(kind="wrong_block", subject="study.example", minutes=0, reason=None)
    assert wb_after.status_kind == "sent"
    assert "study.example" in wb_after.status_text
    assert wb_after.subject == ""
    assert wb_after.inputs_enabled is True
    assert wb_after.can_send is False
    assert not tr.missing


def test_nt3_request_presenter_rejects_empty_and_double_submit() -> None:
    tr = Translator(locale="en")
    p = RequestPresenter(tr)

    # Empty or control-chars-only subject cannot be submitted in wrong_block mode
    snap = p.open("wrong_block")
    assert snap.can_send is False
    req_none, _ = p.submit()
    assert req_none is None

    snap_ctrl = p.set_subject(" \r\n\t\x00\x7f ")
    assert snap_ctrl.subject == ""
    assert snap_ctrl.can_send is False
    assert p.build_request() is None

    # Double-submit prevention in more_time mode
    p.open("more_time")
    first_req, after_first = p.submit()
    assert first_req is not None
    assert after_first.can_send is False
    second_req, _ = p.submit()
    assert second_req is None

    # Control, C1, BiDi override, and Unicode separator chars stripped and truncated to 253 chars
    assert sanitize_subject("a\nb\rc\x07\x85\u202e\u2028\u2029\u2066" + "x" * 300) == ("abc" + "x" * 250)


def test_nt3_request_presenter_isolates_wrong_block_and_more_time_state() -> None:
    tr = Translator(locale="en")
    p = RequestPresenter(tr)

    # 1) Submit more_time -> pending
    p.open("more_time")
    req, _ = p.submit()
    assert req is not None and p.more_time_pending is True

    # 2) Receiving a wrong_block update (with explicit kind OR inferred kind=None + subject)
    #    must NOT unlock more_time_pending or leak its banner into more_time view.
    p.apply_update(ipc.RequestUpdate(request_id="w1", status="approved", kind="wrong_block", subject="study.example"))
    assert p.more_time_pending is True
    p.apply_update(ipc.RequestUpdate(request_id="w2", status="approved", kind=None, minutes=None, subject="a.example"))
    assert p.more_time_pending is True

    mt_snap = p.open("more_time")
    assert mt_snap.status_kind == "pending"
    assert mt_snap.can_send is False
    assert "Waiting" in mt_snap.status_text

    # 3) In wrong_block mode, typing a new subject clears any stale update banner
    p.open("wrong_block")
    wb_updated = p.apply_update(
        ipc.RequestUpdate(request_id="w3", status="approved", kind="wrong_block", subject="old.example")
    )
    assert wb_updated.status_kind == "approved"
    wb_typing = p.set_subject("new.example")
    assert wb_typing.status_kind == ""
    assert wb_typing.status_text == ""
    assert wb_typing.can_send is True


def test_nt3_request_update_formatting_and_sanitization() -> None:
    for loc in ("vi", "en"):
        tr = Translator(locale=loc)
        pending = format_update_message(tr, ipc.RequestUpdate(request_id="r0", status="pending"))
        approved_1 = format_update_message(tr, ipc.RequestUpdate(request_id="r1", status="approved", minutes=1))
        approved_15 = format_update_message(tr, ipc.RequestUpdate(request_id="r2", status="approved", minutes=15))
        approved_zero = format_update_message(
            tr, ipc.RequestUpdate(request_id="r3", status="approved", minutes=0, subject="  study.example\r\n")
        )
        approved_neg = format_update_message(tr, ipc.RequestUpdate(request_id="r4", status="approved", minutes=-5))
        rejected = format_update_message(tr, ipc.RequestUpdate(request_id="r5", status="rejected"))

        assert pending and not pending.startswith("request.")
        assert "1" in approved_1 and "15" in approved_15
        assert "study.example" in approved_zero and "\n" not in approved_zero and "\r" not in approved_zero
        assert "+0" not in approved_zero and "-5" not in approved_neg
        assert rejected and not rejected.startswith("request.")
        if loc == "en":
            assert "1 minute!" in approved_1
            assert "15 minutes!" in approved_15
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

    tr.set_locale("en")
    en_snap = p.snapshot()
    assert en_snap.title == "Ask for more time"
    assert en_snap.selected_minutes == 45
    assert en_snap.selected_reason == "other"
    assert en_snap.status_kind == "pending"
    assert en_snap.can_send is False
    assert "Waiting" in en_snap.status_text
    assert not tr.missing


def test_nt3_tray_presenter_handles_request_update_toast() -> None:
    tr = Translator(locale="en")
    tp = TrayPresenter(tr)

    eff_pending = tp.handle(ipc.RequestUpdate(request_id="r1", status="pending"))
    assert eff_pending is not None
    assert eff_pending.toast is None  # no redundant Windows toast for pending
    assert eff_pending.request_update is not None and eff_pending.request_update.status == "pending"

    eff_approved = tp.handle(ipc.RequestUpdate(request_id="r1", status="approved", minutes=15))
    assert eff_approved is not None
    assert eff_approved.toast == ("OGK", "Your parents approved +15 minutes!")
    assert eff_approved.request_update is not None

    eff_rejected = tp.handle(ipc.RequestUpdate(request_id="r2", status="rejected"))
    assert eff_rejected is not None
    assert eff_rejected.toast == ("OGK", "Your parents did not approve this request right now.")
    assert not tr.missing
