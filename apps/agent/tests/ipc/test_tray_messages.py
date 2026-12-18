"""Check the usage report at the boundary between the meter and the pipe.

Owner: SV-Client · Task: T-090
"""

import pytest
from ogk_agent.ipc import tray_messages
from ogk_agent.service.bus_messages import ChildRequested, RequestAnswered
from ogk_core.domain.today_usage import MAX_ITEMS, UsageRow
from ogk_core.protocol import ipc


def test_f3_3_report_fits_frame_worst_case() -> None:
    rows = [UsageRow(str(index).zfill(253), "c" * 32, 86400) for index in range(MAX_ITEMS)]
    report = tray_messages.today_report(rows)
    framed = ipc.frame(report)
    assert len(framed) <= ipc.MAX_FRAME
    assert ipc.parse_from_service(framed[4:]) == report
    assert report.items == [
        ipc.TodayItem(subject=row.subject, category=row.category, seconds=row.seconds) for row in rows
    ]
    assert len(report.items) == 50


def test_f3_3_report_for_empty_ledger_has_no_items() -> None:
    assert tray_messages.today_report([]) == ipc.TodayReport(items=[])


def test_f3_3_report_rejects_invalid_rows() -> None:
    with pytest.raises(ValueError, match="subject"):
        tray_messages.today_report([UsageRow("x" * 254, "", 1)])


def test_f3_3_report_rejects_an_oversize_frame() -> None:
    with pytest.raises(ValueError, match="IPC message too large"):
        tray_messages.today_report([UsageRow("界" * 253, "c" * 32, 1)] * 100)


def test_nt3_reason_and_session_survive_the_bridge() -> None:
    request = ipc.ChildRequest(kind="more_time", minutes=15, reason="homework")
    event = tray_messages.bus_event(request, session_id=7)
    assert event == ChildRequested("more_time", "", 15, reason="homework", session_id=7)


def test_nt3_wrong_block_has_no_reason_and_keeps_its_subject() -> None:
    request = ipc.ChildRequest(kind="wrong_block", subject="games.test")
    event = tray_messages.bus_event(request, session_id=3)
    assert event == ChildRequested("wrong_block", "games.test", 0, reason=None, session_id=3)


def test_nt3_request_update_carries_codes_only_and_stays_inside_the_limits() -> None:
    answer = RequestAnswered("r" * 90, "rejected", "wrong_block", "s" * 300, None, "c" * 90, 4)
    update = tray_messages.request_update(answer)
    assert len(update.request_id) == 64 and len(update.subject) == 253 and len(update.reason_code) == 64
    assert ipc.parse_from_service(ipc.frame(update)[4:]) == update
    pending = tray_messages.request_update(RequestAnswered("id", "pending", "more_time", "", 15))
    assert (pending.status, pending.kind, pending.minutes, pending.subject, pending.reason_code) == (
        "pending",
        "more_time",
        15,
        "",
        "",
    )
