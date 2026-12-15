"""Check the usage report at the boundary between the meter and the pipe.

Owner: SV-Client · Task: T-090
"""

import pytest
from ogk_agent.ipc import tray_messages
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
