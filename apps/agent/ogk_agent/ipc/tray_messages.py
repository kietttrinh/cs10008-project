"""Translate between the agent's internal events and the tray contract (`ipc.py`).

Pure functions, no I/O. Only codes and parameters cross the pipe: the tray turns them into
Vietnamese or English text itself.

Owner: SV-Client · Task: T-015, T-090
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Literal

from ogk_core.domain.today_usage import UsageRow
from ogk_core.protocol import ipc

from ogk_agent.service.bus_messages import (
    ChildRequested,
    ForegroundReported,
    LockShown,
    RequestAnswered,
    UserInput,
)

DecisionKind = Literal["app", "domain", "schedule", "quota"]

# The length limits of `ipc.DecisionView`. A longer value is cut: an explanation that is
# slightly shortened is better than a block the child is never told about (NT4).
_SUBJECT_MAX = 253
_CODE_MAX = 64
_CATEGORY_MAX = 32
_REQUEST_ID_MAX = 64
_MAX_WARN_MIN = 60
_MAX_GRACE_SEC = 300


def parse_tray(frame: bytes) -> ipc.TrayToService | None:
    """The message in `frame`, or None for anything outside the tray-to-service whitelist."""
    try:
        return ipc.parse_from_tray(frame)
    except (ValueError, RecursionError):  # pydantic's ValidationError is a ValueError
        return None


def bus_event(message: ipc.TrayToService, session_id: int) -> object | None:
    """The internal event for a report from the tray; None when the message has no meaning here.

    The match lists what IS allowed. A message type that is not listed does nothing.
    `session_id` is the connection's real session, never a value the tray claims.
    """
    match message:
        case ipc.LockScreenShown(generation=generation):
            return LockShown(generation, session_id)
        case ipc.InputActivity(idle_sec=idle_sec):
            return UserInput(idle_sec)
        case ipc.ForegroundApp(exe=exe):
            return ForegroundReported(exe)
        case ipc.ChildRequest(kind=kind, subject=subject, minutes=minutes, reason=reason):
            return ChildRequested(kind, subject, minutes, reason, session_id)
        case _:
            return None


def request_update(answer: RequestAnswered) -> ipc.RequestUpdate:
    """The tray message for what became of a child's request. Codes only; long values are cut."""
    return ipc.RequestUpdate(
        request_id=answer.request_id[:_REQUEST_ID_MAX],
        status=answer.status,
        kind=answer.kind,
        subject=answer.subject[:_SUBJECT_MAX],
        minutes=answer.minutes,
        reason_code=answer.reason_code[:_CODE_MAX],
    )


def decision_view(
    kind: DecisionKind, reason_code: str, set_by: str, *, subject: str = "", category: str = ""
) -> ipc.DecisionView:
    """Why something is blocked and who set the rule (NT4), as codes."""
    return ipc.DecisionView(
        kind=kind,
        subject=subject[:_SUBJECT_MAX],
        reason_code=reason_code[:_CODE_MAX],
        category=category[:_CATEGORY_MAX],
        set_by=set_by[:_CODE_MAX],
    )


def lock_decision(reason_code: str, set_by: str) -> ipc.DecisionView:
    """A lock is either about the daily quota or about when the PC may be used."""
    kind: DecisionKind = "quota" if reason_code == "quota_exhausted" else "schedule"
    return decision_view(kind, reason_code, set_by)


def warn(minutes_left: int) -> ipc.Warn:
    return ipc.Warn(minutes_left=min(max(minutes_left, 0), _MAX_WARN_MIN))


def grace_start(seconds: int, reason_code: str, set_by: str) -> ipc.GraceStart:
    return ipc.GraceStart(seconds=min(max(seconds, 0), _MAX_GRACE_SEC), decision=lock_decision(reason_code, set_by))


def status_update(snapshot: Mapping[str, object]) -> ipc.StatusUpdate:
    """Pick the tray's fields out of the meter's snapshot. Raise if one is missing or invalid."""
    return ipc.StatusUpdate.model_validate(
        {
            "phase": snapshot["phase"],
            "remaining_sec": snapshot["remaining_sec"],
            "quota_sec": snapshot["quota_sec"],
            "budgets": snapshot["budgets_left"],
            "policy_version": snapshot["policy_version"],
        }
    )


def today_report(rows: Sequence[UsageRow]) -> ipc.TodayReport:
    """Validate the meter's rows and reject reports that cannot travel in one frame."""
    report = ipc.TodayReport(
        items=[ipc.TodayItem(subject=row.subject, category=row.category, seconds=row.seconds) for row in rows]
    )
    # The four-byte length header does not count toward the body limit.
    if len(ipc.frame(report)) - 4 > ipc.MAX_FRAME:
        raise ValueError("IPC message too large")
    return report
