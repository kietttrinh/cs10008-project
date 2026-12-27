"""Translate between the agent's internal events and the tray contract (`ipc.py`).

Pure functions, no I/O. Only codes and parameters cross the pipe: the tray turns them into
Vietnamese or English text itself.

Owner: SV-Client · Task: T-015, T-090
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from typing import Literal

from ogk_core.domain.policy import HOSTNAME_PATTERN
from ogk_core.domain.rule_diff import RuleChangeView, RuleParam
from ogk_core.domain.schedule import MINUTES_PER_DAY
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


def _is_int_in_range(value: RuleParam, low: int, high: int) -> bool:
    # A boolean compares like 0 or 1 in Python, but it is not a number of minutes or slots.
    return type(value) is int and low <= value <= high


def _is_minutes(value: RuleParam) -> bool:
    return _is_int_in_range(value, 0, MINUTES_PER_DAY)


def _is_budget_minutes(value: RuleParam) -> bool:
    return value is None or _is_minutes(value)


_MAX_COUNTER = 2**31 - 1


def _is_positive_int(value: RuleParam) -> bool:
    # An upper bound too: a version or a count never needs more than 31 bits.
    return type(value) is int and 0 < value <= _MAX_COUNTER


_CATEGORY_PATTERN = re.compile(r"[a-z][a-z0-9_]{0,31}")
_DOMAIN_TARGET = re.compile(HOSTNAME_PATTERN)
_APP_TARGET = re.compile(r"[^/\\:\x00-\x1f\x7f]+")
_COMMAND_TARGET = re.compile(r"[^\x00-\x1f\x7f]+")  # no control characters, no line breaks

# Each entry holds a target pattern (None clears the target) and checks for the allowed keys.
_CHANGE_ALLOWLIST: dict[str, tuple[re.Pattern[str] | None, dict[str, Callable[[RuleParam], bool]]]] = {
    "policy.first_applied": (None, {}),
    "policy.quota_updated": (
        None,
        {"day_type": lambda value: value in ("weekday", "weekend"), "from_min": _is_minutes, "to_min": _is_minutes},
    ),
    "policy.schedule_updated": (
        None,
        {
            "day": lambda value: _is_int_in_range(value, 0, 6),
            "slots_opened": lambda value: _is_int_in_range(value, 0, 48),
            "slots_closed": lambda value: _is_int_in_range(value, 0, 48),
        },
    ),
    "policy.budget_updated": (
        None,
        {
            "category": lambda value: isinstance(value, str) and _CATEGORY_PATTERN.fullmatch(value) is not None,
            "from_min": _is_budget_minutes,
            "to_min": _is_budget_minutes,
        },
    ),
    "policy.domain_blocked": (_DOMAIN_TARGET, {}),
    "policy.domain_unblocked": (_DOMAIN_TARGET, {}),
    "policy.app_blocked": (_APP_TARGET, {}),
    "policy.app_unblocked": (_APP_TARGET, {}),
    "policy.category_blocked": (_CATEGORY_PATTERN, {}),
    "policy.category_unblocked": (_CATEGORY_PATTERN, {}),
    "policy.safesearch_updated": (
        None,
        {
            "from_level": lambda value: value in ("off", "moderate", "strict"),
            "to_level": lambda value: value in ("off", "moderate", "strict"),
        },
    ),
    "policy.*": (
        None,
        {
            "merged": lambda value: isinstance(value, bool),
            "from_version": _is_positive_int,
            "to_version": _is_positive_int,
        },
    ),
    "command.lock": (_COMMAND_TARGET, {}),
    "command.unlock": (_COMMAND_TARGET, {"minutes": _is_minutes}),
    "command.add_minutes": (_COMMAND_TARGET, {"minutes": _is_minutes}),
    "command.*": (_COMMAND_TARGET, {"actor_assumed": lambda value: isinstance(value, bool)}),
    "*": (None, {"count": _is_positive_int}),
}


def _has_invisible_control(text: str) -> bool:
    """True for control (Cc), formatting (Cf: bidi marks, zero-width) and line/paragraph separator characters."""
    return any(unicodedata.category(char) in ("Cc", "Cf", "Zl", "Zp") for char in text)


def _changes_item(view: RuleChangeView) -> ipc.AuditItemView:
    raw_ts = view.get("ts")
    # The wire model also accepts Unix time. Check the stored text first so a number cannot become a date.
    if not isinstance(raw_ts, str) or datetime.fromisoformat(raw_ts).utcoffset() is None:
        raise ValueError("Expected an ISO timestamp with an offset")
    try:
        datetime.fromisoformat(raw_ts).astimezone(UTC)
    except OverflowError:
        # Year 1 with a positive offset has no UTC time; whoever sorts by instant later would crash.
        raise ValueError("Timestamp has no UTC equivalent") from None
    item = ipc.AuditItemView.model_validate(view)
    if _has_invisible_control(item.actor_display):
        # The log is a plain file: a forged name with a bidi override could make "Mom" read as something else.
        raise ValueError("The display name holds control or formatting characters")
    family, _, _ = item.action_code.partition(".")
    family_target, family_checks = _CHANGE_ALLOWLIST.get(f"{family}.*", (None, {}))
    target_pattern, code_checks = _CHANGE_ALLOWLIST.get(item.action_code, (family_target, {}))
    checks = family_checks | code_checks
    # A collapsed change gives a total in place of individual subjects.
    if not item.target:
        checks |= _CHANGE_ALLOWLIST["*"][1]
    raw_params = view.get("params", {})
    params = {key: raw_params[key] for key, check in checks.items() if key in raw_params and check(raw_params[key])}
    target = item.target
    if target_pattern is None or not target.strip() or target_pattern.fullmatch(target) is None:
        target = ""
    elif _has_invisible_control(target):
        target = ""  # a bidi override can make "calc<RLO>exe.scr" read as another program
    return item.model_copy(update={"params": params, "target": target})


_MAX_CHANGES = 100  # the tray shows at most this many items
_MAX_EXAMINED = 500  # rows looked at per reply: a forged log of 50 000 bad rows must not stall the service


def changes_report(views: Sequence[RuleChangeView], *, total_rejected: int = 0) -> tuple[ipc.PolicyChanges, int]:
    """Build one frame from newest-first views and add invalid views to the rejected count.

    Rows are examined newest first until 100 valid ones are found, so older valid rows backfill rejected
    ones and a huge log is never validated in full. The returned count covers the rows examined.
    """
    items: list[ipc.AuditItemView] = []
    examined = 0
    for view in views:
        if len(items) >= _MAX_CHANGES or examined >= _MAX_EXAMINED:
            break  # enough rows, or enough effort: the older ones are not examined and not counted
        examined += 1
        try:
            items.append(_changes_item(view))
        except ValueError:
            total_rejected += 1

    # Removing only the oldest item each time keeps the longest prefix that fits.
    report = ipc.PolicyChanges(items=items)
    had_items = bool(items)
    while items and len(report.model_dump_json().encode("utf-8")) > ipc.MAX_FRAME:
        items.pop()
        report = ipc.PolicyChanges(items=items)
    if had_items and not items:
        # Never an empty list here: it would tell the child "nothing changed" about a log that has rows.
        raise ValueError("IPC message too large")
    return report, total_rejected
