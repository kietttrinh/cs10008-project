"""Persist daily usage across restarts so rebooting cannot start a fresh quota.

Owner: SV-Client · Task: T-024
"""

import json
import math
import os
import re
import tempfile
from dataclasses import dataclass, field, fields, replace
from datetime import date, datetime, timedelta
from itertools import islice
from pathlib import Path
from typing import Protocol

from ogk_core.domain.screen_time import UsageMeter
from ogk_core.domain.today_usage import clean_usage

from ogk_agent.store.atomic import replace_with_retry

_VERSION = 1
_MAX_FILE_BYTES = 256 * 1024
_MAX_DAILY_SECONDS = 86_400
MAX_EXTRA_MINUTES = 1440
MAX_PARENT_NAME = 64  # the policy limits the parent's display name to the same length
MAX_SCHEDULE_OVERRIDE_SEC = 240 * 60  # the longest "unlock" a parent can grant
_MAX_MONO_SECONDS = 30 * _MAX_DAILY_SECONDS
_MAX_BUDGETS = 64
_MAX_INTEGER = 2**63 - 1
_EARLIEST_DAY = date(2020, 1, 1)
_LATEST_DAY = date(2100, 1, 1)
_CATEGORY_NAME = re.compile(r"[a-z][a-z0-9_]{0,31}")


@dataclass(frozen=True)
class AgentState:
    """Keep the clock anchor and usage counters needed to resume a policy day."""

    version: int
    last_trusted_time: datetime
    day: date
    used_today_sec: int
    budgets_used: dict[str, int]
    mono_since_reset_sec: float
    warned_minutes: tuple[int, ...] = ()
    extra_minutes_today: int = 0
    # Who locked the PC by hand. None means no parent lock is active.
    parent_lock_by: str | None = None
    # Seconds left of a parent's "unlock" that lets the child in during a closed schedule slot.
    schedule_override_sec: int = 0
    # Seconds per program today, `{category: {exe name: seconds}}`. Display only (T-090): no decision reads it.
    usage_by_subject: dict[str, dict[str, float]] = field(default_factory=dict)


@dataclass(frozen=True)
class LoadedState:
    """Report whether a save was unreadable or needed corrections before use."""

    state: AgentState | None
    corrupt: bool
    clamped: bool = False


class StateStoreLike(Protocol):
    """Let the caller use a disk store or a test store through the same interface."""

    def save(self, state: AgentState) -> None: ...
    def load(self) -> LoadedState: ...


class StateStore:
    """Keep the last complete state file available even if a save fails."""

    def __init__(self, path: Path | str) -> None:
        self._path = Path(path)

    def save(self, state: AgentState) -> None:
        """Write a complete sibling file so readers always see one complete save."""
        payload = {
            "version": state.version,
            "last_trusted_time": state.last_trusted_time.isoformat(),
            "day": state.day.isoformat(),
            "used_today_sec": state.used_today_sec,
            "budgets_used": dict(islice(state.budgets_used.items(), _MAX_BUDGETS)),
            "mono_since_reset_sec": state.mono_since_reset_sec,
            "warned_minutes": state.warned_minutes,
            "extra_minutes_today": state.extra_minutes_today,
        }
        # Write the parent fields only when they matter, so an unchanged file keeps its old shape.
        if state.parent_lock_by is not None:
            payload["parent_lock_by"] = state.parent_lock_by
        if state.schedule_override_sec:
            payload["schedule_override_sec"] = state.schedule_override_sec
        usage = decode_usage(state.usage_by_subject)  # bounded again here, so the file can never grow
        if usage:
            payload["usage_by_subject"] = usage
        self._path.parent.mkdir(parents=True, exist_ok=True)
        fd, name = tempfile.mkstemp(prefix=f".{self._path.name}-", suffix=".tmp", dir=self._path.parent)
        temp_path = Path(name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as temp_file:
                json.dump(payload, temp_file, allow_nan=False)
                temp_file.flush()
                os.fsync(temp_file.fileno())
            replace_with_retry(temp_path, self._path)
        finally:
            # A failed or interrupted save must not leave a partial file behind.
            temp_path.unlink(missing_ok=True)

    def load(self) -> LoadedState:
        """Bound the read so even a large edited file cannot use excessive memory."""
        try:
            with self._path.open("rb") as state_file:
                contents = state_file.read(_MAX_FILE_BYTES + 1)
        except FileNotFoundError:
            return LoadedState(None, corrupt=False)
        except OSError:
            return LoadedState(None, corrupt=True)

        if len(contents) > _MAX_FILE_BYTES:
            return LoadedState(None, corrupt=True)
        try:
            return _decode_state(json.loads(contents.decode("utf-8"), parse_int=_parse_integer))
        except (ValueError, RecursionError):
            return LoadedState(None, corrupt=True)


class InMemoryStateStore:
    """Record saved snapshots for tests and dry runs that do not write to disk."""

    def __init__(self) -> None:
        self.saves: list[AgentState] = []

    def save(self, state: AgentState) -> None:
        # A frozen state still contains a mutable dictionary.
        self.saves.append(_copy_state(state))

    def load(self) -> LoadedState:
        if not self.saves:
            return LoadedState(None, corrupt=False)
        state = self.saves[-1]
        return LoadedState(_copy_state(state), corrupt=False)


def _copy_state(state: AgentState) -> AgentState:
    """Copy the mutable dictionaries inside a frozen state, so the store and its callers cannot share them."""
    usage = {category: subjects.copy() for category, subjects in state.usage_by_subject.items()}
    return replace(state, budgets_used=state.budgets_used.copy(), usage_by_subject=usage)


def _parse_integer(text: str) -> int | float:
    """Mark oversized integers before Python tries to convert their digits."""
    if len(text.removeprefix("-")) > 19:
        return math.nan
    if text == "-0":
        # Converting straight to int would hide the sign of zero.
        return -0.0
    number = int(text)
    return number if -(_MAX_INTEGER + 1) <= number <= _MAX_INTEGER else math.nan


def _bounded_seconds(value: object, limit: int, *, whole: bool = True) -> tuple[int | float | None, bool]:
    """Clamp ordinary numbers and mark unusable numbers for the caller to replace or drop."""
    if isinstance(value, bool):
        return None, True
    if isinstance(value, float):
        if not math.isfinite(value) or (value == 0 and math.copysign(1.0, value) < 0):
            return None, True
        if whole:
            raise ValueError("Expected whole seconds")
    elif not isinstance(value, int):
        raise ValueError("Expected numeric seconds")
    bounded = max(0, min(value, limit))
    return bounded, bounded != value


def _decode_budgets(raw: object) -> tuple[dict[str, int], bool]:
    """Keep up to 64 usable category counters and flag any discarded entries."""
    if not isinstance(raw, dict):
        raise ValueError("Expected a category map")
    budgets: dict[str, int] = {}
    clamped = False
    for category, value in raw.items():
        if len(budgets) == _MAX_BUDGETS or not _CATEGORY_NAME.fullmatch(category):
            clamped = True
            continue
        seconds, adjusted = _bounded_seconds(value, _MAX_DAILY_SECONDS)
        clamped |= adjusted
        if seconds is not None:
            budgets[category] = int(seconds)
    return budgets, clamped


def _decode_state(raw: object) -> LoadedState:
    """Check the file shape before reading and correcting individual counters."""
    optional = {"warned_minutes", "extra_minutes_today", "parent_lock_by", "schedule_override_sec", "usage_by_subject"}
    known = {item.name for item in fields(AgentState)}
    if not isinstance(raw, dict) or not (known - optional <= raw.keys() <= known):
        raise ValueError("Unexpected state fields")
    if type(raw["version"]) is not int or raw["version"] != _VERSION:
        raise ValueError("Unknown state version")

    timestamp_text, day_text = raw["last_trusted_time"], raw["day"]
    if not isinstance(timestamp_text, str) or not isinstance(day_text, str):
        raise ValueError("Expected text dates")
    timestamp = datetime.fromisoformat(timestamp_text)
    if timestamp.utcoffset() != timedelta(0):
        raise ValueError("Expected an aware UTC timestamp")
    day = date.fromisoformat(day_text)
    if not (_EARLIEST_DAY <= timestamp.date() <= _LATEST_DAY and _EARLIEST_DAY <= day <= _LATEST_DAY):
        raise ValueError("State dates are outside the supported range")

    used, used_adjusted = _bounded_seconds(raw["used_today_sec"], _MAX_DAILY_SECONDS)
    mono, mono_adjusted = _bounded_seconds(raw["mono_since_reset_sec"], _MAX_MONO_SECONDS, whole=False)
    budgets, budgets_adjusted = _decode_budgets(raw["budgets_used"])
    warned, warned_adjusted = _decode_warnings(raw.get("warned_minutes", []))
    extra, extra_adjusted = _decode_extra_minutes(raw.get("extra_minutes_today", 0))
    parent_lock_by = _decode_parent_lock(raw.get("parent_lock_by"))
    override, override_adjusted = _decode_schedule_override(raw.get("schedule_override_sec", 0))
    # Without usable evidence, assume the daily time was spent and grant no reset credit.
    state = AgentState(
        version=_VERSION,
        last_trusted_time=timestamp,
        day=day,
        used_today_sec=_MAX_DAILY_SECONDS if used is None else int(used),
        budgets_used=budgets,
        mono_since_reset_sec=0.0 if mono is None else float(mono),
        warned_minutes=warned,
        extra_minutes_today=extra,
        parent_lock_by=parent_lock_by,
        schedule_override_sec=override,
        usage_by_subject=decode_usage(raw.get("usage_by_subject")),
    )
    adjusted = used_adjusted or mono_adjusted or budgets_adjusted or warned_adjusted or extra_adjusted
    adjusted = adjusted or override_adjusted
    return LoadedState(state, corrupt=False, clamped=adjusted)


def decode_usage(raw: object) -> dict[str, dict[str, float]]:
    """Decode the per-program ledger leniently: it never raises and never marks the state damaged.

    Why: the ledger is only shown to the child. If a bad ledger made the whole file "corrupt", the day would
    start with the quota spent (a lockout). So bad entries are simply dropped; the quota fields restore on
    their own. The rules live in `ogk_core.domain.today_usage.clean_usage`, shared with the live ledger.

    Owner: SV-Client · Task: T-090
    """
    return clean_usage(raw)


def _decode_warnings(raw: object) -> tuple[tuple[int, ...], bool]:
    """Keep known warning marks so damaged entries cannot silence other warnings."""
    if not isinstance(raw, list):
        return (), True
    marks = {mark for mark in raw if type(mark) is int and mark in UsageMeter.WARN_AT}
    return tuple(mark for mark in UsageMeter.WARN_AT if mark in marks), len(marks) != len(raw)


def _decode_extra_minutes(raw: object) -> tuple[int, bool]:
    """Grant whole minutes only so a damaged value cannot increase today's allowance."""
    if type(raw) is not int:
        return 0, True
    minutes = max(0, min(raw, MAX_EXTRA_MINUTES))
    return minutes, minutes != raw


def _decode_parent_lock(raw: object) -> str | None:
    """Reject a damaged name: dropping it would silently lift a lock the parent set."""
    if raw is None:
        return None
    if not isinstance(raw, str) or not 1 <= len(raw) <= MAX_PARENT_NAME:
        raise ValueError("Expected a short parent name")
    return raw


def _decode_schedule_override(raw: object) -> tuple[int, bool]:
    """Drop a damaged or impossible override to zero: the child waits for the schedule, never gains time."""
    if type(raw) is not int:
        return 0, True
    if not 0 <= raw <= MAX_SCHEDULE_OVERRIDE_SEC:
        return 0, True  # more than a parent can grant: treat it as spent, not as the maximum
    return raw, False
