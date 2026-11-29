"""Persist daily usage across restarts so rebooting cannot start a fresh quota.

Owner: SV-Client · Task: T-024
"""

import json
import math
import os
import re
from dataclasses import dataclass, fields, replace
from datetime import date, datetime, timedelta
from pathlib import Path
from threading import Lock
from typing import Protocol

_VERSION = 1
_MAX_FILE_BYTES = 256 * 1024
_MAX_DAILY_SECONDS = 86_400
_MAX_MONO_SECONDS = 30 * _MAX_DAILY_SECONDS
_MAX_BUDGETS = 64
_MAX_INTEGER = 2**63 - 1
_CATEGORY_NAME = re.compile(r"[a-z][a-z0-9_]{0,31}")
# Separate store instances in the agent process can use the same temporary file.
_SAVE_LOCK = Lock()


@dataclass(frozen=True)
class AgentState:
    """Keep the clock anchor and usage counters needed to resume a policy day."""

    version: int
    last_trusted_time: datetime
    day: date
    used_today_sec: int
    budgets_used: dict[str, int]
    mono_since_reset_sec: float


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
        self._temp_path = self._path.with_name(self._path.name + ".tmp")

    def save(self, state: AgentState) -> None:
        """Sync the temporary file before replacing the previous save."""
        payload = {
            "version": state.version,
            "last_trusted_time": state.last_trusted_time.isoformat(),
            "day": state.day.isoformat(),
            "used_today_sec": state.used_today_sec,
            "budgets_used": state.budgets_used,
            "mono_since_reset_sec": state.mono_since_reset_sec,
        }
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with _SAVE_LOCK:
            try:
                with self._temp_path.open("w", encoding="utf-8") as temp_file:
                    json.dump(payload, temp_file, allow_nan=False)
                    temp_file.flush()
                    os.fsync(temp_file.fileno())
                os.replace(self._temp_path, self._path)
            except BaseException:
                # Ctrl-C can also interrupt a write, so clean up even on KeyboardInterrupt.
                self._temp_path.unlink(missing_ok=True)
                raise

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
        self.saves.append(replace(state, budgets_used=state.budgets_used.copy()))

    def load(self) -> LoadedState:
        if not self.saves:
            return LoadedState(None, corrupt=False)
        state = self.saves[-1]
        return LoadedState(replace(state, budgets_used=state.budgets_used.copy()), corrupt=False)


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
    if not isinstance(raw, dict) or raw.keys() != {field.name for field in fields(AgentState)}:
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

    used, used_adjusted = _bounded_seconds(raw["used_today_sec"], _MAX_DAILY_SECONDS)
    mono, mono_adjusted = _bounded_seconds(raw["mono_since_reset_sec"], _MAX_MONO_SECONDS, whole=False)
    budgets, budgets_adjusted = _decode_budgets(raw["budgets_used"])
    # Without usable evidence, assume the daily time was spent and grant no reset credit.
    state = AgentState(
        version=_VERSION,
        last_trusted_time=timestamp,
        day=day,
        used_today_sec=_MAX_DAILY_SECONDS if used is None else int(used),
        budgets_used=budgets,
        mono_since_reset_sec=0.0 if mono is None else float(mono),
    )
    return LoadedState(state, corrupt=False, clamped=used_adjusted or mono_adjusted or budgets_adjusted)
