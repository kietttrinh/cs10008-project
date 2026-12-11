"""Persisted one-time command ids, so a captured command cannot be played again (F4.2).

An id is kept until one hour after the command's `not_after`: after that the expiry check
alone refuses the command. Two cases need more than the list of ids, and both fail closed:

- The file is damaged or unreadable. We cannot know which ids were lost, so every command
  issued up to the moment the damage was noticed counts as used (`damaged_floor`).
- Ids were pruned and the clock later moves back (the first server sync may do that). The
  latest `not_after` ever pruned is kept (`forgotten`); nothing that expires at or before
  it is accepted again.

A missing file is a first run. The data folder is writable by administrators only, so a
child account cannot delete the file to reset the list.

File format:
    {"v": 1, "damaged_floor": <time|null>, "forgotten": <time|null>, "ids": {"<uuid>": <not_after>}}

Owner: SV-Client · Task: T-045
"""

from __future__ import annotations

import contextlib
import json
import os
import tempfile
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Literal

import structlog

from ogk_agent.store.atomic import replace_with_retry

log = structlog.get_logger()

# Commands live at most 24 h, so this is far more than a parent sends in that time.
MAX_ENTRIES = 512
_MAX_FILE_BYTES = 256 * 1024
_KEEP_AFTER_EXPIRY = timedelta(hours=1)
_VERSION = 1
_FIELDS = frozenset({"v", "damaged_floor", "forgotten", "ids"})

SeenErrorCode = Literal["seen_store_full", "seen_store_write_failed"]


class SeenCommandsError(Exception):
    """An id could not be recorded, so its command must not run.

    Owner: SV-Client · Task: T-045
    """

    def __init__(self, code: SeenErrorCode) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class _State:
    """Everything in the file. Replaced as a whole, only after a successful write."""

    ids: dict[str, datetime] = field(default_factory=dict)
    damaged_floor: datetime | None = None
    forgotten: datetime | None = None


class SeenCommands:
    """The set of command ids already used on this device.

    All methods are synchronous on purpose: the caller checks and records without any
    `await` in between, so two deliveries of one command cannot both pass the check.

    Owner: SV-Client · Task: T-045
    """

    def __init__(self, path: Path, now: Callable[[], datetime], *, max_entries: int = MAX_ENTRIES) -> None:
        self._path = path
        self._now = now  # trusted time, never the wall clock
        self._max_entries = max_entries
        self._state: _State | None = None
        self._damaged = False

    @property
    def damaged(self) -> bool:
        """True when this process found the file damaged while loading it."""
        return self._damaged

    def load(self) -> None:
        """Read the file once. Call it early: a damage floor is stamped with the load time."""
        self._loaded()

    def is_used(self, cmd_id: str, issued_at: datetime, not_after: datetime) -> bool:
        """True when the command ran before, or when we can no longer prove that it did not."""
        state = self._loaded()
        if cmd_id.lower() in state.ids:
            return True
        if state.damaged_floor is not None and issued_at <= state.damaged_floor:
            return True
        return state.forgotten is not None and not_after <= state.forgotten

    def record(self, cmd_id: str, not_after: datetime) -> None:
        """Save the id BEFORE the command runs. Raises SeenCommandsError; then nothing changed.

        A full store refuses instead of dropping an old id: dropping one would reopen replay.
        """
        state = self._loaded()
        ids, forgotten = _prune(state, self._now())
        key = cmd_id.lower()
        if key not in ids and len(ids) >= self._max_entries:
            raise SeenCommandsError("seen_store_full")
        ids[key] = not_after
        updated = replace(state, ids=ids, forgotten=forgotten)
        try:
            self._write(updated)
        except OSError:
            raise SeenCommandsError("seen_store_write_failed") from None
        self._state = updated

    def _loaded(self) -> _State:
        if self._state is None:
            self._state = self._read_or_set_floor()
        return self._state

    def _read_or_set_floor(self) -> _State:
        try:
            with self._path.open("rb") as handle:
                raw = handle.read(_MAX_FILE_BYTES + 1)
            return _decode(raw)
        except FileNotFoundError:
            return _State()
        except (OSError, ValueError, RecursionError):
            self._damaged = True
            log.warning("seen_store_damaged")
            state = _State(damaged_floor=self._now())
            # Persist the floor so a restart keeps it. If this fails, record() fails too.
            with contextlib.suppress(OSError):
                self._write(state)
            return state

    def _write(self, state: _State) -> None:
        """Write a complete temporary file, then move it over the real name in one step."""
        payload = {
            "v": _VERSION,
            "damaged_floor": _text(state.damaged_floor),
            "forgotten": _text(state.forgotten),
            "ids": {key: value.isoformat() for key, value in state.ids.items()},
        }
        self._path.parent.mkdir(parents=True, exist_ok=True)
        fd, name = tempfile.mkstemp(prefix=f".{self._path.name}-", suffix=".tmp", dir=self._path.parent)
        temp_path = Path(name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle)
                handle.flush()
                os.fsync(handle.fileno())
            replace_with_retry(temp_path, self._path)
        finally:
            temp_path.unlink(missing_ok=True)


def _prune(state: _State, now: datetime) -> tuple[dict[str, datetime], datetime | None]:
    """Drop ids older than `not_after` + 1 h and remember how far we have forgotten."""
    kept: dict[str, datetime] = {}
    forgotten = state.forgotten
    for key, not_after in state.ids.items():
        if now - not_after <= _KEEP_AFTER_EXPIRY:
            kept[key] = not_after
        elif forgotten is None or not_after > forgotten:
            forgotten = not_after
    return kept, forgotten


def _decode(raw: bytes) -> _State:
    """Strict reading: any surprise raises ValueError and the caller fails closed."""
    if len(raw) > _MAX_FILE_BYTES:
        raise ValueError("too_big")
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict) or set(data) != _FIELDS:
        raise ValueError("bad_shape")
    if type(data["v"]) is not int or data["v"] != _VERSION or not isinstance(data["ids"], dict):
        raise ValueError("bad_shape")
    ids: dict[str, datetime] = {}
    for key, value in data["ids"].items():
        if str(uuid.UUID(key)) != key:
            raise ValueError("bad_id")
        ids[key] = _time(value)
    floor, forgotten = data["damaged_floor"], data["forgotten"]
    return _State(ids, None if floor is None else _time(floor), None if forgotten is None else _time(forgotten))


def _time(value: Any) -> datetime:
    if not isinstance(value, str):
        raise ValueError("bad_time")
    parsed = datetime.fromisoformat(value)
    if parsed.utcoffset() is None:  # a time without an offset cannot be compared safely
        raise ValueError("bad_time")
    return parsed


def _text(value: datetime | None) -> str | None:
    return None if value is None else value.isoformat()
