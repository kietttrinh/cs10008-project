"""Atomic deprovision tombstone (`deprovision.json`) for crash-safe profile clean-up.

Why a tombstone file: before deleting a child's files, the agent records the pending
deprovision on disk. If power is lost mid-clean-up, the next startup reads this file and
resumes deleting the listed children instead of re-activating half-removed profiles.

Owner: SV-Client · Task: T-084
"""

from __future__ import annotations

import contextlib
import json
import os
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Literal
from uuid import UUID, uuid4

import structlog

from ogk_agent.store.atomic import read_bytes_with_retry, replace_with_retry
from ogk_agent.store.child_paths import validate_child_id

MAX_DEPROVISION_BYTES = 16 * 1024
_MAX_TOMBSTONE_CHILDREN = 64

DeprovisionScope = Literal["profile", "device"]

log = structlog.get_logger()


class DeprovisionStoreCorrupt(Exception):
    """`deprovision.json` exists but is unreadable, too large, or fails strict validation.

    Owner: SV-Client · Task: T-084
    """


@dataclass(frozen=True, slots=True)
class DeprovisionRecord:
    """Validated contents of `deprovision.json`.

    Owner: SV-Client · Task: T-084
    """

    child_ids: tuple[str, ...]
    scope: DeprovisionScope
    started_at: datetime


def _validate_scope(scope: object) -> DeprovisionScope:
    if scope == "profile":
        return "profile"
    if scope == "device":
        return "device"
    raise ValueError("invalid_scope")


def _validate_started_at(value: object) -> datetime:
    """Require an aware UTC datetime (or ISO-8601 UTC string) so restarts never misread local time."""
    parsed: datetime
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str):
        parsed = datetime.fromisoformat(value)
    else:
        raise ValueError("invalid_started_at")
    if parsed.utcoffset() != timedelta(0):
        raise ValueError("invalid_started_at")
    return parsed


def _parse_record(raw: bytes) -> DeprovisionRecord:
    """Decode and strictly validate `{child_ids, scope, started_at}`."""
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict) or set(data) != {"child_ids", "scope", "started_at"}:
        raise ValueError("invalid_shape")
    raw_ids = data["child_ids"]
    if not isinstance(raw_ids, list) or not 1 <= len(raw_ids) <= _MAX_TOMBSTONE_CHILDREN:
        raise ValueError("invalid_child_ids")
    child_ids = tuple(validate_child_id(item) for item in raw_ids)
    if len(set(child_ids)) != len(child_ids):
        raise ValueError("duplicate_child_id")
    scope = _validate_scope(data["scope"])
    started_at = _validate_started_at(data["started_at"])
    return DeprovisionRecord(child_ids=child_ids, scope=scope, started_at=started_at)


def _write_atomic(path: Path, raw: bytes) -> None:
    """Write via a sibling temp file + fsync + retryable replace so crashes keep the old file intact."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{uuid4().hex}.tmp")
    try:
        with tmp.open("wb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        replace_with_retry(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink(missing_ok=True)
        raise


class DeprovisionStore:
    """Read, append to, and clear `deprovision.json` atomically.

    Owner: SV-Client · Task: T-084
    """

    def __init__(self, path: Path) -> None:
        self._path = path

    def load(self) -> DeprovisionRecord | None:
        """Return the active tombstone, `None` when absent, or raise `DeprovisionStoreCorrupt`.

        Owner: SV-Client · Task: T-084
        """
        try:
            raw = read_bytes_with_retry(self._path, limit=MAX_DEPROVISION_BYTES)
        except FileNotFoundError:
            return None
        except OSError as exc:
            log.warning("deprovision_corrupt")
            raise DeprovisionStoreCorrupt("deprovision_corrupt") from exc
        if len(raw) > MAX_DEPROVISION_BYTES:
            log.warning("deprovision_corrupt")
            raise DeprovisionStoreCorrupt("deprovision_corrupt")
        try:
            return _parse_record(raw)
        except (ValueError, RecursionError) as exc:
            log.warning("deprovision_corrupt")
            raise DeprovisionStoreCorrupt("deprovision_corrupt") from exc

    def list(self) -> tuple[str, ...]:
        """Return the child IDs currently pending deprovision, or an empty tuple if none.

        Owner: SV-Client · Task: T-084
        """
        record = self.load()
        return () if record is None else record.child_ids

    def add(
        self,
        child_id: str | UUID,
        *,
        scope: DeprovisionScope = "profile",
        started_at: datetime,
    ) -> DeprovisionRecord:
        """Add `child_id` to the tombstone atomically before deleting any child files.

        Keeps the first `started_at` timestamp if a tombstone already exists, and upgrades
        `scope` from `"profile"` to `"device"` without ever downgrading it.

        Owner: SV-Client · Task: T-084
        """
        cid = validate_child_id(child_id)
        valid_scope = _validate_scope(scope)
        valid_started = _validate_started_at(started_at)
        existing = self.load()
        if existing is None:
            record = DeprovisionRecord(child_ids=(cid,), scope=valid_scope, started_at=valid_started)
        else:
            ids = existing.child_ids if cid in existing.child_ids else (*existing.child_ids, cid)
            if len(ids) > _MAX_TOMBSTONE_CHILDREN:
                raise ValueError("tombstone_limit")
            merged_scope: DeprovisionScope = "device" if "device" in (existing.scope, valid_scope) else "profile"
            record = DeprovisionRecord(child_ids=ids, scope=merged_scope, started_at=existing.started_at)
        self._save(record)
        return record

    def clear(self, child_id: str | UUID | None = None) -> None:
        """Remove one child from the tombstone (unlinking when empty) or delete the whole file.

        Owner: SV-Client · Task: T-084
        """
        if child_id is None:
            self._path.unlink(missing_ok=True)
            return
        cid = validate_child_id(child_id)
        existing = self.load()
        if existing is None or cid not in existing.child_ids:
            return
        remaining = tuple(item for item in existing.child_ids if item != cid)
        if not remaining:
            self._path.unlink(missing_ok=True)
            return
        self._save(DeprovisionRecord(child_ids=remaining, scope=existing.scope, started_at=existing.started_at))

    def _save(self, record: DeprovisionRecord) -> None:
        payload = {
            "child_ids": list(record.child_ids),
            "scope": record.scope,
            "started_at": record.started_at.isoformat(),
        }
        _write_atomic(self._path, json.dumps(payload).encode("utf-8"))
