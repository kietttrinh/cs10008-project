"""Cache of the latest signed policy for offline operation.

The cache keeps the RAW signed envelope (body + kid + sig), not a parsed policy. That is on
purpose: at every start the agent re-verifies the signature, so someone who edits the file
with Notepad is caught instead of trusted.

Owner: SV-Client · Task: T-010
"""

from __future__ import annotations

import contextlib
import json
import os
from pathlib import Path
from uuid import uuid4

from ogk_core.protocol.messages import SignedEnvelope

from ogk_agent.store.atomic import read_bytes_with_retry, replace_with_retry

MAX_CACHE_BYTES = 8 * 1024 * 1024
_MAX_FLOOR_BYTES = 128  # The file only needs room for a single version number.
_MAX_FLOOR_VERSION = 2**31


class PolicyCacheCorrupt(Exception):
    """The cache file exists but cannot be trusted as an envelope (unreadable, not JSON, wrong shape, too big).

    Owner: SV-Client · Task: T-010
    """


class PolicyCache:
    """One JSON file holding the last good signed envelope.

    Owner: SV-Client · Task: T-010
    """

    # True only for the fallback of a failed storage migration (`store/child_storage.py`).
    floor_unknown = False

    def __init__(self, path: Path) -> None:
        self._path = path
        # Derive the floor file from the cache file name so siblings in one folder never share a floor,
        # while the legacy single-child `policy.json` keeps using `policy.floor` (T-084).
        self._floor_path = path.with_suffix(".floor")

    @property
    def floor_path(self) -> Path:
        """Path to the rollback floor file paired with this cache.

        Owner: SV-Client · Task: T-084
        """
        return self._floor_path

    def save(self, envelope: SignedEnvelope) -> None:
        """Keep the old envelope if the new one is too large to read back."""
        raw = envelope.model_dump_json().encode("utf-8")
        if len(raw) > MAX_CACHE_BYTES:
            raise ValueError("policy envelope exceeds the cache size limit")
        self._write(self._path, raw)

    def save_floor(self, version: int) -> None:
        """Store the minimum accepted version separately so replacing the envelope leaves it intact."""
        # The marker of `load_floor` is never stored and an unread floor is never lowered. Saying so
        # lets the caller report it and try again, instead of believing the floor is on disk.
        if version == _MAX_FLOOR_VERSION or self.floor_unreadable:
            raise OSError("policy_floor_unreadable")
        clamped = min(max(version, 0), _MAX_FLOOR_VERSION)
        self._write(self._floor_path, json.dumps({"version": clamped}).encode("utf-8"))

    @property
    def floor_unreadable(self) -> bool:
        """Held open right now: no policy can be judged until it can be read (T-084)."""
        return self.read_floor() is None

    def load_floor(self) -> int:
        """Zero for a missing or damaged floor; the highest version while it cannot be read."""
        floor = self.read_floor()
        return _MAX_FLOOR_VERSION if floor is None else floor

    def read_floor(self) -> int | None:
        """The stored floor, or None when the file is there but cannot be read.

        Read it once per decision: a scanner may take or release the file between two reads.

        Owner: SV-Client · Task: T-084
        """
        try:
            raw = read_bytes_with_retry(self._floor_path, limit=_MAX_FLOOR_BYTES)
        except FileNotFoundError:
            return 0
        except OSError:
            return None
        try:
            if len(raw) > _MAX_FLOOR_BYTES:
                return 0
            data = json.loads(raw)
        except (ValueError, RecursionError):
            return 0
        if not isinstance(data, dict) or set(data) != {"version"} or type(data["version"]) is not int:
            return 0
        return min(max(data["version"], 0), _MAX_FLOOR_VERSION)

    @staticmethod
    def _write(path: Path, raw: bytes) -> None:
        """Flush all bytes before replacing the file so readers never see a partial write."""
        path.parent.mkdir(parents=True, exist_ok=True)
        # Each writer needs its own file, on the same volume so the replacement is atomic.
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

    def load(self) -> SignedEnvelope | None:
        """Bound the read itself so a growing file cannot exceed the memory limit."""
        try:
            with self._path.open("rb") as handle:
                raw = handle.read(MAX_CACHE_BYTES + 1)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise PolicyCacheCorrupt("unreadable") from exc
        if len(raw) > MAX_CACHE_BYTES:
            raise PolicyCacheCorrupt("too big")
        try:
            return SignedEnvelope.model_validate_json(raw)
        except ValueError as exc:
            raise PolicyCacheCorrupt("not a valid envelope") from exc
