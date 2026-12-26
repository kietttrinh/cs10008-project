"""Local mapping between Windows account SIDs and child profile IDs (`profiles.json`).

Why local-only: Windows SIDs identify local OS accounts and must never leave the PC,
appear in logs, or leak into exception messages or `repr`. A damaged file is reported
explicitly (`ProfileStoreCorrupt`) so the agent never mistakes corruption for "no child
is mapped on this PC".

Owner: SV-Client · Task: T-084
"""

from __future__ import annotations

import contextlib
import json
import os
import re
from pathlib import Path
from uuid import UUID, uuid4

import structlog
from ogk_core.protocol.messages import MAX_PROFILES_PER_DEVICE

from ogk_agent.store.atomic import read_bytes_with_retry, replace_with_retry
from ogk_agent.store.child_paths import validate_child_id

MAX_PROFILES_BYTES = 16 * 1024
_MAX_SID_LENGTH = 184
# Standard Windows SID text: revision 1, numeric authority, and at least one numeric sub-authority.
_SID_RE = re.compile(r"\AS-1-[0-9]+(?:-[0-9]+)+\Z")

log = structlog.get_logger()


class ProfileStoreCorrupt(Exception):
    """`profiles.json` exists but is unreadable, too large, or fails strict validation.

    Owner: SV-Client · Task: T-084
    """


class ProfileLimitError(ValueError):
    """Binding another child would exceed `MAX_PROFILES_PER_DEVICE`.

    Owner: SV-Client · Task: T-084
    """


def _validate_sid(sid: object) -> str:
    """Validate a Windows SID string without ever echoing the value in errors."""
    if isinstance(sid, str) and len(sid) <= _MAX_SID_LENGTH and _SID_RE.fullmatch(sid):
        return sid
    raise ValueError("invalid_sid")


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Reject JSON objects that repeat the same SID key instead of silently keeping the last one."""
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_key")
        result[key] = value
    return result


def _parse_mapping(raw: bytes) -> dict[str, str]:
    """Decode and strictly validate `{SID: child_id}` bytes."""
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicate_keys)
    if not isinstance(data, dict):
        raise ValueError("expected_object")
    mapping: dict[str, str] = {}
    for raw_sid, raw_child in data.items():
        sid = _validate_sid(raw_sid)
        child_id = validate_child_id(raw_child)
        mapping[sid] = child_id
    if len(set(mapping.values())) > MAX_PROFILES_PER_DEVICE:
        raise ValueError("profile_limit")
    return mapping


def _write_atomic(path: Path, raw: bytes) -> None:
    """Write via a sibling temp file + fsync + retryable replace so readers never see partial JSON."""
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


class ProfileStore:
    """Read and update `profiles.json` atomically without caching SIDs in memory.

    Owner: SV-Client · Task: T-084
    """

    def __init__(self, path: Path) -> None:
        self._path = path

    def __repr__(self) -> str:
        # Never include SIDs or file contents in repr.
        return f"ProfileStore({self._path.name!r})"

    def load(self) -> dict[str, str]:
        """Return `{SID: child_id}`, an empty map when missing, or raise `ProfileStoreCorrupt`.

        Owner: SV-Client · Task: T-084
        """
        try:
            raw = read_bytes_with_retry(self._path, limit=MAX_PROFILES_BYTES)
        except FileNotFoundError:
            return {}
        except OSError as exc:
            log.warning("profiles_corrupt")
            raise ProfileStoreCorrupt("profiles_corrupt") from exc
        if len(raw) > MAX_PROFILES_BYTES:
            log.warning("profiles_corrupt")
            raise ProfileStoreCorrupt("profiles_corrupt")
        try:
            return _parse_mapping(raw)
        except (ValueError, RecursionError) as exc:
            log.warning("profiles_corrupt")
            raise ProfileStoreCorrupt("profiles_corrupt") from exc

    def child_of(self, sid: str) -> str | None:
        """Return the child ID bound to `sid`, or `None` if unmapped.

        Owner: SV-Client · Task: T-084
        """
        return self.load().get(sid)

    def children(self) -> frozenset[str]:
        """Return the set of distinct child IDs currently bound on this PC.

        Owner: SV-Client · Task: T-084
        """
        return frozenset(self.load().values())

    def bind(self, sid: str, child_id: str | UUID) -> None:
        """Bind `sid` to `child_id`, enforcing the per-device profile cap.

        Rebinding an existing child to a new SID replaces that child's previous SID
        (for example, after a Windows account is deleted and recreated).

        Owner: SV-Client · Task: T-084
        """
        valid_sid = _validate_sid(sid)
        valid_child = validate_child_id(child_id)
        mapping = self.load()
        updated = {key: value for key, value in mapping.items() if value != valid_child}
        updated[valid_sid] = valid_child
        if len(set(updated.values())) > MAX_PROFILES_PER_DEVICE:
            raise ProfileLimitError("profile_limit")
        _write_atomic(self._path, json.dumps(updated, sort_keys=True).encode("utf-8"))

    def unbind(self, child_id: str | UUID) -> bool:
        """Remove all SID bindings for `child_id`; return True if anything was removed.

        Owner: SV-Client · Task: T-084
        """
        valid_child = validate_child_id(child_id)
        mapping = self.load()
        updated = {key: value for key, value in mapping.items() if value != valid_child}
        if len(updated) == len(mapping):
            return False
        _write_atomic(self._path, json.dumps(updated, sort_keys=True).encode("utf-8"))
        return True
