"""Persist small sync protocol flags across restarts (`sync_state.json`).

Stores three facts that must survive a service restart (T-084 §3.2, §3.10):
- `had_multiple_profiles`: sticky once this PC has ever held more than one child profile.
- `contract_v2_seen`: whether the server has advertised heartbeat `contract >= 2`.
- `first_unauthorized_at`: trusted UTC timestamp of the first continuous `401` after
  the last successful contact, cleared on the next successful sync.

Owner: SV-Client · Task: T-084
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

import structlog

from ogk_agent.store.atomic import read_bytes_with_retry, write_bytes_atomic

MAX_SYNC_STATE_BYTES = 4096

log = structlog.get_logger()


@dataclass(frozen=True, slots=True)
class SyncState:
    """Validated sync flags loaded from `sync_state.json`.

    Owner: SV-Client · Task: T-084
    """

    had_multiple_profiles: bool = False
    contract_v2_seen: bool = False
    first_unauthorized_at: datetime | None = None


def _parse_utc(value: object) -> datetime | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("invalid_timestamp")
    parsed = datetime.fromisoformat(value)
    if parsed.utcoffset() != timedelta(0):
        raise ValueError("invalid_timestamp")
    return parsed.astimezone(UTC)


def _parse_state(raw: bytes) -> SyncState:
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("expected_object")
    multi = data.get("had_multiple_profiles", False)
    contract = data.get("contract_v2_seen", False)
    if not isinstance(multi, bool) or not isinstance(contract, bool):
        raise ValueError("invalid_bool")
    first_401 = _parse_utc(data.get("first_unauthorized_at"))
    return SyncState(
        had_multiple_profiles=multi,
        contract_v2_seen=contract,
        first_unauthorized_at=first_401,
    )


class SyncStateStore:
    """Read and replace `sync_state.json` atomically.

    A missing or damaged file falls back to safe defaults (scalar heartbeat, no 401 timer)
    so a damaged hint file can never block startup or erase any profile data.

    Owner: SV-Client · Task: T-084
    """

    def __init__(self, path: Path) -> None:
        self._path = path

    def load(self) -> SyncState:
        """Load the stored sync flags, returning defaults when missing or corrupt."""
        try:
            raw = read_bytes_with_retry(self._path, limit=MAX_SYNC_STATE_BYTES)
        except FileNotFoundError:
            return SyncState()
        except OSError:
            log.warning("sync_state_unreadable")
            return SyncState()
        if len(raw) > MAX_SYNC_STATE_BYTES:
            log.warning("sync_state_corrupt")
            return SyncState()
        try:
            return _parse_state(raw)
        except (ValueError, RecursionError):
            log.warning("sync_state_corrupt")
            return SyncState()

    def save(
        self,
        *,
        had_multiple_profiles: bool,
        contract_v2_seen: bool,
        first_unauthorized_at: datetime | None,
    ) -> None:
        """Atomically persist the sync flags to disk."""
        ts = first_unauthorized_at.astimezone(UTC).isoformat() if first_unauthorized_at is not None else None
        payload = {
            "had_multiple_profiles": had_multiple_profiles,
            "contract_v2_seen": contract_v2_seen,
            "first_unauthorized_at": ts,
        }
        write_bytes_atomic(self._path, json.dumps(payload, sort_keys=True).encode("utf-8"))
