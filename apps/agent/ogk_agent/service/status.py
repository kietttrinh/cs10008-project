"""Agent status file (`status.json`): atomic writer, strict schema validator and CLI formatter.

Why strict validation on write AND read: `status.json` sits in `ProgramData\\OGK` so
`ogk-service status` can show the owner or developer what the service is doing. By
accepting only the 10 fixed operational fields (seconds, phase enum, short `[a-z_]`
codes and booleans), this file can never store a domain name or an application name
(NT2 data minimization).

Why `updated_at` is a parameter: under project rules, `datetime.now()` is never called
inside time/status logic; callers pass the timestamp explicitly from their clock.

Owner: SV-Client · Task: T-021
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ogk_agent.store.atomic import replace_with_retry

ALLOWED_PHASES: frozenset[str] = frozenset({"IDLE", "ACTIVE", "WARNING", "GRACE", "LOCKED", "SUSPENDED_NO_UI"})
ALLOWED_OFFLINE_MODES: frozenset[str | None] = frozenset({"normal", "degraded_safe", None})
REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "phase",
        "used_sec",
        "remaining_sec",
        "quota_sec",
        "flags",
        "policy_version",
        "last_policy_error",
        "offline_mode",
        "gate_open",
        "budgets_left",
    }
)

OPTIONAL_KEYS: frozenset[str] = frozenset({"sync_blocked_since"})

_CODE_RE = re.compile(r"^[a-z_]{1,32}$")
_CATEGORY_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
_MAX_FLAGS = 16
_MAX_BUDGETS = 64
_MAX_STATUS_BYTES = 64 * 1024


class StatusUnavailable(RuntimeError):
    """Raised when `status.json` is missing, unreadable or fails schema validation.

    Owner: SV-Client · Task: T-021
    """


class StatusWriter:
    """Writes validated status snapshots atomically (temp file + fsync + `os.replace`).

    Owner: SV-Client · Task: T-021
    """

    def __init__(self, path: Path) -> None:
        self._path = path

    @property
    def path(self) -> Path:
        return self._path

    def write(self, status: Mapping[str, object], *, updated_at: datetime) -> None:
        """Validate `status`, attach `updated_at` as ISO text, and write atomically."""
        validated = _validate_status_fields(status)
        validated["updated_at"] = _normalise_timestamp(updated_at)
        encoded = (json.dumps(validated, sort_keys=True) + "\n").encode("utf-8")
        _atomic_write_bytes(self._path, encoded)


def read_status(path: Path) -> dict[str, Any]:
    """Read and validate `status.json` from `path`, or raise `StatusUnavailable`.

    Owner: SV-Client · Task: T-021
    """
    try:
        with path.open("rb") as handle:
            raw = handle.read(_MAX_STATUS_BYTES)
            oversized = os.fstat(handle.fileno()).st_size > _MAX_STATUS_BYTES
    except OSError as exc:
        raise StatusUnavailable("status_unreadable") from exc
    if oversized:
        raise StatusUnavailable("status_unreadable")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, OverflowError, RecursionError) as exc:
        raise StatusUnavailable("status_malformed") from exc
    allowed_keys = REQUIRED_KEYS | OPTIONAL_KEYS | {"updated_at"}
    if not isinstance(data, dict) or not REQUIRED_KEYS <= set(data.keys()) or not set(data.keys()) <= allowed_keys:
        raise StatusUnavailable("status_invalid_schema")
    updated_at = data.get("updated_at")
    if not isinstance(updated_at, str):
        raise StatusUnavailable("status_invalid_schema")
    body = {k: v for k, v in data.items() if k != "updated_at"}
    try:
        validated = _validate_status_fields(body)
        validated["updated_at"] = _normalise_timestamp(datetime.fromisoformat(updated_at))
    except (ValueError, OverflowError) as exc:
        raise StatusUnavailable("status_invalid_schema") from exc
    return validated


def _normalise_timestamp(value: datetime) -> str:
    """Use UTC so a timestamp means the same thing wherever the status is read."""
    if not isinstance(value, datetime) or value.utcoffset() is None:
        raise ValueError("invalid_updated_at")
    return value.astimezone(UTC).isoformat()


def format_status(status: Mapping[str, object]) -> str:
    """Format a validated status dict as short, aligned English text for the CLI.

    Owner: SV-Client · Task: T-021
    """
    raw_flags = status.get("flags")
    flags_list = [str(f) for f in raw_flags] if isinstance(raw_flags, list) else []
    flags_text = ", ".join(flags_list) if flags_list else "none"

    raw_budgets = status.get("budgets_left")
    if isinstance(raw_budgets, Mapping) and raw_budgets:
        budgets_text = ", ".join(f"{k}={v}s" for k, v in sorted(raw_budgets.items()))
    else:
        budgets_text = "none"

    rows = [
        ("phase", str(status.get("phase", ""))),
        ("used_sec", str(status.get("used_sec", 0))),
        ("remaining_sec", str(status.get("remaining_sec", 0))),
        ("quota_sec", str(status.get("quota_sec", 0))),
        ("flags", flags_text),
        ("policy_version", str(status.get("policy_version", 0))),
        ("last_policy_error", str(status.get("last_policy_error") or "none")),
        ("offline_mode", str(status.get("offline_mode") or "none")),
        ("gate_open", "yes" if status.get("gate_open") else "no"),
        ("budgets_left", budgets_text),
        ("updated_at", str(status.get("updated_at", ""))),
    ]
    if "sync_blocked_since" in status and status["sync_blocked_since"] is not None:
        rows.append(("sync_blocked_since", str(status["sync_blocked_since"])))
    return "\n".join(f"{label:<18}: {value}" for label, value in rows)


def _validate_status_fields(status: Mapping[str, object]) -> dict[str, Any]:
    if not isinstance(status, Mapping):
        raise ValueError("status_keys_mismatch")
    keys = set(status.keys())
    if not REQUIRED_KEYS <= keys or not keys <= (REQUIRED_KEYS | OPTIONAL_KEYS):
        raise ValueError("status_keys_mismatch")

    phase = status["phase"]
    if not isinstance(phase, str) or phase not in ALLOWED_PHASES:
        raise ValueError("invalid_phase")

    used_sec = _require_non_negative_int("used_sec", status["used_sec"])
    remaining_sec = _require_non_negative_int("remaining_sec", status["remaining_sec"])
    quota_sec = _require_non_negative_int("quota_sec", status["quota_sec"])
    policy_version = _require_non_negative_int("policy_version", status["policy_version"])
    flags = _validate_flags(status["flags"])

    last_error = status["last_policy_error"]
    if last_error is not None and (not isinstance(last_error, str) or not _CODE_RE.fullmatch(last_error)):
        raise ValueError("invalid_last_policy_error")

    offline_mode = status["offline_mode"]
    if not (offline_mode is None or isinstance(offline_mode, str)) or offline_mode not in ALLOWED_OFFLINE_MODES:
        raise ValueError("invalid_offline_mode")

    gate_open = status["gate_open"]
    if not isinstance(gate_open, bool):
        raise ValueError("invalid_gate_open")

    budgets_left = _validate_budgets(status["budgets_left"])

    validated: dict[str, Any] = {
        "phase": phase,
        "used_sec": used_sec,
        "remaining_sec": remaining_sec,
        "quota_sec": quota_sec,
        "flags": flags,
        "policy_version": policy_version,
        "last_policy_error": last_error,
        "offline_mode": offline_mode,
        "gate_open": gate_open,
        "budgets_left": budgets_left,
    }
    if "sync_blocked_since" in status:
        validated["sync_blocked_since"] = _validate_optional_timestamp(status["sync_blocked_since"])
    return validated


def _validate_optional_timestamp(value: object) -> str | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return _normalise_timestamp(value)
    if isinstance(value, str):
        return _normalise_timestamp(datetime.fromisoformat(value))
    raise ValueError("invalid_sync_blocked_since")


def _require_non_negative_int(name: str, value: object) -> int:
    # In Python bool is a subclass of int, so reject booleans explicitly.
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"invalid_{name}")
    return value


def _validate_flags(value: object) -> list[str]:
    if not isinstance(value, list) or len(value) > _MAX_FLAGS:
        raise ValueError("invalid_flags")
    result: list[str] = []
    for item in value:
        if not isinstance(item, str) or not _CODE_RE.fullmatch(item):
            raise ValueError("invalid_flag_code")
        result.append(item)
    return result


def _validate_budgets(value: object) -> dict[str, int]:
    if not isinstance(value, Mapping) or len(value) > _MAX_BUDGETS:
        raise ValueError("invalid_budgets_left")
    result: dict[str, int] = {}
    for category, seconds in value.items():
        if not isinstance(category, str) or not _CATEGORY_RE.fullmatch(category):
            raise ValueError("invalid_budget_category")
        result[category] = _require_non_negative_int("budget_sec", seconds)
    return result


def _atomic_write_bytes(target: Path, data: bytes) -> None:
    """Write `data` to a sibling temp file, fsync it, and atomically replace `target`."""
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".status-", suffix=".tmp", dir=target.parent)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        replace_with_retry(Path(tmp_path), target)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise
