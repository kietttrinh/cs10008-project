"""Migrate single-child storage files to per-child paths idempotently.

Why a dedicated upgrade step: older single-child installations stored one `policy.json`,
`policy.floor`, `state.json`, and `rule_changes.jsonl` at the root of the data directory.
Moving them under the enrolled child's UUID before binding a second profile preserves the
child's rollback floor, daily quota counters, and rule-change history across the upgrade,
and resuming after a power cut at any step never lowers the rollback floor.

Owner: SV-Client · Task: T-084
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID

from ogk_agent.store.atomic import read_bytes_with_retry, replace_with_retry
from ogk_agent.store.child_paths import child_paths
from ogk_agent.store.policy_cache import _MAX_FLOOR_BYTES, _MAX_FLOOR_VERSION, PolicyCache
from ogk_agent.store.rule_changes import RULE_CHANGES_FILENAME


class FloorCorruptError(Exception):
    """A rollback floor file exists on disk but is oversized, malformed, or out of range.

    The migration stops before writing or deleting any file so the rollback floor is never
    silently lowered to 0. If the legacy `policy.floor` is permanently damaged (for example
    due to disk corruption), the caller stays fail-safe while offline and recovers on the
    next online sync or parent re-enrollment by verifying a fresh server-signed policy,
    saving its version to the per-child floor, and only then removing the damaged legacy
    floor file.

    Owner: SV-Client · Task: T-084
    """


@dataclass(frozen=True, slots=True)
class UpgradeResult:
    """Summary of which legacy files were migrated and the resulting rollback floor.

    Owner: SV-Client · Task: T-084
    """

    migrated: tuple[str, ...]
    floor_version: int


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Reject JSON objects with repeated keys instead of silently keeping the last value."""
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_key")
        result[key] = value
    return result


def _read_floor_strict(path: Path) -> int | None:
    """Read a rollback floor file strictly.

    Returns `None` only when the file does not exist (`FileNotFoundError`). Transient
    Windows "access denied" errors are retried via `read_bytes_with_retry`; persistent
    `OSError`s propagate to the caller, and any malformed or oversized file raises
    `FloorCorruptError` so migration never silently treats an unreadable floor as 0.
    """
    try:
        raw = read_bytes_with_retry(path, limit=_MAX_FLOOR_BYTES)
    except FileNotFoundError:
        return None
    if len(raw) > _MAX_FLOOR_BYTES:
        raise FloorCorruptError("floor_corrupt")
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicate_keys)
    except (ValueError, RecursionError):
        raise FloorCorruptError("floor_corrupt") from None
    if not isinstance(data, dict) or set(data) != {"version"} or type(data["version"]) is not int:
        raise FloorCorruptError("floor_corrupt")
    version = data["version"]
    if not 0 <= version <= _MAX_FLOOR_VERSION:
        raise FloorCorruptError("floor_corrupt")
    return version


def _migrate_floor(data_dir: Path, policy_dst: Path) -> tuple[bool, int]:
    """Merge the legacy floor into the per-child floor without ever lowering it.

    Both floor files are read strictly before anything is written or deleted, so a
    transient I/O error or damaged file stops the migration safely and lets the next
    start try again.
    """
    legacy_floor = data_dir / "policy.floor"
    target_cache = PolicyCache(policy_dst)
    existing_version = _read_floor_strict(target_cache.floor_path)
    legacy_version = _read_floor_strict(legacy_floor)
    if legacy_version is None:
        return False, existing_version or 0

    merged_version = max(existing_version or 0, legacy_version)
    if existing_version is None or merged_version > existing_version:
        target_cache.save_floor(merged_version)
    legacy_floor.unlink(missing_ok=True)
    return True, merged_version


def _move_file_if_present(source: Path, destination: Path) -> bool:
    """Move `source` to `destination` atomically, keeping any already-migrated destination intact."""
    if not source.exists():
        return False
    if destination.exists():
        # A previous run already placed the destination; drop the stale legacy file without overwriting.
        source.unlink(missing_ok=True)
        return False
    destination.parent.mkdir(parents=True, exist_ok=True)
    replace_with_retry(source, destination)
    return True


def upgrade_single_child_storage(
    data_dir: Path,
    child_id: str | UUID,
    *,
    newer_policy: Callable[[Path, Path, int], bool] | None = None,
) -> UpgradeResult:
    """Move single-child files in `data_dir` to per-child paths for `child_id`.

    The outbox database (`agent.db`) already carries `child_id` inside every row and does
    not need to be moved. Safe to call repeatedly and after an interruption at any step.

    `newer_policy(root_file, child_file, floor)` says that a policy written to the root after
    the migration (the developer's re-sign) is a signed, newer one and must replace the copy.

    Owner: SV-Client · Task: T-084
    """
    paths = child_paths(data_dir, child_id)
    migrated: list[str] = []

    floor_moved, floor_version = _migrate_floor(data_dir, paths.policy)
    if floor_moved:
        migrated.append("floor")

    root = data_dir / "policy.json"
    if newer_policy is not None and root.exists() and paths.policy.exists():
        if newer_policy(root, paths.policy, floor_version):
            replace_with_retry(root, paths.policy)
            migrated.append("policy")

    file_steps = (
        ("policy", data_dir / "policy.json", paths.policy),
        ("state", data_dir / "state.json", paths.state),
        ("rule_changes", data_dir / RULE_CHANGES_FILENAME, paths.rule_changes),
    )
    for name, source, destination in file_steps:
        if _move_file_if_present(source, destination):
            migrated.append(name)

    return UpgradeResult(migrated=tuple(migrated), floor_version=floor_version)
