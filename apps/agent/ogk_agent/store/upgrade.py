"""Migrate single-child storage files to per-child paths idempotently.

Why a dedicated upgrade step: older single-child installations stored one `policy.json`,
`policy.floor`, `state.json`, and `rule_changes.jsonl` at the root of the data directory.
Moving them under the enrolled child's UUID before binding a second profile preserves the
child's rollback floor, daily quota counters, and rule-change history across the upgrade,
and resuming after a power cut at any step never lowers the rollback floor.

Owner: SV-Client · Task: T-084
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from uuid import UUID

from ogk_agent.store.atomic import replace_with_retry
from ogk_agent.store.child_paths import child_paths
from ogk_agent.store.policy_cache import PolicyCache
from ogk_agent.store.rule_changes import RULE_CHANGES_FILENAME


@dataclass(frozen=True, slots=True)
class UpgradeResult:
    """Summary of which legacy files were migrated and the resulting rollback floor.

    Owner: SV-Client · Task: T-084
    """

    migrated: tuple[str, ...]
    floor_version: int


def _migrate_floor(data_dir: Path, policy_dst: Path) -> tuple[bool, int]:
    """Merge the legacy floor into the per-child floor without ever lowering it."""
    legacy_floor = data_dir / "policy.floor"
    target_cache = PolicyCache(policy_dst)
    existing_version = target_cache.load_floor()
    if not legacy_floor.exists():
        return False, existing_version

    legacy_version = PolicyCache(data_dir / "policy.json").load_floor()
    merged_version = max(existing_version, legacy_version)
    if not target_cache.floor_path.exists() or merged_version > existing_version:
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


def upgrade_single_child_storage(data_dir: Path, child_id: str | UUID) -> UpgradeResult:
    """Move single-child files in `data_dir` to per-child paths for `child_id`.

    The outbox database (`agent.db`) already carries `child_id` inside every row and does
    not need to be moved. Safe to call repeatedly and after an interruption at any step.

    Owner: SV-Client · Task: T-084
    """
    paths = child_paths(data_dir, child_id)
    migrated: list[str] = []

    floor_moved, floor_version = _migrate_floor(data_dir, paths.policy)
    if floor_moved:
        migrated.append("floor")

    file_steps = (
        ("policy", data_dir / "policy.json", paths.policy),
        ("state", data_dir / "state.json", paths.state),
        ("rule_changes", data_dir / RULE_CHANGES_FILENAME, paths.rule_changes),
    )
    for name, source, destination in file_steps:
        if _move_file_if_present(source, destination):
            migrated.append(name)

    return UpgradeResult(migrated=tuple(migrated), floor_version=floor_version)
