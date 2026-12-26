"""Where one child's policy, counters and rule log are kept, including after a failed migration.

A migration can fail for two reasons, and the PC must neither lower the rollback floor nor
stay blocked:

- a file could not be moved (`OSError`): keep reading whichever copy exists; the floor is
  the highest of both floor files, so the parent's rules stay in force;
- a floor file is damaged: nothing tells how old the saved policy is, so it is not used.
  The PC runs the safe default and accepts a signed policy from the SERVER only; saving it
  writes a good per-child floor and removes the damaged old one;
- a floor file cannot be read right now (a scanner holds it): it is read again on every use.
  Until then no policy is used or accepted for the child, and no floor file is touched.

The migration is tried again at every start.

Owner: SV-Client · Task: T-084
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import structlog
from ogk_core.protocol.messages import SignedEnvelope

from ogk_agent.store.child_paths import child_paths
from ogk_agent.store.policy_cache import _MAX_FLOOR_VERSION, PolicyCache
from ogk_agent.store.rule_changes import RULE_CHANGES_FILENAME
from ogk_agent.store.upgrade import FloorCorruptError, _read_floor_strict, upgrade_single_child_storage

log = structlog.get_logger()


@dataclass(frozen=True, slots=True)
class ChildStorage:
    """The files of one child.

    Owner: SV-Client · Task: T-084
    """

    policy: PolicyCache
    state: Path
    rule_changes: Path


class _HalfMigratedCache(PolicyCache):
    """Write to the per-child files and still honour the old ones."""

    def __init__(self, path: Path, legacy: Path) -> None:
        super().__init__(path)
        self._legacy = PolicyCache(legacy)
        self._readable_floor = 0
        self._read_floors()

    def _read_floors(self) -> tuple[bool, list[Path]]:
        """Read both floors now: (one cannot be read, the damaged files)."""
        unreadable, damaged = False, []
        for floor_path in (self.floor_path, self._legacy.floor_path):
            try:
                self._readable_floor = max(self._readable_floor, _read_floor_strict(floor_path) or 0)
            except FloorCorruptError:
                damaged.append(floor_path)
            except OSError:
                unreadable = True
        return unreadable, damaged

    @property
    def floor_unknown(self) -> bool:  # type: ignore[override]
        unreadable, damaged = self._read_floors()
        return unreadable or bool(damaged)

    @property
    def floor_unreadable(self) -> bool:  # type: ignore[override]
        return self._read_floors()[0]

    def load(self) -> SignedEnvelope | None:
        if self.floor_unknown:
            return None
        return super().load() or self._legacy.load()

    def load_floor(self) -> int:
        unreadable, _damaged = self._read_floors()
        # Unreadable counts as higher than every version: nothing is accepted, nothing is lowered.
        return _MAX_FLOOR_VERSION if unreadable else self._readable_floor

    def save_floor(self, version: int) -> None:
        unreadable, damaged = self._read_floors()
        if unreadable or version >= _MAX_FLOOR_VERSION:  # the marker of `load_floor` is never stored
            return
        super().save_floor(max(version, self._readable_floor))
        if self._legacy.floor_path in damaged:
            self._legacy.floor_path.unlink(missing_ok=True)


def child_storage(data_dir: Path, child_id: str) -> ChildStorage:
    """The per-child files of a child that has no older single-child files.

    Owner: SV-Client · Task: T-084
    """
    paths = child_paths(data_dir, child_id)
    return ChildStorage(PolicyCache(paths.policy), paths.state, paths.rule_changes)


def migrate_storage(
    data_dir: Path, child_id: str, newer_policy: Callable[[Path, Path, int], bool] | None = None
) -> ChildStorage:
    """Move the single-child files under `child_id`; on failure read them where they are.

    Owner: SV-Client · Task: T-084
    """
    try:
        upgrade_single_child_storage(data_dir, child_id, newer_policy=newer_policy)
    except (FloorCorruptError, OSError) as error:
        log.error("child_storage_migration_failed", error_type=type(error).__name__)
    else:
        return child_storage(data_dir, child_id)
    paths = child_paths(data_dir, child_id)
    return ChildStorage(
        _HalfMigratedCache(paths.policy, data_dir / "policy.json"),
        _existing(paths.state, data_dir / "state.json"),
        _existing(paths.rule_changes, data_dir / RULE_CHANGES_FILENAME),
    )


def _existing(preferred: Path, legacy: Path) -> Path:
    """The old file only while the new one does not exist: today's quota must not restart."""
    return legacy if not preferred.exists() and legacy.exists() else preferred
