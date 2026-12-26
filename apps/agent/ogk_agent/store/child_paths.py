"""Single place that builds per-child storage paths after strict UUID validation.

Why centralize this: every store that saves per-child files needs the exact same layout
under the agent data directory, and validating the UUID in one place prevents path
traversal from ever reaching the filesystem.

Owner: SV-Client · Task: T-084
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID

_CANONICAL_UUID = re.compile(r"\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")


def validate_child_id(child_id: str | UUID) -> str:
    """Return a canonical lower-case UUID string or raise ValueError.

    Accepts a UUID object or an already-canonical lower-case string so non-canonical
    text, whitespace, or path traversal segments are rejected before any path is built.

    Owner: SV-Client · Task: T-084
    """
    if isinstance(child_id, UUID):
        return str(child_id)
    if isinstance(child_id, str) and _CANONICAL_UUID.fullmatch(child_id):
        return child_id
    raise ValueError("invalid_child_id")


@dataclass(frozen=True, slots=True)
class ChildPaths:
    """Per-child file locations under the agent data directory.

    Owner: SV-Client · Task: T-084
    """

    policy: Path
    floor: Path
    state: Path
    rule_changes: Path

    @classmethod
    def for_child(cls, data_dir: Path, child_id: str | UUID) -> ChildPaths:
        """Build all per-child paths after validating the child identifier.

        Owner: SV-Client · Task: T-084
        """
        cid = validate_child_id(child_id)
        return cls(
            policy=data_dir / "policies" / f"{cid}.json",
            floor=data_dir / "policies" / f"{cid}.floor",
            state=data_dir / "state" / f"{cid}.json",
            rule_changes=data_dir / "rule_changes" / f"{cid}.jsonl",
        )


def child_paths(data_dir: Path, child_id: str | UUID) -> ChildPaths:
    """Build all per-child storage paths under `data_dir` for `child_id`.

    Owner: SV-Client · Task: T-084
    """
    return ChildPaths.for_child(data_dir, child_id)
