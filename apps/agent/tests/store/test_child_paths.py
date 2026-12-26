"""Tests for per-child path construction and strict UUID validation.

Owner: SV-Client · Task: T-084
"""

from __future__ import annotations

from pathlib import Path
from uuid import UUID

import pytest
from ogk_agent.store.child_paths import ChildPaths, child_paths, validate_child_id

AN_ID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"


def test_child_paths_builds_all_four_locations(tmp_path: Path) -> None:
    paths = child_paths(tmp_path, AN_ID)
    assert paths == ChildPaths(
        policy=tmp_path / "policies" / f"{AN_ID}.json",
        floor=tmp_path / "policies" / f"{AN_ID}.floor",
        state=tmp_path / "state" / f"{AN_ID}.json",
        rule_changes=tmp_path / "rule_changes" / f"{AN_ID}.jsonl",
    )


def test_child_paths_accepts_uuid_instance(tmp_path: Path) -> None:
    parsed = UUID(AN_ID)
    assert child_paths(tmp_path, parsed) == child_paths(tmp_path, AN_ID)
    assert validate_child_id(parsed) == AN_ID


@pytest.mark.parametrize(
    "bad_id",
    [
        "",
        "not-a-uuid",
        AN_ID.upper(),
        f"{AN_ID}\n",
        f" {AN_ID}",
        f"{{{AN_ID}}}",
        AN_ID.replace("-", ""),
        "../11111111-1111-4111-8111-111111111111",
        "../../etc/passwd",
        "..\\11111111-1111-4111-8111-111111111111",
        f"sub/{AN_ID}",
        f"{AN_ID}/../other",
        f"{AN_ID}\x00",
    ],
)
def test_path_traversal_and_non_canonical_ids_are_rejected(tmp_path: Path, bad_id: str) -> None:
    with pytest.raises(ValueError, match="invalid_child_id"):
        child_paths(tmp_path, bad_id)
