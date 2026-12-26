"""Where one child's files live, also when moving the old single-child files failed.

Owner: SV-Client · Task: T-084
"""

from pathlib import Path

import pytest
from ogk_agent.store import child_storage, upgrade
from ogk_agent.store.policy_cache import PolicyCache
from ogk_core.protocol.messages import SignedEnvelope

CHILD = "0192f0c4-7a1e-7c3b-9a55-1f2e3d4c5b6b"
ENVELOPE = SignedEnvelope(body={"version": 7}, kid="k", sig="c2ln")


def legacy_files(root: Path, *, floor: bytes = b'{"version": 7}') -> None:
    PolicyCache(root / "policy.json").save(ENVELOPE)
    (root / "policy.floor").write_bytes(floor)
    (root / "state.json").write_text("state", encoding="utf-8")
    (root / "rule_changes.jsonl").write_text("log", encoding="utf-8")


def test_a_successful_migration_uses_the_per_child_files(tmp_path: Path) -> None:
    legacy_files(tmp_path)
    storage = child_storage.migrate_storage(tmp_path, CHILD)
    assert storage.state == tmp_path / "state" / f"{CHILD}.json"
    assert storage.rule_changes.read_text(encoding="utf-8") == "log"
    assert storage.policy.load_floor() == 7
    assert not storage.policy.floor_unknown
    assert not (tmp_path / "policy.json").exists()


def test_a_failed_move_keeps_the_old_counters_and_the_floor(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    legacy_files(tmp_path)

    def refuse(_source: Path, _destination: Path) -> None:
        raise PermissionError("in use")

    monkeypatch.setattr(upgrade, "replace_with_retry", refuse)
    storage = child_storage.migrate_storage(tmp_path, CHILD)
    assert storage.state == tmp_path / "state.json"
    assert storage.rule_changes == tmp_path / "rule_changes.jsonl"
    assert storage.policy.load() == ENVELOPE
    assert storage.policy.load_floor() == 7  # already merged into the per-child floor
    assert not storage.policy.floor_unknown


def test_a_damaged_floor_distrusts_the_saved_copy_until_the_server_answers(tmp_path: Path) -> None:
    legacy_files(tmp_path, floor=b"not json")
    storage = child_storage.migrate_storage(tmp_path, CHILD)
    cache = storage.policy
    assert cache.floor_unknown
    assert cache.load() is None  # it could be older than what was already accepted
    assert storage.state == tmp_path / "state.json"  # today's used minutes are kept
    newer = ENVELOPE.model_copy(update={"body": {"version": 9}})
    cache.save(newer)
    cache.save_floor(9)
    assert not cache.floor_unknown
    assert cache.load() == newer
    assert not (tmp_path / "policy.floor").exists()
    again = child_storage.migrate_storage(tmp_path, CHILD)
    assert not again.policy.floor_unknown
    assert again.policy.load_floor() == 9
    assert again.policy.load() == newer
