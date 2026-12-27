"""Tests for migrating single-child storage files to per-child paths.

Owner: SV-Client · Task: T-084
"""

from __future__ import annotations

import os
from contextlib import closing
from datetime import UTC, date, datetime
from pathlib import Path
from uuid import UUID

import pytest
from ogk_agent.store.child_paths import child_paths
from ogk_agent.store.outbox import Outbox
from ogk_agent.store.policy_cache import PolicyCache
from ogk_agent.store.rule_changes import RULE_CHANGES_FILENAME, RuleChangeStore
from ogk_agent.store.state_store import AgentState, StateStore
from ogk_agent.store.upgrade import FloorCorruptError, UpgradeResult, upgrade_single_child_storage
from ogk_core.domain.events import UsageEvent
from ogk_core.domain.rule_diff import RuleChange, RuleChangeCode, RulesSnapshot
from ogk_core.protocol.messages import SignedEnvelope

AN_ID = "aaaaaaaa-1111-4111-8111-111111111111"
NOW = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)


def _seed_legacy_dir(data_dir: Path, *, floor: int = 7) -> tuple[SignedEnvelope, AgentState, RulesSnapshot]:
    envelope = SignedEnvelope(body={"version": floor, "child_id": AN_ID}, kid="srv-1", sig="c2ln")
    legacy_cache = PolicyCache(data_dir / "policy.json")
    legacy_cache.save(envelope)
    legacy_cache.save_floor(floor)

    state = AgentState(
        version=1,
        last_trusted_time=NOW,
        day=date(2026, 12, 20),
        used_today_sec=1800,
        budgets_used={"games": 600},
        mono_since_reset_sec=1800.0,
    )
    StateStore(data_dir / "state.json").save(state)

    snapshot = RulesSnapshot(
        quota_weekday=90,
        quota_weekend=120,
        schedule=("000000000000",) * 7,
        budgets={"games": 60},
        domains=(),
        apps=(),
        safesearch="strict",
    )
    item = RuleChange(
        version=floor,
        ts=NOW.isoformat(),
        actor_display="Mom",
        action_code=RuleChangeCode.QUOTA_UPDATED,
        target="weekday",
        params={"before": 60, "after": 90},
    )
    RuleChangeStore(data_dir / RULE_CHANGES_FILENAME).commit(floor, snapshot, (item,))
    return envelope, state, snapshot


def test_upgrade_migrates_floor_quota_outbox_rule_log(tmp_path: Path) -> None:
    """Single-child floor, policy, quota state, and rule-change log move to per-child paths; outbox stays intact."""
    envelope, state, snapshot = _seed_legacy_dir(tmp_path, floor=7)
    event = UsageEvent(
        eid=UUID(int=1),
        ts=NOW,
        device_id=UUID(int=2),
        child_id=UUID(AN_ID),
        type="blocked_app",
        subject="game.exe",
        duration_sec=0,
        policy_id=UUID(int=3),
    )
    with closing(Outbox(tmp_path / "agent.db")) as outbox:
        outbox.add(event)

    result = upgrade_single_child_storage(tmp_path, AN_ID)
    assert result == UpgradeResult(migrated=("floor", "policy", "state", "rule_changes"), floor_version=7)

    paths = child_paths(tmp_path, AN_ID)
    cache = PolicyCache(paths.policy)
    assert cache.load() == envelope
    assert cache.load_floor() == 7

    loaded_state = StateStore(paths.state).load()
    assert not loaded_state.corrupt
    assert loaded_state.state == state

    loaded_rules = RuleChangeStore(paths.rule_changes).load()
    assert loaded_rules is not None
    assert loaded_rules.processed_version == 7
    assert loaded_rules.snapshot == snapshot
    assert len(loaded_rules.items) == 1

    for legacy_name in ("policy.json", "policy.floor", "state.json", RULE_CHANGES_FILENAME):
        assert not (tmp_path / legacy_name).exists()

    with closing(Outbox(tmp_path / "agent.db")) as outbox:
        assert outbox.batch() == [event]

    # Running upgrade again is a safe no-op.
    second = upgrade_single_child_storage(tmp_path, AN_ID)
    assert second == UpgradeResult(migrated=(), floor_version=7)
    assert cache.load_floor() == 7


@pytest.mark.parametrize(("legacy_floor", "existing_floor", "expected"), [(3, 10, 10), (12, 5, 12), (7, 7, 7)])
def test_upgrade_never_lowers_existing_floor(
    tmp_path: Path, legacy_floor: int, existing_floor: int, expected: int
) -> None:
    PolicyCache(tmp_path / "policy.json").save_floor(legacy_floor)
    paths = child_paths(tmp_path, AN_ID)
    PolicyCache(paths.policy).save_floor(existing_floor)

    result = upgrade_single_child_storage(tmp_path, AN_ID)
    assert result.floor_version == expected
    assert PolicyCache(paths.policy).load_floor() == expected
    assert not (tmp_path / "policy.floor").exists()


@pytest.mark.parametrize("fail_on_replace", [1, 2, 3, 4])
def test_upgrade_resumes_after_interruption_at_every_replace_step(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fail_on_replace: int
) -> None:
    """Interrupting on any of the four atomic replaces and re-running completes the upgrade cleanly."""
    envelope, state, snapshot = _seed_legacy_dir(tmp_path, floor=9)
    real_replace = os.replace
    seen = {"count": 0}

    def crash_on_nth_replace(src: os.PathLike[str] | str, dst: os.PathLike[str] | str) -> None:
        seen["count"] += 1
        if seen["count"] == fail_on_replace:
            raise OSError("simulated power cut")
        real_replace(src, dst)

    monkeypatch.setattr(os, "replace", crash_on_nth_replace)
    with pytest.raises(OSError, match="power cut"):
        upgrade_single_child_storage(tmp_path, AN_ID)
    monkeypatch.undo()

    # Resume after the crash: every file reaches its destination and floor is preserved.
    upgrade_single_child_storage(tmp_path, AN_ID)
    paths = child_paths(tmp_path, AN_ID)
    cache = PolicyCache(paths.policy)
    assert cache.load() == envelope
    assert cache.load_floor() == 9
    assert StateStore(paths.state).load().state == state
    loaded_rules = RuleChangeStore(paths.rule_changes).load()
    assert loaded_rules is not None
    assert loaded_rules.snapshot == snapshot
    for legacy_name in ("policy.json", "policy.floor", "state.json", RULE_CHANGES_FILENAME):
        assert not (tmp_path / legacy_name).exists()


def test_upgrade_resumes_if_interrupted_before_unlinking_legacy_floor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If power fails after saving the new floor but before removing policy.floor, retry finishes cleanly."""
    _seed_legacy_dir(tmp_path, floor=8)
    real_unlink = Path.unlink
    legacy_floor = tmp_path / "policy.floor"

    def crash_on_floor_unlink(self: Path, missing_ok: bool = False) -> None:
        if self == legacy_floor:
            raise OSError("simulated power cut on unlink")
        real_unlink(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", crash_on_floor_unlink)
    with pytest.raises(OSError, match="power cut on unlink"):
        upgrade_single_child_storage(tmp_path, AN_ID)
    monkeypatch.undo()

    # The new floor is already saved; resuming finishes the remaining steps without lowering it.
    paths = child_paths(tmp_path, AN_ID)
    assert PolicyCache(paths.policy).load_floor() == 8
    upgrade_single_child_storage(tmp_path, AN_ID)
    assert PolicyCache(paths.policy).load_floor() == 8
    assert not legacy_floor.exists()
    assert paths.policy.exists()
    assert paths.state.exists()
    assert paths.rule_changes.exists()


def test_upgrade_rejects_invalid_child_id_without_moving_files(tmp_path: Path) -> None:
    _seed_legacy_dir(tmp_path, floor=5)
    with pytest.raises(ValueError, match="invalid_child_id"):
        upgrade_single_child_storage(tmp_path, "../evil")
    assert (tmp_path / "policy.json").exists()
    assert (tmp_path / "policy.floor").exists()


def test_upgrade_on_empty_directory_is_noop(tmp_path: Path) -> None:
    result = upgrade_single_child_storage(tmp_path, AN_ID)
    assert result == UpgradeResult(migrated=(), floor_version=0)
    assert list(tmp_path.iterdir()) == []


def test_upgrade_retries_transient_error_on_legacy_floor(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A brief Windows-style PermissionError reading the legacy floor is retried and preserves the real floor."""
    _seed_legacy_dir(tmp_path, floor=9)
    legacy_floor = tmp_path / "policy.floor"
    real_open = Path.open
    remaining_failures = {"count": 2}

    def flaky_open(self: Path, *args: object, **kwargs: object):  # type: ignore[no-untyped-def]
        if self == legacy_floor and remaining_failures["count"] > 0:
            remaining_failures["count"] -= 1
            raise PermissionError(13, "Access is denied")
        return real_open(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "open", flaky_open)
    monkeypatch.setattr("ogk_agent.store.atomic.time.sleep", lambda _s: None)

    result = upgrade_single_child_storage(tmp_path, AN_ID)
    assert result.floor_version == 9
    assert PolicyCache(child_paths(tmp_path, AN_ID).policy).load_floor() == 9
    assert not legacy_floor.exists()


def test_upgrade_stops_on_persistent_error_on_legacy_floor_and_retries_later(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A persistent OSError on policy.floor aborts before writing 0 or deleting legacy files."""
    _seed_legacy_dir(tmp_path, floor=9)
    legacy_floor = tmp_path / "policy.floor"
    paths = child_paths(tmp_path, AN_ID)
    real_open = Path.open

    def denied_open(self: Path, *args: object, **kwargs: object):  # type: ignore[no-untyped-def]
        if self == legacy_floor:
            raise PermissionError(13, "Access is denied")
        return real_open(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "open", denied_open)
    monkeypatch.setattr("ogk_agent.store.atomic.time.sleep", lambda _s: None)

    with pytest.raises(PermissionError):
        upgrade_single_child_storage(tmp_path, AN_ID)

    # Nothing was written to the per-child folder and the legacy files are still intact.
    assert not PolicyCache(paths.policy).floor_path.exists()
    assert legacy_floor.exists()
    assert (tmp_path / "policy.json").exists()

    # Once the transient condition clears, the next start finishes migration with floor 9.
    monkeypatch.undo()
    result = upgrade_single_child_storage(tmp_path, AN_ID)
    assert result.floor_version == 9
    assert PolicyCache(paths.policy).load_floor() == 9
    assert not legacy_floor.exists()


def test_upgrade_does_not_lower_per_child_floor_on_error_while_resuming(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """While resuming, an unreadable per-child floor (12) must never be overwritten by the legacy floor (7)."""
    _seed_legacy_dir(tmp_path, floor=7)
    paths = child_paths(tmp_path, AN_ID)
    target_cache = PolicyCache(paths.policy)
    target_cache.save_floor(12)
    real_open = Path.open

    def denied_target_open(self: Path, *args: object, **kwargs: object):  # type: ignore[no-untyped-def]
        if self == target_cache.floor_path:
            raise PermissionError(13, "Access is denied")
        return real_open(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "open", denied_target_open)
    monkeypatch.setattr("ogk_agent.store.atomic.time.sleep", lambda _s: None)

    with pytest.raises(PermissionError):
        upgrade_single_child_storage(tmp_path, AN_ID)

    # Restore normal I/O: per-child floor must still be 12 (not 7) and legacy floor must still exist.
    monkeypatch.undo()
    assert target_cache.load_floor() == 12
    assert (tmp_path / "policy.floor").exists()

    # Retrying after the error clears keeps 12 and removes the legacy floor.
    result = upgrade_single_child_storage(tmp_path, AN_ID)
    assert result.floor_version == 12
    assert target_cache.load_floor() == 12
    assert not (tmp_path / "policy.floor").exists()


def test_upgrade_retries_transient_error_on_per_child_floor_while_resuming(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A brief error on the per-child floor (12) is retried so it is not lowered to the legacy floor (7)."""
    _seed_legacy_dir(tmp_path, floor=7)
    paths = child_paths(tmp_path, AN_ID)
    target_cache = PolicyCache(paths.policy)
    target_cache.save_floor(12)
    real_open = Path.open
    remaining_failures = {"count": 2}

    def flaky_target_open(self: Path, *args: object, **kwargs: object):  # type: ignore[no-untyped-def]
        if self == target_cache.floor_path and remaining_failures["count"] > 0:
            remaining_failures["count"] -= 1
            raise PermissionError(13, "Access is denied")
        return real_open(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "open", flaky_target_open)
    monkeypatch.setattr("ogk_agent.store.atomic.time.sleep", lambda _s: None)

    result = upgrade_single_child_storage(tmp_path, AN_ID)
    assert result.floor_version == 12
    assert target_cache.load_floor() == 12
    assert not (tmp_path / "policy.floor").exists()


@pytest.mark.parametrize(
    "damaged",
    [
        b"{not json",
        b"\xff\xfe",
        b"[]",
        b'{"version": "7"}',
        b'{"version": true}',
        b'{"version": -1}',
        b'{"version": 7, "version": 3}',
        b'{"version": 7, "extra": 1}',
        b" " * 200,
    ],
)
def test_upgrade_stops_on_damaged_legacy_floor_without_writing_or_deleting(tmp_path: Path, damaged: bytes) -> None:
    """A damaged legacy floor stops migration before anything is written or deleted."""
    _seed_legacy_dir(tmp_path, floor=7)
    legacy_floor = tmp_path / "policy.floor"
    legacy_floor.write_bytes(damaged)
    paths = child_paths(tmp_path, AN_ID)

    with pytest.raises(FloorCorruptError):
        upgrade_single_child_storage(tmp_path, AN_ID)

    assert legacy_floor.read_bytes() == damaged
    assert (tmp_path / "policy.json").exists()
    assert not PolicyCache(paths.policy).floor_path.exists()
    assert not paths.policy.exists()


def test_upgrade_stops_on_damaged_per_child_floor_without_modifying_files(tmp_path: Path) -> None:
    """A damaged per-child floor stops migration before overwriting it with the legacy floor."""
    _seed_legacy_dir(tmp_path, floor=7)
    paths = child_paths(tmp_path, AN_ID)
    target_floor = PolicyCache(paths.policy).floor_path
    target_floor.parent.mkdir(parents=True, exist_ok=True)
    target_floor.write_bytes(b"{corrupt")

    with pytest.raises(FloorCorruptError):
        upgrade_single_child_storage(tmp_path, AN_ID)

    assert target_floor.read_bytes() == b"{corrupt"
    assert (tmp_path / "policy.floor").exists()
    assert (tmp_path / "policy.json").exists()
