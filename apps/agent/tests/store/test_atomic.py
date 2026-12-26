"""The shared atomic replace: transient Windows "access denied" is retried, a real one is reported.

Owner: SV-Client · Tasks: T-010, T-100
"""

from __future__ import annotations

import os
from datetime import UTC, date, datetime
from pathlib import Path

import pytest
from ogk_agent.service.status import StatusWriter
from ogk_agent.store.atomic import read_bytes_with_retry, replace_with_retry, write_bytes_atomic
from ogk_agent.store.request_store import RequestStore
from ogk_agent.store.state_store import AgentState, StateStore


def _flaky_replace(monkeypatch: pytest.MonkeyPatch, failures: int) -> dict[str, int]:
    real = os.replace
    left = {"failures": failures, "calls": 0}

    def replace(source: Path, destination: Path) -> None:
        left["calls"] += 1
        if left["failures"]:
            left["failures"] -= 1
            raise PermissionError(13, "Access is denied")
        real(source, destination)

    monkeypatch.setattr(os, "replace", replace)
    monkeypatch.setattr("ogk_agent.store.atomic.time.sleep", lambda _s: None)
    return left


def test_a_transient_access_denied_is_retried(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source, destination = tmp_path / "a.tmp", tmp_path / "a.json"
    source.write_text("new", encoding="utf-8")
    destination.write_text("old", encoding="utf-8")
    calls = _flaky_replace(monkeypatch, failures=3)
    replace_with_retry(source, destination)
    assert destination.read_text(encoding="utf-8") == "new"
    assert calls["calls"] == 4


def test_a_permanent_access_denied_is_raised_after_the_last_attempt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, destination = tmp_path / "a.tmp", tmp_path / "a.json"
    source.write_text("new", encoding="utf-8")
    calls = _flaky_replace(monkeypatch, failures=100)
    with pytest.raises(PermissionError):
        replace_with_retry(source, destination, attempts=3)
    assert calls["calls"] == 3


def test_state_store_save_survives_a_transient_access_denied(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = StateStore(tmp_path / "state.json")
    state = AgentState(
        version=1,
        last_trusted_time=datetime(2026, 11, 29, 8, 0, tzinfo=UTC),
        day=date(2026, 11, 29),
        used_today_sec=120,
        budgets_used={},
        mono_since_reset_sec=500.0,
    )
    _flaky_replace(monkeypatch, failures=2)
    store.save(state)
    loaded = store.load()
    assert loaded.state is not None and loaded.state.used_today_sec == 120


def test_status_writer_survives_a_transient_access_denied(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "status.json"
    _flaky_replace(monkeypatch, failures=2)
    snapshot = {
        "phase": "IDLE",
        "used_sec": 0,
        "remaining_sec": 60,
        "quota_sec": 60,
        "flags": [],
        "policy_version": 0,
        "last_policy_error": None,
        "offline_mode": "normal",
        "gate_open": False,
        "budgets_left": {},
    }
    StatusWriter(path).write(snapshot, updated_at=datetime(2026, 11, 29, 8, 0, tzinfo=UTC))
    assert path.exists()


def _flaky_open(monkeypatch: pytest.MonkeyPatch, target: Path, failures: int) -> dict[str, int]:
    """Make opening `target` fail with "access denied" a number of times (T-100)."""
    real = Path.open
    left = {"failures": failures, "calls": 0}

    def open_(self: Path, *args: object, **kwargs: object):  # type: ignore[no-untyped-def]
        if self == target:
            left["calls"] += 1
            if left["failures"]:
                left["failures"] -= 1
                raise PermissionError(13, "Access is denied")
        return real(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "open", open_)
    monkeypatch.setattr("ogk_agent.store.atomic.time.sleep", lambda _s: None)
    return left


def test_t100_a_read_during_a_replace_is_retried(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "a.json"
    target.write_bytes(b"0123456789")
    calls = _flaky_open(monkeypatch, target, failures=2)
    assert read_bytes_with_retry(target, limit=4) == b"01234"
    assert calls["calls"] == 3


def test_t100_a_permanent_read_denial_is_raised(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "a.json"
    target.write_bytes(b"x")
    calls = _flaky_open(monkeypatch, target, failures=100)
    with pytest.raises(PermissionError):
        read_bytes_with_retry(target, limit=4, attempts=3)
    assert calls["calls"] == 3


def test_t100_a_missing_file_is_not_retried(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        read_bytes_with_retry(tmp_path / "absent.json", limit=4)


def test_t100_request_store_load_survives_a_read_during_a_replace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = RequestStore(tmp_path / "requests.json")
    store.save([])
    _flaky_open(monkeypatch, tmp_path / "requests.json", failures=2)
    assert store.load() == []
    assert store.health_code == "ok"


def test_write_bytes_atomic_writes_file_and_cleans_stale_temp_siblings(tmp_path: Path) -> None:
    target = tmp_path / "data.json"
    stale = tmp_path / f"data.json.{'a' * 32}.tmp"
    other_file_tmp = tmp_path / f"other.json.{'b' * 32}.tmp"
    non_hex_tmp = tmp_path / "data.json.nothex.tmp"
    stale.write_bytes(b"old-temp")
    other_file_tmp.write_bytes(b"other-temp")
    non_hex_tmp.write_bytes(b"keep-temp")

    write_bytes_atomic(target, b'{"ok": true}')

    assert target.read_bytes() == b'{"ok": true}'
    assert not stale.exists()
    assert other_file_tmp.exists()
    assert non_hex_tmp.exists()
