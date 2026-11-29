"""Check that saved counters survive restarts and damaged files.

Owner: SV-Client · Task: T-024
"""

import json
import math
import os
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from dataclasses import replace
from datetime import UTC, date, datetime
from pathlib import Path
from threading import Event

import pytest
from ogk_agent.store.state_store import AgentState, InMemoryStateStore, LoadedState, StateStore, StateStoreLike

STATE = AgentState(1, datetime(2026, 11, 29, 20, 0, tzinfo=UTC), date(2026, 11, 30), 120, {"games": 42}, 123.5)
WIRE_STATE = {
    "version": 1,
    "last_trusted_time": "2026-11-29T20:00:00+00:00",
    "day": "2026-11-30",
    "used_today_sec": 120,
    "budgets_used": {"games": 42},
    "mono_since_reset_sec": 123.5,
}
MAX_FILE_BYTES = 256 * 1024


def test_state_round_trip(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    store = StateStore(path)

    store.save(STATE)

    assert json.loads(path.read_bytes()) == WIRE_STATE
    assert store.load() == LoadedState(STATE, corrupt=False, clamped=False)


def test_state_missing(tmp_path: Path) -> None:
    assert StateStore(tmp_path / "state.json").load() == LoadedState(None, corrupt=False, clamped=False)


def test_state_save_creates_parent_folder(tmp_path: Path) -> None:
    path = tmp_path / "data" / "usage" / "state.json"

    StateStore(path).save(STATE)

    assert path.is_file()


def test_state_atomic_when_replace_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "state.json"
    temp = tmp_path / "state.json.tmp"
    store = StateStore(path)
    store.save(STATE)
    original = path.read_bytes()

    def fail_replace(source: Path, destination: Path) -> None:
        assert source == temp
        assert destination == path
        assert json.loads(source.read_bytes())["used_today_sec"] == 180
        assert destination.read_bytes() == original
        raise OSError("replace failed")

    monkeypatch.setattr(os, "replace", fail_replace)

    with pytest.raises(OSError, match="replace failed"):
        store.save(replace(STATE, used_today_sec=180))

    assert path.read_bytes() == original
    assert not temp.exists()


def test_state_atomic_when_sync_is_interrupted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "state.json"
    store = StateStore(path)
    store.save(STATE)

    def interrupt(_descriptor: int) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(os, "fsync", interrupt)

    with pytest.raises(KeyboardInterrupt):
        store.save(replace(STATE, used_today_sec=180))

    assert store.load() == LoadedState(STATE, corrupt=False, clamped=False)
    assert not path.with_suffix(".json.tmp").exists()


def test_f1_5_reboot_resumes_counter(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    StateStore(path).save(STATE)
    # A crash can leave a partial temporary write beside the last complete save.
    path.with_suffix(".json.tmp").write_text('{"version":', encoding="utf-8")
    restarted = StateStore(path)

    assert restarted.load() == LoadedState(STATE, corrupt=False, clamped=False)

    updated = replace(STATE, used_today_sec=180)
    restarted.save(updated)
    assert restarted.load() == LoadedState(updated, corrupt=False, clamped=False)
    assert not path.with_suffix(".json.tmp").exists()


def test_concurrent_saves_share_the_temporary_path_safely(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "state.json"
    first_ready = Event()
    finish_first = Event()
    second_started = Event()
    real_replace = os.replace
    second_state = replace(STATE, used_today_sec=180)

    def pause_first_replace(source: Path, destination: Path) -> None:
        if not first_ready.is_set():
            first_ready.set()
            assert finish_first.wait(timeout=5)
        real_replace(source, destination)

    def save_second() -> None:
        second_started.set()
        StateStore(path).save(second_state)

    monkeypatch.setattr(os, "replace", pause_first_replace)
    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(StateStore(path).save, STATE)
        try:
            assert first_ready.wait(timeout=5)
            second = executor.submit(save_second)
            assert second_started.wait(timeout=5)
            # Give the second writer a chance to claim the shared file while the first is paused.
            with suppress(TimeoutError):
                second.result(timeout=0.1)
        finally:
            finish_first.set()
        first.result(timeout=5)
        second.result(timeout=5)

    assert StateStore(path).load() == LoadedState(second_state, corrupt=False, clamped=False)


@pytest.mark.parametrize(
    "content",
    [
        b"not JSON",
        b"\xff",
        b"null",
        b"[]",
        b"{}",
        json.dumps({**WIRE_STATE, "version": 2}).encode(),
        json.dumps({**WIRE_STATE, "version": True}).encode(),
        json.dumps({**WIRE_STATE, "version": 1.0}).encode(),
        json.dumps({**WIRE_STATE, "extra": 0}).encode(),
        json.dumps({**WIRE_STATE, "day": "2026-02-29"}).encode(),
        json.dumps({**WIRE_STATE, "last_trusted_time": "2026-11-29T20:00:00"}).encode(),
        json.dumps({**WIRE_STATE, "last_trusted_time": "2026-11-29T20:00:00+01:00"}).encode(),
        json.dumps({**WIRE_STATE, "used_today_sec": "120"}).encode(),
        json.dumps({**WIRE_STATE, "used_today_sec": 120.5}).encode(),
        json.dumps({**WIRE_STATE, "mono_since_reset_sec": None}).encode(),
        json.dumps({**WIRE_STATE, "budgets_used": []}).encode(),
        json.dumps({**WIRE_STATE, "budgets_used": {"games": "42"}}).encode(),
        b"[" * 2000 + b"]" * 2000,
        json.dumps(WIRE_STATE).encode().ljust(MAX_FILE_BYTES + 1),
    ],
)
def test_state_corrupt_variants(tmp_path: Path, content: bytes) -> None:
    path = tmp_path / "state.json"
    path.write_bytes(content)

    assert StateStore(path).load() == LoadedState(None, corrupt=True, clamped=False)


def test_state_loads_at_size_limit(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    path.write_bytes(json.dumps(WIRE_STATE).encode().ljust(MAX_FILE_BYTES))

    assert StateStore(path).load() == LoadedState(STATE, corrupt=False, clamped=False)


def test_state_unreadable_path(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    path.mkdir()

    assert StateStore(path).load() == LoadedState(None, corrupt=True, clamped=False)


def test_f1_5_corrupt_state_is_safe(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    path.write_text('{"version":1,"used_today_sec":', encoding="utf-8")

    result = StateStore(path).load()

    assert result.state is None
    assert result.corrupt


@pytest.mark.parametrize(
    ("field", "raw", "expected"),
    [
        ("used_today_sec", -1, 0),
        ("used_today_sec", 86_401, 86_400),
        ("mono_since_reset_sec", -0.25, 0.0),
        ("mono_since_reset_sec", 2_592_000.25, 2_592_000.0),
        ("budgets_used", {"games": -1, "learning": 86_401}, {"games": 0, "learning": 86_400}),
    ],
)
def test_state_clamps_values_outside_range(tmp_path: Path, field: str, raw: object, expected: object) -> None:
    path = tmp_path / "state.json"
    path.write_text(json.dumps({**WIRE_STATE, field: raw}), encoding="utf-8")

    result = StateStore(path).load()

    assert result == LoadedState(replace(STATE, **{field: expected}), corrupt=False, clamped=True)


@pytest.mark.parametrize("invalid", ["true", "false", "NaN", "Infinity", "-Infinity", "-0", "-0.0", "9" * 5000])
def test_state_discards_invalid_numbers(tmp_path: Path, invalid: str) -> None:
    path = tmp_path / "state.json"
    mark = "INVALID_NUMBER"
    data = {**WIRE_STATE, "used_today_sec": mark, "mono_since_reset_sec": mark, "budgets_used": {"games": mark}}
    path.write_text(json.dumps(data).replace(json.dumps(mark), invalid), encoding="utf-8")

    result = StateStore(path).load()

    assert result == LoadedState(
        replace(STATE, used_today_sec=86_400, mono_since_reset_sec=0.0, budgets_used={}),
        corrupt=False,
        clamped=True,
    )
    assert result.state is not None
    assert math.copysign(1.0, result.state.mono_since_reset_sec) == 1.0


def test_state_caps_budget_entries_and_skips_bad_categories(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    accepted = {f"group_{i}": i for i in range(64)}
    budgets = {"Uppercase": 1, "a" * 33: 2, "games\n": 3, "1game": 4, **accepted, "overflow": 5}
    path.write_text(json.dumps({**WIRE_STATE, "budgets_used": budgets}), encoding="utf-8")

    assert StateStore(path).load() == LoadedState(replace(STATE, budgets_used=accepted), corrupt=False, clamped=True)


def test_memory_store_records_saves_in_order() -> None:
    memory = InMemoryStateStore()
    store: StateStoreLike = memory
    assert store.load() == LoadedState(None, corrupt=False, clamped=False)

    second = replace(STATE, used_today_sec=180)
    store.save(STATE)
    store.save(second)

    assert memory.saves == [STATE, second]
    assert store.load() == LoadedState(second, corrupt=False, clamped=False)


def test_memory_store_keeps_a_snapshot_of_budgets() -> None:
    store = InMemoryStateStore()
    state = replace(STATE, budgets_used={"games": 1})
    store.save(state)
    state.budgets_used["games"] = 2

    first_load = store.load().state
    assert first_load is not None
    assert first_load.budgets_used == {"games": 1}
    first_load.budgets_used["games"] = 3

    assert store.load().state == replace(state, budgets_used={"games": 1})
