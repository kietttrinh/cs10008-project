"""Check that saved counters survive restarts and damaged files.

Owner: SV-Client · Task: T-024
"""

import json
import math
import os
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, date, datetime
from pathlib import Path
from threading import Barrier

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

    state = replace(STATE, warned_minutes=(10, 5), extra_minutes_today=10)
    store.save(state)

    assert json.loads(path.read_bytes()) == {**WIRE_STATE, "warned_minutes": [10, 5], "extra_minutes_today": 10}
    assert store.load() == LoadedState(state, corrupt=False, clamped=False)


def test_state_missing(tmp_path: Path) -> None:
    assert StateStore(tmp_path / "state.json").load() == LoadedState(None, corrupt=False, clamped=False)


def test_state_save_creates_parent_folder(tmp_path: Path) -> None:
    path = tmp_path / "data" / "usage" / "state.json"

    StateStore(path).save(STATE)

    assert path.is_file()


def test_state_atomic_when_replace_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "state.json"
    store = StateStore(path)
    store.save(STATE)
    original = path.read_bytes()

    def fail_replace(source: Path, destination: Path) -> None:
        assert source.parent == path.parent
        assert source != path
        assert source != path.with_suffix(".json.tmp")
        assert destination == path
        assert json.loads(source.read_bytes())["used_today_sec"] == 180
        assert destination.read_bytes() == original
        raise OSError("replace failed")

    monkeypatch.setattr(os, "replace", fail_replace)

    with pytest.raises(OSError, match="replace failed"):
        store.save(replace(STATE, used_today_sec=180))

    assert path.read_bytes() == original
    assert list(tmp_path.iterdir()) == [path]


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
    assert list(tmp_path.iterdir()) == [path]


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
    assert path.with_suffix(".json.tmp").read_text(encoding="utf-8") == '{"version":'


def test_two_writers_can_replace_the_state_independently(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "state.json"
    first_store, second_store = StateStore(path), StateStore(path)
    second_state = replace(STATE, used_today_sec=180)
    first_store.save(STATE)
    ready = Barrier(2)
    real_replace = os.replace

    first_attempt: set[int] = set()

    def overlap_replaces(source: Path, destination: Path) -> None:
        # A retry after the Windows "access denied" must not wait for a partner that already passed.
        thread = threading.get_ident()
        if thread in first_attempt:
            real_replace(source, destination)
            return
        first_attempt.add(thread)
        # Both files must be complete before either writer publishes its version.
        ready.wait(timeout=2)
        state = StateStore(path).load()
        assert not state.corrupt and state.state in (STATE, second_state)
        assert json.loads(source.read_bytes())["used_today_sec"] in (120, 180)
        ready.wait(timeout=2)
        real_replace(source, destination)

    monkeypatch.setattr(os, "replace", overlap_replaces)
    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(first_store.save, STATE)
        second = executor.submit(second_store.save, second_state)
        first.result(timeout=5)
        second.result(timeout=5)

    loaded = StateStore(path).load()
    assert not loaded.corrupt and loaded.state in (STATE, second_state)
    assert list(tmp_path.iterdir()) == [path]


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


def test_legacy_state_defaults_to_no_warnings_or_extra_time(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    path.write_text(json.dumps(WIRE_STATE), encoding="utf-8")

    loaded = StateStore(path).load()
    assert loaded.state is not None and not loaded.corrupt and not loaded.clamped
    assert loaded.state.warned_minutes == ()
    assert loaded.state.extra_minutes_today == 0


@pytest.mark.parametrize(("raw", "expected"), [(1441, 1440), (-1, 0), (True, 0), (1.5, 0), ("1", 0)])
def test_state_clamps_or_drops_bad_extra_minutes(tmp_path: Path, raw: object, expected: int) -> None:
    path = tmp_path / "state.json"
    path.write_text(
        json.dumps({**WIRE_STATE, "warned_minutes": [10, 5, 99, True, "1", 10], "extra_minutes_today": raw}),
        encoding="utf-8",
    )

    loaded = StateStore(path).load()
    assert loaded.state is not None and loaded.clamped and not loaded.corrupt
    assert loaded.state.warned_minutes == (10, 5)
    assert loaded.state.extra_minutes_today == expected


@pytest.mark.parametrize(
    ("field", "invalid"),
    [
        ("day", "2019-12-31"),
        ("day", "9999-12-31"),
        ("last_trusted_time", "2019-12-31T23:59:59+00:00"),
        ("last_trusted_time", "9999-12-31T23:59:59+00:00"),
    ],
)
def test_state_rejects_implausible_dates(tmp_path: Path, field: str, invalid: str) -> None:
    path = tmp_path / "state.json"
    path.write_text(json.dumps({**WIRE_STATE, field: invalid}), encoding="utf-8")

    assert StateStore(path).load() == LoadedState(None, corrupt=True)


def test_save_and_load_share_the_64_entry_budget_limit(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    store = StateStore(path)
    budgets = {f"group_{i}": i for i in range(64)}
    state = replace(STATE, budgets_used=budgets)
    store.save(replace(state, budgets_used={**budgets, "overflow": 5}))

    assert json.loads(path.read_bytes())["budgets_used"] == budgets
    assert store.load() == LoadedState(state, corrupt=False)


def test_parent_lock_and_schedule_override_round_trip(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    store = StateStore(path)
    state = replace(STATE, parent_lock_by="Mum", schedule_override_sec=900)
    store.save(state)

    wire = json.loads(path.read_bytes())
    assert wire["parent_lock_by"] == "Mum" and wire["schedule_override_sec"] == 900
    assert store.load() == LoadedState(state, corrupt=False, clamped=False)


def test_default_parent_fields_are_not_written_and_old_files_load_as_not_locked(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    store = StateStore(path)
    store.save(STATE)
    assert "parent_lock_by" not in json.loads(path.read_bytes())
    assert "schedule_override_sec" not in json.loads(path.read_bytes())

    path.write_text(json.dumps(WIRE_STATE), encoding="utf-8")
    loaded = store.load()
    assert loaded.state is not None and not loaded.corrupt and not loaded.clamped
    assert loaded.state.parent_lock_by is None and loaded.state.schedule_override_sec == 0


@pytest.mark.parametrize("raw", [True, 7, "", "x" * 65, ["Mum"]])
def test_bad_parent_lock_name_is_state_corruption(tmp_path: Path, raw: object) -> None:
    path = tmp_path / "state.json"
    path.write_text(json.dumps({**WIRE_STATE, "parent_lock_by": raw}), encoding="utf-8")

    assert StateStore(path).load() == LoadedState(None, corrupt=True)


@pytest.mark.parametrize(
    ("raw", "expected"), [(14401, 0), (10**9, 0), (-1, 0), (True, 0), (1.5, 0), ("1", 0), (14400, 14400)]
)
def test_state_drops_an_out_of_range_schedule_override(tmp_path: Path, raw: object, expected: int) -> None:
    path = tmp_path / "state.json"
    path.write_text(json.dumps({**WIRE_STATE, "schedule_override_sec": raw}), encoding="utf-8")

    loaded = StateStore(path).load()
    assert loaded.state is not None and not loaded.corrupt
    assert loaded.clamped is (raw != 14400)  # the largest legal grant is not a tamper sign
    assert loaded.state.schedule_override_sec == expected


# ---------------------------------------------------------------- per-program ledger (T-090)


def _write_wire(path: Path, **extra: object) -> None:
    path.write_text(json.dumps({**WIRE_STATE, **extra}), encoding="utf-8")


def test_f1_3_old_state_file_loads_without_ledger(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    _write_wire(path)  # the current format, without the new field

    loaded = StateStore(path).load()

    assert loaded.corrupt is False and loaded.clamped is False
    assert loaded.state is not None and loaded.state.usage_by_subject == {}
    assert loaded.state.used_today_sec == 120


def test_f3_3_ledger_round_trip_and_file_shape(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    store = StateStore(path)
    state = replace(STATE, usage_by_subject={"games": {"minecraft.exe": 12.5}, "": {"unknown": 3.0}})

    store.save(state)

    assert json.loads(path.read_bytes())["usage_by_subject"] == state.usage_by_subject
    assert store.load() == LoadedState(state, corrupt=False, clamped=False)


def test_f3_3_empty_ledger_is_not_written(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    StateStore(path).save(STATE)
    assert "usage_by_subject" not in json.loads(path.read_bytes())


def test_f3_3_full_ledger_stays_under_64_kib(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    ledger = {"games": {f"{i:03}" + "s" * 250: 86_399.123 for i in range(100)}}
    StateStore(path).save(replace(STATE, usage_by_subject=ledger))

    assert path.stat().st_size < 64 * 1024
    loaded = StateStore(path).load()
    assert loaded.state is not None
    assert (
        sum(len(v) for v in loaded.state.usage_by_subject.values()) == 81
    )  # 80 programs + the "other" key of their category


MALFORMED_LEDGERS = [
    {"games": {"a.exe": -5, "b.exe": 10**30, "c.exe": 1e999}},
    {1: {"a.exe": 1}},
    {"games": {1: 1, None: 2}},
    ["not", "a", "dict"],
    "text",
    5,
    {"games": ["a.exe"]},
    {"Bad Category!": {"a.exe": 1}},
    {"games": {"café.exe": 1, "a/b.exe": 2, "x" * 300: 3}},
]


@pytest.mark.parametrize("ledger", MALFORMED_LEDGERS)
def test_f3_3_malformed_ledger_never_marks_state_corrupt(tmp_path: Path, ledger: object) -> None:
    path = tmp_path / "state.json"
    # Huge floats such as 1e999 are written as Infinity by json.dumps, which the loader must survive too.
    _write_wire(path, usage_by_subject=ledger, parent_lock_by="Mum", budgets_used={"games": 42})

    loaded = StateStore(path).load()

    assert loaded.corrupt is False and loaded.clamped is False
    assert loaded.state is not None
    assert loaded.state.used_today_sec == 120
    assert loaded.state.parent_lock_by == "Mum"
    assert loaded.state.budgets_used == {"games": 42}
    assert all(
        0 <= seconds <= 86_400 for subjects in loaded.state.usage_by_subject.values() for seconds in subjects.values()
    )


def test_f3_3_malformed_ledger_blobs_inside_the_file_limit(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    blob = {"games": {f"p{i}.exe": 1 for i in range(15_000)}}  # about 240 KB, still below the 256 KiB limit
    _write_wire(path, usage_by_subject=blob, parent_lock_by="Mum")
    assert 200_000 < path.stat().st_size < MAX_FILE_BYTES

    loaded = StateStore(path).load()

    assert loaded.corrupt is False and loaded.clamped is False
    assert loaded.state is not None and loaded.state.parent_lock_by == "Mum"
    assert sum(len(v) for v in loaded.state.usage_by_subject.values()) <= 100

    nested = "[" * 2_000 + "]" * 2_000  # deep, but a depth the JSON parser itself accepts
    path.write_text(
        json.dumps(WIRE_STATE)[:-1] + ', "parent_lock_by": "Mum", "usage_by_subject": {"games": ' + nested + "}}",
        encoding="utf-8",
    )
    loaded = StateStore(path).load()
    assert loaded.corrupt is False and loaded.clamped is False
    assert loaded.state is not None and loaded.state.parent_lock_by == "Mum"
    assert loaded.state.usage_by_subject == {}


def test_f3_3_in_memory_store_copies_the_ledger_deeply() -> None:
    store = InMemoryStateStore()
    ledger = {"games": {"a.exe": 1.0}}
    store.save(replace(STATE, usage_by_subject=ledger))
    ledger["games"]["a.exe"] = 99.0
    loaded = store.load().state
    assert loaded is not None and loaded.usage_by_subject == {"games": {"a.exe": 1.0}}
    loaded.usage_by_subject["games"]["a.exe"] = 5.0
    again = store.load().state
    assert again is not None and again.usage_by_subject == {"games": {"a.exe": 1.0}}
