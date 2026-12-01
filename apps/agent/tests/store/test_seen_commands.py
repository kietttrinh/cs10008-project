"""SeenCommands: one-time command ids survive restarts and are never forgotten silently.

Owner: SV-Client · Task: T-045
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from ogk_agent.store import seen_commands
from ogk_agent.store.seen_commands import SeenCommands, SeenCommandsError

START = datetime(2026, 10, 27, 9, 0, tzinfo=UTC)
MINUTE = timedelta(minutes=1)
HOUR = timedelta(hours=1)


class Now:
    def __init__(self) -> None:
        self.value = START

    def __call__(self) -> datetime:
        return self.value


def _id(number: int) -> str:
    return f"0192f0d1-0000-4000-8000-{number:012d}"


def _used(store: SeenCommands, number: int, not_after: datetime, issued_at: datetime = START) -> bool:
    return store.is_used(_id(number), issued_at, not_after)


@pytest.fixture
def now() -> Now:
    return Now()


@pytest.fixture
def path(tmp_path: Path) -> Path:
    return tmp_path / "seen_commands.json"


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"not json",
        b"\xff\xfe",
        b"[]",
        b"{}",
        b'{"v": 2, "damaged_floor": null, "forgotten": null, "ids": {}}',
        b'{"v": true, "damaged_floor": null, "forgotten": null, "ids": {}}',
        b'{"v": 1, "damaged_floor": null, "forgotten": null, "ids": []}',
        b'{"v": 1, "damaged_floor": null, "forgotten": null, "ids": {"a": 5}}',
        b'{"v": 1, "damaged_floor": null, "forgotten": null, "ids": {"a": "2026-10-27T09:00:00"}}',
        b'{"v": 1, "damaged_floor": null, "forgotten": null, "ids": {"a": "2026-10-27T09:00:00Z"}}',
        b'{"v": 1, "damaged_floor": "soon", "forgotten": null, "ids": {}}',
        b'{"v": 1, "damaged_floor": null, "forgotten": 7, "ids": {}}',
        b'{"v": 1, "damaged_floor": null, "forgotten": null, "ids": {}, "extra": 1}',
        b"[" * 100_000,
        b" " * (300 * 1024),
    ],
)
def test_f4_2_damaged_seen_file_fails_closed(path: Path, now: Now, content: bytes) -> None:
    path.write_bytes(content)
    store = SeenCommands(path, now)
    store.load()
    assert store.damaged
    # Anything issued before the damage was noticed may be an id we have lost.
    assert _used(store, 1, START + HOUR, issued_at=START - MINUTE)
    assert _used(store, 1, START + HOUR, issued_at=START)
    assert not _used(store, 2, START + HOUR, issued_at=START + MINUTE)


def test_f4_2_damage_floor_survives_a_restart(path: Path, now: Now) -> None:
    path.write_bytes(b"junk")
    SeenCommands(path, now).load()
    now.value = START + HOUR
    again = SeenCommands(path, now)
    assert _used(again, 1, START + 2 * HOUR, issued_at=START - MINUTE)
    assert not again.damaged  # the repaired file is readable, the floor inside it stays


def test_f4_2_unreadable_seen_file_fails_closed(path: Path, now: Now) -> None:
    path.mkdir()  # reading a folder raises OSError, and so does writing over it
    store = SeenCommands(path, now)
    assert _used(store, 1, START + HOUR, issued_at=START)
    assert store.damaged
    with pytest.raises(SeenCommandsError):  # an id that cannot be saved must not run
        store.record(_id(2), START + HOUR)


def test_f4_2_missing_file_is_a_first_run(path: Path, now: Now) -> None:
    store = SeenCommands(path, now)
    assert not _used(store, 1, START + HOUR)
    assert not store.damaged


def test_f4_2_seen_id_survives_restart(path: Path, now: Now) -> None:
    SeenCommands(path, now).record(_id(1), START + 5 * MINUTE)
    again = SeenCommands(path, now)
    assert _used(again, 1, START + 5 * MINUTE)
    assert not _used(again, 2, START + 5 * MINUTE)


def test_f4_2_id_kept_until_one_hour_after_not_after(path: Path, now: Now) -> None:
    store = SeenCommands(path, now)
    store.record(_id(1), START + 5 * MINUTE)
    now.value = START + 5 * MINUTE + HOUR
    store.record(_id(2), now.value + 5 * MINUTE)
    assert _id(1) in json.loads(path.read_text())["ids"]
    now.value += timedelta(seconds=1)
    store.record(_id(3), now.value + 5 * MINUTE)
    assert _id(1) not in json.loads(path.read_text())["ids"]


def test_f4_2_forgotten_id_stays_refused_when_time_goes_back(path: Path, now: Now) -> None:
    """The first server sync may set trusted time back after ids were already pruned."""
    store = SeenCommands(path, now)
    store.record(_id(1), START + 5 * MINUTE)
    now.value = START + 48 * HOUR
    store.record(_id(2), now.value + 5 * MINUTE)
    now.value = START
    again = SeenCommands(path, now)
    assert _used(again, 1, START + 5 * MINUTE)
    assert not _used(again, 3, START + 10 * MINUTE)


def test_f4_2_full_store_refuses_instead_of_forgetting(path: Path, now: Now) -> None:
    store = SeenCommands(path, now, max_entries=3)
    for number in range(3):
        store.record(_id(number), START + HOUR)
    with pytest.raises(SeenCommandsError) as caught:
        store.record(_id(3), START + HOUR)
    assert caught.value.code == "seen_store_full"
    assert all(_used(store, number, START + HOUR) for number in range(3))
    now.value = START + 3 * HOUR  # expired entries make room again
    store.record(_id(3), now.value + HOUR)


def test_f4_2_default_size_is_bounded_and_readable(path: Path, now: Now) -> None:
    store = SeenCommands(path, now)
    for number in range(seen_commands.MAX_ENTRIES):
        store.record(_id(number), START + HOUR)
    with pytest.raises(SeenCommandsError):
        store.record(_id(seen_commands.MAX_ENTRIES), START + HOUR)
    again = SeenCommands(path, now)
    assert _used(again, 0, START + HOUR)
    assert not again.damaged


def test_f4_2_failed_write_raises_and_keeps_old_file(path: Path, now: Now, monkeypatch: pytest.MonkeyPatch) -> None:
    store = SeenCommands(path, now)
    store.record(_id(1), START + HOUR)
    before = path.read_bytes()

    def refuse(*_args: object) -> None:
        raise PermissionError("locked")

    monkeypatch.setattr(seen_commands, "replace_with_retry", refuse)
    with pytest.raises(SeenCommandsError) as caught:
        store.record(_id(2), START + HOUR)
    assert caught.value.code == "seen_store_write_failed"
    assert path.read_bytes() == before
    assert list(path.parent.glob("*.tmp")) == []
    # Not remembered in memory either: it never ran, so a later delivery may run it.
    assert not _used(store, 2, START + HOUR)
    assert _used(store, 1, START + HOUR)


def test_f4_2_ids_compare_without_case(path: Path, now: Now) -> None:
    store = SeenCommands(path, now)
    store.record(_id(1).upper(), START + HOUR)
    assert _used(store, 1, START + HOUR)
