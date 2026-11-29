import hashlib
import os
import sys
from pathlib import Path
from typing import IO

import pytest
from ogk_agent.modules import app_guard
from ogk_agent.modules.app_guard import FileHasher, SystemPathGuard
from structlog.testing import capture_logs


async def test_f2_2_hash_cache_hit_and_invalidate_on_mtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "game.exe"
    path.write_bytes(b"first")
    os.utime(path, ns=(1_000_000_000, path.stat().st_mtime_ns))
    original_open = Path.open
    opens = 0

    def open_counted(file: Path, *args: str, **kwargs: str) -> IO[bytes]:
        nonlocal opens
        opens += 1
        return original_open(file, *args, **kwargs)

    hasher = FileHasher()
    with monkeypatch.context() as patch:
        patch.setattr(Path, "open", open_counted)
        assert await hasher.sha256(path) == hashlib.sha256(b"first").hexdigest()
        assert await hasher.sha256(path) == hashlib.sha256(b"first").hexdigest()
        assert opens == 1

    timestamp = path.stat().st_mtime_ns + 1_000_000_000
    path.write_bytes(b"other")
    os.utime(path, ns=(timestamp, timestamp))
    with monkeypatch.context() as patch:
        patch.setattr(Path, "open", open_counted)
        assert await hasher.sha256(path) == hashlib.sha256(b"other").hexdigest()
        assert opens == 2


async def test_large_file_skips_hash_and_logs_only_the_code(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "private.exe"
    path.write_bytes(b"12345")
    monkeypatch.setattr(app_guard, "_MAX_HASH_BYTES", 4)
    with capture_logs() as logs:
        assert await FileHasher().sha256(path) is None
    assert len(logs) == 1
    assert logs[0]["event"] == "hash_skipped_large"
    assert set(logs[0]) == {"event", "log_level"}


async def test_unreadable_file_returns_none(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "private.exe"
    path.touch()

    def denied(_path: Path, _mode: str) -> IO[bytes]:
        raise PermissionError

    monkeypatch.setattr(Path, "open", denied)
    hasher = FileHasher()
    assert await hasher.sha256(path) is None
    assert await hasher.sha256(tmp_path / "gone.exe") is None


def test_protected_paths_resolve_links_and_parent_segments(tmp_path: Path) -> None:
    system_root = tmp_path / "Windows"
    system_root.mkdir()
    own_root = tmp_path / "OGK"
    own_root.mkdir()
    alias = tmp_path / "alias"
    alias.symlink_to(system_root, target_is_directory=True)
    guard = SystemPathGuard(system_root, (own_root,))
    assert guard.is_protected(alias / "notepad.exe", "notepad.exe")
    assert guard.is_protected(own_root / ".." / "Windows" / "notepad.exe", "notepad.exe")
    assert guard.is_protected(system_root / ".." / "OGK" / "agent.exe", "agent.exe")
    assert not guard.is_protected(system_root / ".." / "game.exe", "game.exe")


def test_protected_paths_are_case_insensitive_and_match_whole_components(tmp_path: Path) -> None:
    guard = SystemPathGuard(tmp_path / "Windows", (tmp_path / "OGK",))
    assert guard.is_protected(tmp_path / "WINDOWS" / "game.exe", "game.exe")
    assert guard.is_protected(tmp_path / "ogk" / "agent.exe", "agent.exe")
    assert not guard.is_protected(tmp_path / "Windows.old" / "game.exe", "game.exe")
    windows = SystemPathGuard(r"C:\Windows", ())
    assert windows.is_protected(r"c:\WINDOWS\System32\svchost.exe", "svchost.exe")
    assert not windows.is_protected(r"C:\Windows.old\svchost.exe", "svchost.exe")


@pytest.mark.parametrize(
    "name",
    ["CSRSS.EXE", "winlogon.exe", "lsass.exe", "smss.exe", "services.exe", "wininit.exe", "explorer.exe", "dwm.exe"],
)
def test_critical_names_are_protected_outside_system_root(tmp_path: Path, name: str) -> None:
    assert SystemPathGuard(tmp_path / "Windows", ()).is_protected(tmp_path / name, name)


def test_default_roots_come_from_the_environment_and_agent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SystemRoot", str(tmp_path / "Windows"))
    monkeypatch.setattr(sys, "executable", str(tmp_path / "ogk" / "agent.exe"))
    guard = SystemPathGuard()
    assert guard.is_protected(tmp_path / "Windows" / "notepad.exe", "notepad.exe")
    assert guard.is_protected(tmp_path / "ogk" / "tray.exe", "tray.exe")


async def test_hash_cache_evicts_the_least_recently_used_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    original_open = Path.open
    opened: list[Path] = []
    paths = [tmp_path / name for name in ("first", "second", "third")]
    for path in paths:
        path.write_bytes(b"game")

    def open_counted(file: Path, *args: str, **kwargs: str) -> IO[bytes]:
        opened.append(file)
        return original_open(file, *args, **kwargs)

    monkeypatch.setattr(app_guard, "_HASH_CACHE_SIZE", 2)
    monkeypatch.setattr(Path, "open", open_counted)
    hasher = FileHasher()
    first, second, third = paths
    for path in (first, second, first, third, first, second):
        assert await hasher.sha256(path) == hashlib.sha256(b"game").hexdigest()
    assert opened == [first, second, third, second]
