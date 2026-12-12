import asyncio
import hashlib
import os
import sys
import threading
import time
from collections.abc import Callable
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


_CRITICAL = [
    "CSRSS.EXE",
    "winlogon.exe",
    "lsass.exe",
    "smss.exe",
    "services.exe",
    "wininit.exe",
    "explorer.exe",
    "dwm.exe",
]


@pytest.mark.parametrize("name", _CRITICAL)
def test_critical_names_are_protected_inside_the_system_root(tmp_path: Path, name: str) -> None:
    guard = SystemPathGuard(tmp_path / "Windows", ())
    assert guard.is_protected(tmp_path / "Windows" / name, name)
    assert guard.is_protected(tmp_path / "Windows" / "System32" / name, name)


@pytest.mark.parametrize("name", _CRITICAL)
def test_f2_1_renamed_to_critical_name_outside_system_root_is_not_protected(tmp_path: Path, name: str) -> None:
    """A child must not escape a rule by copying a blocked game to `explorer.exe` in a user folder."""
    guard = SystemPathGuard(tmp_path / "Windows", ())
    assert not guard.is_protected(tmp_path / "Users" / "kid" / name, name)
    assert not guard.is_protected(tmp_path / name, name)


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


def test_s3_system_root_falls_back_to_windir_then_to_the_default_folder() -> None:
    """With no SystemRoot the guard must still protect Windows, never silently protect nothing."""
    windir = SystemPathGuard(None, (), environ={"windir": r"D:\WinNT"})
    assert windir.is_protected(r"D:\WinNT\System32\svchost.exe", "svchost.exe")
    assert not windir.is_protected(r"C:\Windows\System32\svchost.exe", "svchost.exe")
    default = SystemPathGuard(None, (), environ={})
    assert default.is_protected(r"C:\Windows\System32\svchost.exe", "svchost.exe")
    blank = SystemPathGuard("", (), environ={"SystemRoot": "  ", "windir": ""})
    assert blank.is_protected(r"C:\Windows\System32\svchost.exe", "svchost.exe")


def test_s3_system_root_wins_over_windir() -> None:
    guard = SystemPathGuard(None, (), environ={"SystemRoot": r"E:\Win", "windir": r"D:\WinNT"})
    assert guard.is_protected(r"E:\Win\x.exe", "x.exe")
    assert not guard.is_protected(r"D:\WinNT\x.exe", "x.exe")


def test_s3_unknown_system_root_is_an_error_not_an_empty_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(app_guard, "_FALLBACK_SYSTEM_ROOT", "")
    with pytest.raises(ValueError, match=r"^system_root_unknown$"):
        SystemPathGuard(None, (), environ={})


def test_s9_a_path_that_cannot_be_resolved_is_protected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail closed: if the image cannot be examined, it must not be ended."""
    guard = SystemPathGuard(tmp_path / "Windows", ())

    def broken(_path: str) -> str:
        raise OSError("cannot resolve")

    monkeypatch.setattr(os.path, "realpath", broken)
    assert guard.is_protected(tmp_path / "Users" / "kid" / "game.exe", "game.exe")
    monkeypatch.setattr(os.path, "realpath", lambda _path: (_ for _ in ()).throw(ValueError("embedded null")))
    assert guard.is_protected(tmp_path / "game.exe", "game.exe")


class _Blocker:
    """Make reads of chosen files wait until the test lets them go, like a dead network share."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, *names: str) -> None:
        self.release = threading.Event()
        self.opens: list[str] = []
        original_open = Path.open
        blocker = self

        def open_maybe_blocked(file: Path, *args: str, **kwargs: str) -> IO[bytes]:
            blocker.opens.append(file.name)
            if file.name in names:
                blocker.release.wait(10)
            return original_open(file, *args, **kwargs)

        monkeypatch.setattr(Path, "open", open_maybe_blocked)


async def test_s6_a_hash_that_hangs_times_out_and_logs_only_the_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    slow = tmp_path / "slow.exe"
    slow.write_bytes(b"data")
    blocker = _Blocker(monkeypatch, "slow.exe")
    try:
        with capture_logs() as logs:
            started = time.monotonic()
            assert await FileHasher(hash_timeout_sec=0.05).sha256(slow) is None
        assert time.monotonic() - started < 2
        assert logs == [{"event": "hash_timeout", "log_level": "warning"}]
    finally:
        blocker.release.set()


async def test_s6_a_hung_file_does_not_block_the_hashing_of_other_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    slow, fast = tmp_path / "slow.exe", tmp_path / "fast.exe"
    slow.write_bytes(b"slow data")
    fast.write_bytes(b"fast data")
    blocker = _Blocker(monkeypatch, "slow.exe")
    hasher = FileHasher(hash_timeout_sec=5)
    stuck = asyncio.create_task(hasher.sha256(slow))
    try:
        await asyncio.sleep(0.05)
        assert await asyncio.wait_for(hasher.sha256(fast), 1) == hashlib.sha256(b"fast data").hexdigest()
    finally:
        blocker.release.set()
    assert await asyncio.wait_for(stuck, 2) == hashlib.sha256(b"slow data").hexdigest()


async def test_s6_a_hung_file_is_read_once_and_its_late_result_is_kept(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Asking again while the first read hangs must not start more threads; the answer is cached."""
    slow = tmp_path / "slow.exe"
    slow.write_bytes(b"data")
    blocker = _Blocker(monkeypatch, "slow.exe")
    hasher = FileHasher(hash_timeout_sec=0.05)
    try:
        assert await hasher.sha256(slow) is None
        assert await hasher.sha256(slow) is None
        assert blocker.opens == ["slow.exe"]
    finally:
        blocker.release.set()
    await asyncio.sleep(0.2)
    assert await hasher.sha256(slow) == hashlib.sha256(b"data").hexdigest()
    assert blocker.opens == ["slow.exe"]  # the late result was cached: no second read


@pytest.mark.parametrize("timeout", [0, -1, float("inf"), float("nan")])
def test_s6_the_hash_timeout_must_be_positive_and_finite(timeout: float) -> None:
    with pytest.raises(ValueError, match="hash_timeout_sec"):
        FileHasher(hash_timeout_sec=timeout)


@pytest.mark.xfail(
    sys.platform == "win32",
    strict=True,
    reason="On Windows st_ctime_ns is the CREATION time, which an in-place rewrite keeps. "
    "The real fix is NTFS ChangeTime (GetFileInformationByHandleEx, FileBasicInfo).",
)
async def test_s2_an_in_place_rewrite_with_a_restored_mtime_is_hashed_again(tmp_path: Path) -> None:
    path = tmp_path / "game.exe"
    path.write_bytes(b"benign one")
    old_mtime = path.stat().st_mtime_ns
    hasher = FileHasher()
    assert await hasher.sha256(path) == hashlib.sha256(b"benign one").hexdigest()
    await asyncio.sleep(0.02)  # let the change time move even on coarse clocks
    path.write_bytes(b"blocked 22")  # same size, different bytes
    os.utime(path, ns=(old_mtime, old_mtime))  # the child restores the modification time
    assert path.stat().st_size == len(b"benign one")
    assert await hasher.sha256(path) == hashlib.sha256(b"blocked 22").hexdigest()


async def test_s2_a_replaced_file_with_the_same_size_and_mtime_is_hashed_again(tmp_path: Path) -> None:
    path, other = tmp_path / "game.exe", tmp_path / "other.exe"
    path.write_bytes(b"benign one")
    other.write_bytes(b"blocked 22")
    stamp = (1_700_000_000_000_000_000, 1_700_000_000_000_000_000)
    os.utime(path, ns=stamp)
    os.utime(other, ns=stamp)
    hasher = FileHasher()
    assert await hasher.sha256(path) == hashlib.sha256(b"benign one").hexdigest()
    path.unlink()
    os.replace(other, path)
    assert await hasher.sha256(path) == hashlib.sha256(b"blocked 22").hexdigest()


class _ReadHook:
    """Wrap the file object a hash read gets, to change the file while it is being read."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, on_read: Callable[[Path, int], bytes | None]) -> None:
        self.reads = 0
        original_open = Path.open
        hook = self

        class Wrapped:
            def __init__(self, file: IO[bytes], path: Path) -> None:
                self._file, self._path = file, path

            def read(self, size: int = -1) -> bytes:
                hook.reads += 1
                replaced = on_read(self._path, hook.reads)
                return self._file.read(size) if replaced is None else replaced

            def fileno(self) -> int:
                return self._file.fileno()

            def __enter__(self) -> "Wrapped":
                return self

            def __exit__(self, *_exc: object) -> None:
                self._file.close()

        def open_wrapped(file: Path, *args: str, **kwargs: str) -> Wrapped:
            return Wrapped(original_open(file, *args, **kwargs), file)

        monkeypatch.setattr(Path, "open", open_wrapped)


async def test_s9_a_directory_is_never_opened_or_hashed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    opened: list[Path] = []
    original_open = Path.open

    def counted(file: Path, *args: str, **kwargs: str) -> IO[bytes]:
        opened.append(file)
        return original_open(file, *args, **kwargs)

    monkeypatch.setattr(Path, "open", counted)
    assert await FileHasher().sha256(tmp_path) is None
    assert opened == []


@pytest.mark.skipif(os.name == "nt", reason="needs a POSIX character device")
async def test_s9_a_device_file_is_not_hashed_as_an_empty_program(monkeypatch: pytest.MonkeyPatch) -> None:
    """/dev/null reads as zero bytes: without the regular-file check it would 'hash' to the empty digest."""
    assert await FileHasher().sha256(Path(os.devnull)) is None


async def test_s9_a_file_that_grows_while_it_is_read_is_abandoned_early(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "game.exe"
    path.write_bytes(b"12345678")
    monkeypatch.setattr(app_guard, "_HASH_CHUNK_BYTES", 4)
    hook = _ReadHook(monkeypatch, lambda _path, count: b"more" if 2 < count < 50 else None)  # a lot of extra data
    assert await FileHasher().sha256(path) is None
    assert hook.reads <= 4  # it gave up as soon as more than the stat size arrived, not at end of file


async def test_s9_a_file_that_shrinks_while_it_is_read_is_not_hashed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "game.exe"
    path.write_bytes(b"12345678")
    monkeypatch.setattr(app_guard, "_HASH_CHUNK_BYTES", 4)
    _ReadHook(monkeypatch, lambda _path, count: b"" if count == 2 else None)  # EOF arrives early
    assert await FileHasher().sha256(path) is None


async def test_s9_a_file_replaced_while_it_is_read_is_not_cached(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Same size, different file by the time the read ends: the digest describes neither, so drop it."""
    path = tmp_path / "game.exe"
    path.write_bytes(b"12345678")
    original_mtime = path.stat().st_mtime_ns

    def touch_after_the_data(file: Path, count: int) -> bytes | None:
        if count == 2:  # the read that returns end-of-file
            os.utime(file, ns=(original_mtime + 5_000_000_000, original_mtime + 5_000_000_000))
        return None

    _ReadHook(monkeypatch, touch_after_the_data)
    assert await FileHasher().sha256(path) is None
