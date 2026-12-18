"""Check the tray bundle's trust rules on any host.

Owner: SV-Client · Task: T-101
"""

from __future__ import annotations

from pathlib import PureWindowsPath

import pytest
from ogk_agent.platform.windows.file_owner import FileAce, ImageRefused, pin_tray_image

EXE = PureWindowsPath(r"C:\Program Files\OGK\ogk-tray\ogk-tray.exe")
BUNDLE = EXE.parent
INTERNAL = BUNDLE / "_internal"
PLUGIN = INTERNAL / "plugin.dll"
SYSTEM = "S-1-5-18"
USER = "S-1-5-21-1-2-3-1001"
TRUSTED_INSTALLER = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"


class FileApi:
    def __init__(self) -> None:
        self.reparse: set[PureWindowsPath] = set()
        self.acls: dict[PureWindowsPath, list[FileAce] | None] = {}
        self.owners: dict[PureWindowsPath, str] = {}
        self.visited: list[PureWindowsPath] = []
        self.opened: set[PureWindowsPath] = set()
        self.final = "\\\\?\\" + str(EXE).lower()

    def attributes(self, path: PureWindowsPath) -> int:
        self.visited.append(path)
        return (0x400 if path in self.reparse else 0) | (0x10 if path not in (EXE, PLUGIN) else 0)

    def children(self, path: PureWindowsPath) -> list[PureWindowsPath]:
        return {BUNDLE: [EXE, INTERNAL], INTERNAL: [PLUGIN]}[path]

    def open(self, path: PureWindowsPath, *, pin: bool) -> PureWindowsPath:
        assert pin == (path == EXE)
        self.opened.add(path)
        return path

    def close(self, handle: PureWindowsPath) -> None:
        self.opened.remove(handle)

    def security(self, handle: PureWindowsPath) -> tuple[str, list[FileAce] | None]:
        return self.owners.get(handle, SYSTEM), self.acls.get(handle, [])

    def handle_attributes(self, handle: PureWindowsPath) -> int:
        assert handle == EXE and handle in self.opened
        return 0

    def final_path(self, handle: PureWindowsPath) -> str:
        assert handle == EXE and handle in self.opened
        return self.final


@pytest.mark.parametrize("mask", [2, 4, 16, 64, 256, 0x10000, 0x40000, 0x80000, 0x40000000, 0x10000000])
def test_t101_refuses_writable_dacl(mask: int) -> None:
    api = FileApi()
    api.acls[EXE.parents[2]] = [FileAce(0, 0, mask, USER)]
    with pytest.raises(ImageRefused, match="writable_dacl"), pin_tray_image(EXE, api):
        pytest.fail("writable parent accepted")
    assert not api.opened


@pytest.mark.parametrize("path", [*EXE.parents, EXE, INTERNAL, PLUGIN])
def test_t101_refuses_reparse_point(path: PureWindowsPath) -> None:
    api = FileApi()
    api.reparse.add(path)
    with pytest.raises(ImageRefused, match="reparse_point"), pin_tray_image(EXE, api):
        pytest.fail("reparse point accepted")
    assert not api.opened


@pytest.mark.parametrize("path", [INTERNAL, PLUGIN])
def test_t101_refuses_writable_internal(path: PureWindowsPath) -> None:
    api = FileApi()
    api.acls[path] = [FileAce(0, 0, 2, USER)]
    with pytest.raises(ImageRefused, match="writable_dacl"), pin_tray_image(EXE, api):
        pytest.fail("writable dependency accepted")


def test_t101_allows_trustedinstaller_ace_and_holds_file_handle() -> None:
    api = FileApi()
    api.acls[EXE.parents[2]] = [FileAce(0, 0, 0x10000000, TRUSTED_INSTALLER), FileAce(0, 8, 2, USER)]
    with pin_tray_image(EXE, api):
        assert api.opened == {EXE}
        assert set(api.visited) == {*EXE.parents, EXE, INTERNAL, PLUGIN}
    assert not api.opened


@pytest.mark.parametrize("dacl", [None, [FileAce(5, 0, 2, SYSTEM)]], ids=["null", "unknown-ace"])
def test_t101_refuses_null_dacl_and_unknown_aces(dacl: list[FileAce] | None) -> None:
    api = FileApi()
    api.acls[EXE] = dacl
    with pytest.raises(ImageRefused), pin_tray_image(EXE, api):
        pytest.fail("unsafe ACL accepted")
    assert not api.opened


def test_t101_refuses_untrusted_owner_and_unexpected_final_path() -> None:
    api = FileApi()
    api.owners[EXE] = USER
    with pytest.raises(ImageRefused, match="untrusted_owner"), pin_tray_image(EXE, api):
        pytest.fail("untrusted owner accepted")
    del api.owners[EXE]
    api.final = str(EXE.with_name("different.exe"))
    with pytest.raises(ImageRefused, match="final_path"), pin_tray_image(EXE, api):
        pytest.fail("unexpected final path accepted")
    assert not api.opened


def test_t101_pin_checks_reparse_attribute_on_open_handle() -> None:
    class ReparseOnlyOnHandle(FileApi):
        def handle_attributes(self, handle: PureWindowsPath) -> int:
            assert handle == EXE and handle in self.opened
            return 0x400

    api = ReparseOnlyOnHandle()
    with pytest.raises(ImageRefused, match="reparse_point"), pin_tray_image(EXE, api):
        pytest.fail("handle reported a reparse point")
    assert not api.opened


def test_t101_pin_follows_reparse_point_to_check_final_path(monkeypatch: pytest.MonkeyPatch) -> None:
    import sys
    from types import SimpleNamespace
    from unittest.mock import Mock

    from ogk_agent.platform.windows.file_owner import Win32FileSecurity

    create = Mock()
    monkeypatch.setitem(sys.modules, "win32file", SimpleNamespace(CreateFile=create))
    monkeypatch.setitem(
        sys.modules,
        "win32con",
        SimpleNamespace(
            READ_CONTROL=0x20000,
            GENERIC_READ=0x80000000,
            FILE_SHARE_READ=1,
            OPEN_EXISTING=3,
        ),
    )
    Win32FileSecurity().open(EXE, pin=True)
    assert create.call_args.args[5] & 0x00200000 == 0


@pytest.mark.parametrize(("winerror", "expected"), [(2, "image_missing"), (3, "image_missing"), (5, "access_denied")])
async def test_t101_win32_attributes_uses_getfileattributesw_and_maps_errors(
    monkeypatch: pytest.MonkeyPatch, winerror: int, expected: str
) -> None:
    import ctypes
    from unittest.mock import Mock

    from ogk_agent.platform.windows.file_owner import Win32FileSecurity
    from ogk_agent.platform.windows.tray_launcher import WtsTrayLauncher

    from apps.agent.tests.platform.test_t101_tray_launcher import Win32Fake

    class FakeWinError(OSError):
        def __init__(self, code: int) -> None:
            super().__init__(code, "win32")
            self.winerror = code

    kernel = Mock()
    kernel.GetFileAttributesW.return_value = 0xFFFFFFFF
    monkeypatch.setattr(ctypes, "WinDLL", lambda name, use_last_error=False: kernel, raising=False)
    monkeypatch.setattr(ctypes, "get_last_error", lambda: winerror, raising=False)
    monkeypatch.setattr(ctypes, "WinError", FakeWinError, raising=False)

    with pytest.raises(FakeWinError) as raised:
        Win32FileSecurity().attributes(EXE)
    assert raised.value.winerror == winerror
    kernel.GetFileAttributesW.assert_called_once_with(str(EXE))

    api = Win32Fake()
    result = await WtsTrayLauncher(
        EXE, api=api, pin=lambda path: pin_tray_image(path, Win32FileSecurity())
    ).launch_in_session(7)
    assert (result.status, result.code) == ("fault", expected)


@pytest.mark.parametrize("sentinel", [-1, 0xFFFFFFFF])
def test_t101_checked_attributes_rejects_invalid_attribute_sentinel(sentinel: int) -> None:
    class BrokenAttributes(FileApi):
        def attributes(self, path: PureWindowsPath) -> int:
            return sentinel

    with pytest.raises(ImageRefused, match="invalid_attributes"), pin_tray_image(EXE, BrokenAttributes()):
        pytest.fail("invalid attributes accepted")
