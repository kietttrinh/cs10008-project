"""Platform-neutral security tests for the Windows named pipe client and server API.

These tests inject fakes for the Win32 call surface and the pipe owner reader so the
anti-squatting rules run on every OS without pywin32.

Owner: SV-Client · Task: T-015
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from ogk_agent.ipc.pipe_server import PipeNameTaken
from ogk_agent.platform.windows.pipe_api import PIPE_NAME, PIPE_SDDL, Win32PipeApi
from ogk_agent.platform.windows.pipe_client import Win32PipeClient

_PIPE_ACCESS_DUPLEX = 0x00000003
_FILE_FLAG_OVERLAPPED = 0x40000000
_FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000
_PIPE_TYPE_BYTE = 0x00000000
_PIPE_READMODE_BYTE = 0x00000000
_PIPE_WAIT = 0x00000000
_PIPE_REJECT_REMOTE_CLIENTS = 0x00000008


class _FakeHandle:
    """Minimal stand-in for a Win32 handle that remembers whether it was closed."""

    def __init__(self) -> None:
        self.closed = False

    def Close(self) -> None:
        self.closed = True


class _FakeWin32Error(Exception):
    """Minimal stand-in for `pywintypes.error` carrying a `winerror` code."""

    def __init__(self, winerror: int) -> None:
        super().__init__(f"winerror={winerror}")
        self.winerror = winerror


class _FakeSecurityAttributes:
    SECURITY_DESCRIPTOR: Any = None


def _make_create_pipe(recorded: dict[str, Any], error_code: int | None) -> Any:
    """Return a fake `CreateNamedPipe` that records its arguments."""

    def create_named_pipe(
        name: str,
        open_mode: int,
        pipe_mode: int,
        max_instances: int,
        out_buffer: int,
        in_buffer: int,
        timeout: int,
        attributes: Any,
    ) -> _FakeHandle:
        recorded["args"] = {
            "name": name,
            "open_mode": open_mode,
            "pipe_mode": pipe_mode,
            "max_instances": max_instances,
            "out_buffer": out_buffer,
            "in_buffer": in_buffer,
            "timeout": timeout,
            "attributes": attributes,
        }
        if error_code is not None:
            raise _FakeWin32Error(error_code)
        return _FakeHandle()

    return create_named_pipe


def _make_win32_surface(*, error_code: int | None = None) -> tuple[Any, dict[str, Any]]:
    """Build a fake Win32 module bundle and a dict that records `CreateNamedPipe` arguments."""
    recorded: dict[str, Any] = {}

    def convert_sddl(sddl: str, revision: int) -> tuple[str, int]:
        recorded["sddl"] = sddl
        recorded["sddl_revision"] = revision
        return (sddl, revision)

    surface = SimpleNamespace(
        pywintypes=SimpleNamespace(SECURITY_ATTRIBUTES=_FakeSecurityAttributes, error=_FakeWin32Error),
        win32file=SimpleNamespace(FILE_FLAG_OVERLAPPED=_FILE_FLAG_OVERLAPPED),
        win32pipe=SimpleNamespace(
            PIPE_ACCESS_DUPLEX=_PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE=_PIPE_TYPE_BYTE,
            PIPE_READMODE_BYTE=_PIPE_READMODE_BYTE,
            PIPE_WAIT=_PIPE_WAIT,
            CreateNamedPipe=_make_create_pipe(recorded, error_code),
        ),
        win32security=SimpleNamespace(
            SDDL_REVISION_1=1,
            ConvertStringSecurityDescriptorToSecurityDescriptor=convert_sddl,
        ),
    )
    return surface, recorded


@pytest.mark.parametrize("owner_sid", ["S-1-5-18", "S-1-5-32-544"], ids=["system", "administrators"])
def test_nt1_pipe_client_accepts_system_and_administrators_owners(owner_sid: str) -> None:
    handle = _FakeHandle()
    client = Win32PipeClient(opener=lambda _name: handle, owner_reader=lambda _handle: owner_sid)
    assert client.connect() is True
    assert not handle.closed
    client.close()
    assert handle.closed


@pytest.mark.parametrize(
    "owner_sid",
    ["S-1-5-21-123456-789012-1001", "", None],
    ids=["child_user", "empty_sid", "unreadable_owner"],
)
def test_nt1_pipe_client_rejects_untrusted_pipe_owner_and_closes_handle(owner_sid: str | None) -> None:
    handle = _FakeHandle()
    client = Win32PipeClient(opener=lambda _name: handle, owner_reader=lambda _handle: owner_sid)
    with pytest.raises(OSError, match="pipe_server_untrusted"):
        client.connect()
    assert handle.closed


def test_nt1_pipe_client_allow_any_server_skips_owner_check() -> None:
    handle = _FakeHandle()
    reader_called = False

    def read_owner(_handle: Any) -> str:
        nonlocal reader_called
        reader_called = True
        return "S-1-5-21-123456-789012-1001"

    client = Win32PipeClient(allow_any_server=True, opener=lambda _name: handle, owner_reader=read_owner)
    assert client.connect() is True
    assert not reader_called
    assert not handle.closed


def test_nt1_create_named_pipe_sets_first_pipe_instance_flag() -> None:
    surface, recorded = _make_win32_surface()
    api = Win32PipeApi(win32=surface)
    handle = api.create()
    assert isinstance(handle, _FakeHandle)
    args = recorded["args"]
    expected_open_mode = _PIPE_ACCESS_DUPLEX | _FILE_FLAG_FIRST_PIPE_INSTANCE | _FILE_FLAG_OVERLAPPED
    assert args["name"] == PIPE_NAME
    assert args["open_mode"] & _FILE_FLAG_FIRST_PIPE_INSTANCE == _FILE_FLAG_FIRST_PIPE_INSTANCE
    assert args["open_mode"] == expected_open_mode
    assert args["pipe_mode"] & _PIPE_REJECT_REMOTE_CLIENTS == _PIPE_REJECT_REMOTE_CLIENTS
    assert args["max_instances"] == 1
    assert recorded["sddl"] == PIPE_SDDL


@pytest.mark.parametrize("error_code", [5, 231], ids=["access_denied", "pipe_busy"])
def test_nt1_create_named_pipe_maps_taken_errors_to_pipe_name_taken(error_code: int) -> None:
    surface, _ = _make_win32_surface(error_code=error_code)
    api = Win32PipeApi(win32=surface)
    with pytest.raises(PipeNameTaken):
        api.create()
