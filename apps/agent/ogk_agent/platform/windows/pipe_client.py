r"""Client end of `\\.\pipe\ogk` for a program in the child's session.

Two details matter:

* The access list does not grant an interactive user "generic write" (it contains the right
  to create pipe instances), so the client must ask for exactly the rights it needs.
* `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` lets the server learn who the client is
  but never act as the client, which protects the user from a fake server on this name.

The handle is synchronous and polled with `PeekNamedPipe`, so one thread is enough.

Owner: SV-Client · Task: T-015
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from ogk_agent.platform.ports import PipeClient
from ogk_agent.platform.windows.pipe_api import PIPE_NAME

# read data | write data | read extended attributes | read attributes | read control | synchronize
CLIENT_ACCESS = 0x0012008B
_SECURITY_SQOS_PRESENT = 0x00100000
_SECURITY_IDENTIFICATION = 0x00010000
_CHUNK_BYTES = 64 * 1024

# Only the Windows service (SYSTEM) or an administrator may own the real pipe.
TRUSTED_OWNER_SIDS: frozenset[str] = frozenset({"S-1-5-18", "S-1-5-32-544"})

OwnerReader = Callable[[Any], str | None]
PipeOpener = Callable[[str], Any | None]


def is_trusted_pipe_owner(owner_sid: str | None) -> bool:
    """True only when the pipe owner SID is SYSTEM or Administrators (anti-squatting)."""
    return owner_sid is not None and owner_sid in TRUSTED_OWNER_SIDS


def _open_win32_pipe(name: str) -> Any | None:
    """Open an existing pipe handle, or return None if no server is available."""
    import pywintypes
    import win32file

    try:
        return win32file.CreateFile(
            name,
            CLIENT_ACCESS,
            0,
            None,
            win32file.OPEN_EXISTING,
            _SECURITY_SQOS_PRESENT | _SECURITY_IDENTIFICATION,
            None,
        )
    except pywintypes.error:  # no server, busy instance or access denied
        return None


def _read_pipe_owner(handle: Any) -> str | None:
    """Ask Windows for the SID string of the pipe's owner, or None if unreadable."""
    import pywintypes
    import win32security

    try:
        descriptor = win32security.GetSecurityInfo(
            handle,
            win32security.SE_KERNEL_OBJECT,
            win32security.OWNER_SECURITY_INFORMATION,
        )
        owner_sid = descriptor.GetSecurityDescriptorOwner()
        if owner_sid is None:
            return None
        return str(win32security.ConvertSidToStringSid(owner_sid))
    except pywintypes.error:
        return None


class Win32PipeClient(PipeClient):
    """`PipeClient` on Windows. Errors become `OSError` with a fixed code.

    Before sending or acting on anything, `connect` checks the pipe's owner and accepts only
    SYSTEM (`S-1-5-18`) or Administrators (`S-1-5-32-544`), unless `allow_any_server` is set
    for local development runs.

    Owner: SV-Client · Task: T-015
    """

    def __init__(
        self,
        name: str = PIPE_NAME,
        *,
        allow_any_server: bool = False,
        owner_reader: OwnerReader | None = None,
        opener: PipeOpener | None = None,
    ) -> None:
        self._name = name
        self._allow_any_server = allow_any_server
        self._owner_reader: OwnerReader = owner_reader if owner_reader is not None else _read_pipe_owner
        self._opener: PipeOpener = opener if opener is not None else _open_win32_pipe
        self._handle: Any = None

    def connect(self) -> bool:
        self.close()
        handle = self._opener(self._name)
        if handle is None:
            return False
        self._handle = handle
        if not self._allow_any_server and not is_trusted_pipe_owner(self._owner_reader(handle)):
            self.close()
            raise OSError("pipe_server_untrusted")
        return True

    def send(self, data: bytes) -> None:
        import pywintypes
        import win32file

        if self._handle is None:
            raise OSError("pipe_not_connected")
        try:
            win32file.WriteFile(self._handle, data)
        except pywintypes.error:
            raise OSError("pipe_write_failed") from None

    def receive(self) -> bytes:
        import pywintypes
        import win32file
        import win32pipe

        if self._handle is None:
            raise OSError("pipe_not_connected")
        try:
            _, waiting, _ = win32pipe.PeekNamedPipe(self._handle, 0)
            if not waiting:
                return b""
            _, data = win32file.ReadFile(self._handle, min(waiting, _CHUNK_BYTES))
        except pywintypes.error:
            raise OSError("pipe_read_failed") from None
        return bytes(data)

    def close(self) -> None:
        handle, self._handle = self._handle, None
        if handle is not None:
            handle.Close()
