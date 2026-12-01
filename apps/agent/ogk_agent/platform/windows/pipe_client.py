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

from typing import Any

from ogk_agent.platform.ports import PipeClient
from ogk_agent.platform.windows.pipe_api import PIPE_NAME

# read data | write data | read extended attributes | read attributes | read control | synchronize
CLIENT_ACCESS = 0x0012008B
_SECURITY_SQOS_PRESENT = 0x00100000
_SECURITY_IDENTIFICATION = 0x00010000
_CHUNK_BYTES = 64 * 1024


class Win32PipeClient(PipeClient):
    """`PipeClient` on Windows. Errors become `OSError` with a fixed code.

    Owner: SV-Client · Task: T-015
    """

    def __init__(self, name: str = PIPE_NAME) -> None:
        self._name = name
        self._handle: Any = None

    def connect(self) -> bool:
        import pywintypes
        import win32file

        self.close()
        try:
            self._handle = win32file.CreateFile(
                self._name,
                CLIENT_ACCESS,
                0,
                None,
                win32file.OPEN_EXISTING,
                _SECURITY_SQOS_PRESENT | _SECURITY_IDENTIFICATION,
                None,
            )
        except pywintypes.error:  # no server, busy instance or access denied
            return False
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
