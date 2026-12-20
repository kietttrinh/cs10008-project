r"""The Win32 calls of the service pipe (overlapped I/O through pywin32).

pywin32 is imported inside the methods: building this object must work on every OS, because
tests build the Windows production agent on macOS.

Overlapped I/O in one paragraph: a call such as `ReadFile` returns at once and Windows
signals an event when the data is there. The thread then waits for EITHER that event or the
abort event. If the abort came first it cancels its own operation (`CancelIo` only affects
operations started by the calling thread) and still waits for Windows to confirm, so the
buffer is no longer written to when the function returns.

Owner: SV-Client · Task: T-015
"""

from __future__ import annotations

import contextlib
import ctypes
from collections.abc import Iterator
from ctypes import wintypes
from dataclasses import dataclass
from pathlib import PureWindowsPath
from typing import Any, Protocol

from ogk_agent.ipc.pipe_server import PipeNameTaken
from ogk_agent.platform.ports import NamedPipeApi, PipePeer
from ogk_agent.platform.windows.process_image import PROCESS_QUERY_LIMITED_INFORMATION, Win32ProcessImage

PIPE_NAME = r"\\.\pipe\ogk"
# SYSTEM: everything. Interactive users (IU): 0x12019b = read and write data, attributes and
# synchronize, WITHOUT 0x4 (FILE_CREATE_PIPE_INSTANCE), so they cannot add a server end.
PIPE_SDDL = "D:(A;;GA;;;SY)(A;;0x12019b;;;IU)"

# Fixed Win32 values, written out because not every pywin32 build exports them.
FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000  # fail if the name already exists (anti-squatting)
_PIPE_REJECT_REMOTE_CLIENTS = 0x00000008  # no client from another machine
_ERROR_ACCESS_DENIED = 5
_ERROR_PIPE_BUSY = 231
_ERROR_NO_DATA = 232  # a client came and left before we connected
_ERROR_PIPE_CONNECTED = 535  # a client was already there: success
_ERROR_IO_PENDING = 997
_BUFFER_BYTES = 64 * 1024


@dataclass(frozen=True, slots=True)
class _Win32CreateSurface:
    """The pywin32 modules used by `create`; tests inject a fake on non-Windows hosts."""

    pywintypes: Any
    win32file: Any
    win32pipe: Any
    win32security: Any


def _load_win32_create_surface() -> _Win32CreateSurface:
    import pywintypes
    import win32file
    import win32pipe
    import win32security

    return _Win32CreateSurface(pywintypes, win32file, win32pipe, win32security)


class PipePeerCalls(Protocol):
    """The kernel calls needed to verify a connected peer.

    Owner: SV-Client · Task: T-101
    """

    def client_pid(self, pipe: object) -> int: ...

    def client_session(self, pipe: object) -> int: ...

    def system_filetime(self) -> int: ...

    def open_process(self, pid: int, access: int) -> Any: ...

    def image(self, handle: Any) -> str: ...

    def creation_time(self, handle: Any) -> int: ...

    def session_of_pid(self, pid: int) -> int | None: ...

    def close(self, handle: Any) -> None: ...


class _Win32PeerCalls(Win32ProcessImage):
    def client_pid(self, pipe: object) -> int:
        import win32pipe

        return int(win32pipe.GetNamedPipeClientProcessId(pipe))

    def client_session(self, pipe: object) -> int:
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        query = kernel.GetNamedPipeClientSessionId
        query.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.ULONG))
        query.restype = wintypes.BOOL
        session = wintypes.ULONG()
        if not query(int(pipe), ctypes.byref(session)):
            raise ctypes.WinError(ctypes.get_last_error())
        return int(session.value)

    def system_filetime(self) -> int:
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        query = kernel.GetSystemTimeAsFileTime
        query.argtypes = (ctypes.POINTER(wintypes.FILETIME),)
        query.restype = None
        now = wintypes.FILETIME()
        query(ctypes.byref(now))
        return (now.dwHighDateTime << 32) | now.dwLowDateTime


class Win32PipeApi(NamedPipeApi):
    """`NamedPipeApi` on Windows. Errors become `OSError` with a fixed code.

    Owner: SV-Client · Task: T-015
    """

    def __init__(
        self,
        *,
        name: str = PIPE_NAME,
        sddl: str = PIPE_SDDL,
        win32: Any = None,
        image_path: PureWindowsPath | None = None,
        peer_calls: PipePeerCalls | None = None,
    ) -> None:
        self._name = name
        self._sddl = sddl
        self._win32 = win32  # optional fake Win32 surface for platform-neutral tests
        self._image_path = image_path
        self._peer_calls = peer_calls if peer_calls is not None else _Win32PeerCalls()
        self._connected_at: int | None = None

    def create(self) -> object:
        win32 = self._win32 if self._win32 is not None else _load_win32_create_surface()
        attributes = win32.pywintypes.SECURITY_ATTRIBUTES()
        attributes.SECURITY_DESCRIPTOR = win32.win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
            self._sddl, win32.win32security.SDDL_REVISION_1
        )
        open_mode = (
            win32.win32pipe.PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | win32.win32file.FILE_FLAG_OVERLAPPED
        )
        pipe_mode = win32.win32pipe.PIPE_TYPE_BYTE | win32.win32pipe.PIPE_READMODE_BYTE | win32.win32pipe.PIPE_WAIT
        try:
            return win32.win32pipe.CreateNamedPipe(
                self._name,
                open_mode,
                pipe_mode | _PIPE_REJECT_REMOTE_CLIENTS,
                1,  # one instance, reused: the access list lets nobody but SYSTEM add another
                _BUFFER_BYTES,
                _BUFFER_BYTES,
                0,
                attributes,
            )
        except win32.pywintypes.error as error:
            if error.winerror in (_ERROR_ACCESS_DENIED, _ERROR_PIPE_BUSY):
                raise PipeNameTaken from None
            raise OSError("pipe_create_failed") from None

    def new_signal(self) -> object:
        import win32event

        return win32event.CreateEvent(None, True, False, None)  # manual reset: stays set

    def signal(self, signal: object) -> None:
        import win32event

        win32event.SetEvent(signal)

    def connect(self, pipe: object, abort: object) -> bool:
        import win32event
        import win32pipe

        self._connected_at = None
        while win32event.WaitForSingleObject(abort, 0) != win32event.WAIT_OBJECT_0:
            with _overlapped() as overlapped:
                code = _started(lambda: win32pipe.ConnectNamedPipe(pipe, overlapped))
                if code == _ERROR_PIPE_CONNECTED:
                    self._connected_at = self._peer_calls.system_filetime()
                    return True
                if code == _ERROR_NO_DATA:
                    self.disconnect(pipe)
                    continue
                if code not in (0, _ERROR_IO_PENDING):
                    raise OSError("pipe_connect_failed")
                if _finish(pipe, overlapped, abort) is None:
                    return False
                self._connected_at = self._peer_calls.system_filetime()
                return True
        return False

    def read(self, pipe: object, size: int, abort: object) -> bytes | None:
        import pywintypes
        import win32file

        buffer = win32file.AllocateReadBuffer(size)
        with _overlapped() as overlapped:
            try:
                win32file.ReadFile(pipe, buffer, overlapped)
            except pywintypes.error:  # broken pipe: the client is gone
                return None
            count = _finish(pipe, overlapped, abort)
            return bytes(buffer[:count]) if count else None

    def write(self, pipe: object, data: bytes, abort: object) -> bool:
        import pywintypes
        import win32file

        with _overlapped() as overlapped:
            try:
                win32file.WriteFile(pipe, data, overlapped)
            except pywintypes.error:
                return False
            return _finish(pipe, overlapped, abort) == len(data)

    def client_peer(self, pipe: object) -> PipePeer | None:
        """Verify the image before accepting any messages from the pipe.

        Owner: SV-Client · Task: T-101
        """
        if self._image_path is None:
            return None
        calls = self._peer_calls
        connected_at = self._connected_at if self._connected_at is not None else calls.system_filetime()
        try:
            pid = calls.client_pid(pipe)
            pipe_session = calls.client_session(pipe)
            handle = calls.open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION)
            try:
                # Read the image and creation time from the same process handle so Hello
                # can match the instance supervised by the service, even if a PID is reused.
                if calls.client_pid(pipe) != pid or calls.image(handle).casefold() != str(self._image_path).casefold():
                    return None
                created = calls.creation_time(handle)
                if created > connected_at:
                    return None
                session = calls.session_of_pid(pid)
                if session is None or session != pipe_session:
                    return None
                return PipePeer(session, pid, created)
            finally:
                calls.close(handle)
        except Exception as error:
            if isinstance(error, OSError) or hasattr(error, "winerror"):
                return None
            raise

    def disconnect(self, pipe: object) -> None:
        import pywintypes
        import win32pipe

        self._connected_at = None
        with contextlib.suppress(pywintypes.error):  # nothing was connected
            win32pipe.DisconnectNamedPipe(pipe)

    def close(self, handle: Any) -> None:
        handle.Close()


@contextlib.contextmanager
def _overlapped() -> Iterator[Any]:
    """A fresh OVERLAPPED structure with its own completion event, closed afterwards."""
    import pywintypes
    import win32event

    event = win32event.CreateEvent(None, True, False, None)
    try:
        structure = pywintypes.OVERLAPPED()
        structure.hEvent = event
        yield structure
    finally:
        event.Close()


def _started(call: Any) -> int:
    """The Win32 code of a call that may report it by return value or by exception."""
    import pywintypes

    try:
        return int(call() or 0)
    except pywintypes.error as error:
        return int(error.winerror)


def _finish(pipe: object, overlapped: Any, abort: object) -> int | None:
    """Wait for the operation or the abort. Bytes transferred, or None (aborted or broken)."""
    import pywintypes
    import win32event
    import win32file

    fired = win32event.WaitForMultipleObjects((overlapped.hEvent, abort), False, win32event.INFINITE)
    aborted = fired != win32event.WAIT_OBJECT_0
    if aborted:
        win32file.CancelIo(pipe)
    try:
        count = int(win32file.GetOverlappedResult(pipe, overlapped, True))
    except pywintypes.error:
        return None
    return None if aborted else count
