"""Named-pipe IPC client for the child tray UI (ogk_core.protocol.ipc).

Owner: SV-UI · Task: T-015
"""

from __future__ import annotations

import os
import sys
import threading
import time
from collections.abc import Callable
from typing import Protocol, runtime_checkable

import structlog
from ogk_core.protocol import ipc
from pydantic import ValidationError

PIPE_NAME = r"\\.\pipe\ogk"
# Matches service DACL D:(A;;GA;;;SY)(A;;0x12019b;;;IU) without FILE_CREATE_PIPE_INSTANCE (0x4):
# FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_EA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE
PIPE_CLIENT_ACCESS = 0x0012008B
TRUSTED_PIPE_OWNER_SIDS = frozenset({"S-1-5-18", "S-1-5-32-544"})  # SYSTEM, Administrators
INITIAL_BACKOFF_SEC = 1.0
MAX_BACKOFF_SEC = 10.0
POLL_INTERVAL_SEC = 0.05
_WIN_EOF_ERRORS = frozenset({109, 232, 233})  # BROKEN_PIPE, NO_DATA, PIPE_NOT_CONNECTED

log = structlog.get_logger(__name__)


@runtime_checkable
class PipeTransport(Protocol):
    """Low-level byte-stream transport for NamedPipeBridge. Owner: SV-UI · Task: T-015"""

    def read_exact(self, n: int) -> bytes: ...
    def write_all(self, data: bytes) -> None: ...
    def close(self) -> None: ...


class WindowsNamedPipeTransport:
    """Windows named-pipe client transport using pywin32 with S9 owner verification. Owner: SV-UI · Task: T-015"""

    def __init__(
        self,
        pipe_name: str = PIPE_NAME,
        *,
        stop_event: threading.Event | None = None,
        trusted_owner_sids: frozenset[str] = TRUSTED_PIPE_OWNER_SIDS,
        poll_interval_sec: float = POLL_INTERVAL_SEC,
        disconnect_event: threading.Event | None = None,
    ) -> None:
        if sys.platform != "win32":
            raise OSError("WindowsNamedPipeTransport is only supported on Windows")
        import pywintypes
        import win32file
        import win32pipe
        import win32security

        self._win32file = win32file
        self._win32pipe = win32pipe
        self._pywintypes = pywintypes
        self._stop = stop_event
        self._disconnect = disconnect_event
        self._poll_interval = poll_interval_sec
        sqos = getattr(win32file, "SECURITY_SQOS_PRESENT", 0x00100000) | getattr(
            win32file, "SECURITY_IDENTIFICATION", 0x00010000
        )
        try:
            handle = win32file.CreateFile(
                pipe_name,
                PIPE_CLIENT_ACCESS,
                0,
                None,
                win32file.OPEN_EXISTING,
                sqos,
                None,
            )
        except pywintypes.error as exc:
            raise OSError(exc.winerror, exc.strerror) from exc

        self._handle: object | None = handle
        try:
            self._verify_owner(win32security, handle, trusted_owner_sids)
        except Exception:
            self.close()
            raise

    @staticmethod
    def _verify_owner(win32security: object, handle: object, trusted_sids: frozenset[str]) -> None:
        try:
            sd = win32security.GetSecurityInfo(  # type: ignore[attr-defined]
                handle,
                win32security.SE_KERNEL_OBJECT,  # type: ignore[attr-defined]
                win32security.OWNER_SECURITY_INFORMATION,  # type: ignore[attr-defined]
            )
            owner_sid = sd.GetSecurityDescriptorOwner()
            if owner_sid is None:
                raise PermissionError("pipe_server_untrusted")
            sid_str = str(win32security.ConvertSidToStringSid(owner_sid))  # type: ignore[attr-defined]
        except PermissionError:
            raise
        except Exception as exc:
            raise PermissionError("pipe_server_untrusted") from exc
        if sid_str not in trusted_sids:
            raise PermissionError("pipe_server_untrusted")

    def _wait_available(self, handle: object) -> int:
        while True:
            if self._handle is None or (self._stop is not None and self._stop.is_set()):
                raise EOFError("pipe closed")
            # Checked on every poll, so a hung service cannot keep the reader waiting here.
            if self._disconnect is not None and self._disconnect.is_set():
                raise EOFError("disconnect requested")
            try:
                _data, avail, _left = self._win32pipe.PeekNamedPipe(handle, 0)
            except self._pywintypes.error as exc:
                if exc.winerror in _WIN_EOF_ERRORS:
                    raise EOFError(exc.strerror) from exc
                raise OSError(exc.winerror, exc.strerror) from exc
            if avail > 0:
                return int(avail)
            if self._stop is not None:
                if self._stop.wait(self._poll_interval):
                    raise EOFError("pipe closed")
            else:
                time.sleep(self._poll_interval)

    def read_exact(self, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            handle = self._handle
            if handle is None:
                raise EOFError("pipe closed")
            avail = self._wait_available(handle)
            to_read = min(n - len(buf), avail)
            try:
                _hr, chunk = self._win32file.ReadFile(handle, to_read)
            except self._pywintypes.error as exc:
                if exc.winerror in _WIN_EOF_ERRORS:
                    raise EOFError(exc.strerror) from exc
                raise OSError(exc.winerror, exc.strerror) from exc
            if not chunk:
                raise EOFError("pipe closed")
            buf.extend(chunk)
        return bytes(buf)

    def write_all(self, data: bytes) -> None:
        handle = self._handle
        if handle is None:
            raise OSError("pipe closed")
        view = memoryview(data)
        sent = 0
        while sent < len(data):
            try:
                _hr, written = self._win32file.WriteFile(handle, view[sent:])
            except self._pywintypes.error as exc:
                raise OSError(exc.winerror, exc.strerror) from exc
            if written <= 0:
                raise OSError("short write on named pipe")
            sent += int(written)

    def close(self) -> None:
        handle, self._handle = self._handle, None
        if handle is not None:
            try:
                self._win32file.CloseHandle(handle)
            except self._pywintypes.error:
                pass


def current_session_id() -> int:
    """Return the current Windows session ID (raises on Windows error; 0 on non-Windows)."""
    if sys.platform != "win32":
        return 0
    import win32ts

    session_id = int(win32ts.ProcessIdToSessionId(os.getpid()))
    if session_id < 0:
        raise OSError("invalid Windows session id")
    return session_id


class NamedPipeBridge:
    """Thread-safe IPC facade between tray UI and OGK service. Owner: SV-UI · Task: T-015"""

    def __init__(
        self,
        transport_factory: Callable[[], PipeTransport] | None = None,
        session_id: int | None = None,
        tray_version: str = "0.1.0",
        sleep_fn: Callable[[float], None] | None = None,
    ) -> None:
        self._stop = threading.Event()
        self._factory: Callable[[], PipeTransport] = (
            transport_factory
            if transport_factory is not None
            else (lambda: WindowsNamedPipeTransport(stop_event=self._stop, disconnect_event=self._session_end))
        )
        # One event per session (replaced in connect), so an old request cannot end a newer session.
        self._session_end = threading.Event()
        self._session_id = current_session_id() if session_id is None else session_id
        self._tray_version = tray_version
        self._sleep_fn = sleep_fn
        self._write_lock = threading.Lock()
        self._transport: PipeTransport | None = None

    def _wait_backoff(self, seconds: float) -> None:
        if self._sleep_fn is not None:
            self._sleep_fn(seconds)
        else:
            self._stop.wait(seconds)

    def connect(self) -> None:
        """Open a fresh transport and send the initial Hello frame."""
        self.close()
        self._session_end = threading.Event()
        transport = self._factory()
        with self._write_lock:
            self._transport = transport
        try:
            self.send(ipc.Hello(session_id=self._session_id, tray_version=self._tray_version))
        except Exception:
            self.close()
            raise

    def send(self, msg: ipc.TrayToService) -> None:
        """Frame and write a TrayToService message atomically."""
        payload = ipc.frame(msg)
        with self._write_lock:
            transport = self._transport
            if transport is None:
                raise ConnectionError("tray bridge is not connected")
            transport.write_all(payload)

    def recv_one(self) -> ipc.ServiceToTray:
        """Read and validate one length-prefixed ServiceToTray frame."""
        transport = self._transport
        if transport is None:
            raise ConnectionError("tray bridge is not connected")
        header = transport.read_exact(4)
        length = ipc.read_length(header)
        body = transport.read_exact(length)
        return ipc.parse_from_service(body)

    def close(self) -> None:
        """Close the active transport without stopping future connects."""
        with self._write_lock:
            transport, self._transport = self._transport, None
        if transport is not None:
            transport.close()

    def request_disconnect(self) -> None:
        """Ask the reader thread to end the current session; does nothing when none is open.

        Only a flag is set. Closing the handle here could pull it away while the reader
        uses it, and taking the write lock could freeze the UI behind a blocked write.
        """
        # Read the event before the check: if a new session starts in between, we set the old one.
        session_end = self._session_end
        if self._transport is not None:
            session_end.set()

    def stop(self) -> None:
        """Signal run_loop() to exit and close the active transport."""
        self._stop.set()
        self.close()

    def _invoke(self, name: str, fn: Callable[[], None] | None) -> None:
        if fn is None:
            return
        try:
            fn()
        except Exception as exc:
            log.warning("bridge.callback_failed", callback=name, error_type=type(exc).__name__)

    def _drain_session(
        self,
        on_message: Callable[[ipc.ServiceToTray], None],
        on_valid_frame: Callable[[], None],
    ) -> None:
        session_end = self._session_end
        while not self._stop.is_set() and not session_end.is_set():
            try:
                msg = self.recv_one()
            except ValidationError as exc:
                log.warning("bridge.frame_skipped", error_type=type(exc).__name__)
                continue
            if session_end.is_set():  # requested while this frame was being read
                return
            on_valid_frame()
            try:
                on_message(msg)
            except Exception as exc:
                log.warning("bridge.callback_failed", callback="on_message", error_type=type(exc).__name__)

    def run_loop(
        self,
        on_message: Callable[[ipc.ServiceToTray], None],
        on_connect: Callable[[], None] | None = None,
        on_disconnect: Callable[[], None] | None = None,
    ) -> None:
        """Connect, dispatch incoming messages, and reconnect with backoff until stop()."""
        backoff = INITIAL_BACKOFF_SEC

        def _reset_backoff() -> None:
            nonlocal backoff
            backoff = INITIAL_BACKOFF_SEC

        while not self._stop.is_set():
            try:
                self.connect()
            except OSError as exc:
                log.warning("bridge.connect_failed", error_type=type(exc).__name__)
                self._wait_backoff(backoff)
                backoff = min(MAX_BACKOFF_SEC, backoff * 2)
                continue
            self._invoke("on_connect", on_connect)
            try:
                self._drain_session(on_message, _reset_backoff)
            except (EOFError, OSError, ValueError, ConnectionError) as exc:
                if not self._stop.is_set():
                    log.warning("bridge.read_failed", error_type=type(exc).__name__)
            finally:
                self.close()
                if not self._stop.is_set():
                    self._invoke("on_disconnect", on_disconnect)
            if not self._stop.is_set():
                self._wait_backoff(backoff)
                backoff = min(MAX_BACKOFF_SEC, backoff * 2)
