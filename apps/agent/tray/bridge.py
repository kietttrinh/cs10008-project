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
INITIAL_BACKOFF_SEC = 1.0
MAX_BACKOFF_SEC = 10.0
_WIN_EOF_ERRORS = frozenset({109, 232, 233})  # BROKEN_PIPE, NO_DATA, PIPE_NOT_CONNECTED

log = structlog.get_logger(__name__)


@runtime_checkable
class PipeTransport(Protocol):
    """Low-level byte-stream transport for NamedPipeBridge. Owner: SV-UI · Task: T-015"""

    def read_exact(self, n: int) -> bytes: ...
    def write_all(self, data: bytes) -> None: ...
    def close(self) -> None: ...


class WindowsNamedPipeTransport:
    """Windows named-pipe client transport using pywin32. Owner: SV-UI · Task: T-015"""

    def __init__(self, pipe_name: str = PIPE_NAME) -> None:
        if sys.platform != "win32":
            raise OSError("WindowsNamedPipeTransport is only supported on Windows")
        import pywintypes
        import win32file

        self._win32file = win32file
        self._pywintypes = pywintypes
        try:
            self._handle: object | None = win32file.CreateFile(
                pipe_name,
                win32file.GENERIC_READ | win32file.GENERIC_WRITE,
                0,
                None,
                win32file.OPEN_EXISTING,
                0,
                None,
            )
        except pywintypes.error as exc:
            raise OSError(exc.winerror, exc.strerror) from exc

    def read_exact(self, n: int) -> bytes:
        handle = self._handle
        if handle is None:
            raise EOFError("pipe closed")
        buf = bytearray()
        while len(buf) < n:
            try:
                _hr, chunk = self._win32file.ReadFile(handle, n - len(buf))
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
    """Return the current Windows session ID (0 on non-Windows or error)."""
    if sys.platform != "win32":
        return 0
    try:
        import win32ts

        return max(0, int(win32ts.ProcessIdToSessionId(os.getpid())))
    except Exception:
        return 0


class NamedPipeBridge:
    """Thread-safe IPC facade between tray UI and OGK service. Owner: SV-UI · Task: T-015"""

    def __init__(
        self,
        transport_factory: Callable[[], PipeTransport] = WindowsNamedPipeTransport,
        session_id: int | None = None,
        tray_version: str = "0.1.0",
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self._factory = transport_factory
        self._session_id = current_session_id() if session_id is None else session_id
        self._tray_version = tray_version
        self._sleep = sleep_fn
        self._write_lock = threading.Lock()
        self._stop = threading.Event()
        self._transport: PipeTransport | None = None

    def connect(self) -> None:
        """Open a fresh transport and send the initial Hello frame."""
        self.close()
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

    def stop(self) -> None:
        """Signal run_loop() to exit and close the active transport."""
        self._stop.set()
        self.close()

    def _drain_session(self, on_message: Callable[[ipc.ServiceToTray], None]) -> None:
        while not self._stop.is_set():
            msg = self.recv_one()
            on_message(msg)

    def run_loop(
        self,
        on_message: Callable[[ipc.ServiceToTray], None],
        on_connect: Callable[[], None] | None = None,
        on_disconnect: Callable[[], None] | None = None,
    ) -> None:
        """Connect, dispatch incoming messages, and reconnect with backoff until stop()."""
        backoff = INITIAL_BACKOFF_SEC
        while not self._stop.is_set():
            try:
                self.connect()
            except OSError as exc:
                log.warning("bridge.connect_failed", error_type=type(exc).__name__)
                self._sleep(backoff)
                backoff = min(MAX_BACKOFF_SEC, backoff * 2)
                continue
            backoff = INITIAL_BACKOFF_SEC
            if on_connect is not None:
                on_connect()
            try:
                self._drain_session(on_message)
            except (EOFError, OSError, ValueError, ValidationError, ConnectionError) as exc:
                if not self._stop.is_set():
                    log.warning("bridge.read_failed", error_type=type(exc).__name__)
            finally:
                self.close()
                if not self._stop.is_set() and on_disconnect is not None:
                    on_disconnect()
            if not self._stop.is_set():
                self._sleep(backoff)
                backoff = min(MAX_BACKOFF_SEC, backoff * 2)
