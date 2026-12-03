"""Keep the blocking Windows process subscription off the agent's event loop.

Owner: SV-Client · Task: T-030
"""

from __future__ import annotations

import asyncio
import ntpath
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from threading import Event, Thread
from typing import Literal, Protocol, TypedDict

import psutil

from ogk_agent.platform.polling_monitor import is_protected_pid, scan_processes
from ogk_agent.platform.ports import ProcessHandleApi, ProcessMonitor, ProcessStart
from ogk_agent.platform.start_queue import MAX_PENDING_STARTS, StartQueue
from ogk_agent.platform.windows.process_handles import available_handle_api, terminate_by_handle
from ogk_agent.platform.windows.process_identity import SessionLookup, default_session_lookup, owner_name

_START_TIMEOUT_SECONDS = 5
_JOIN_TIMEOUT_SECONDS = 2


class WmiStart(TypedDict):
    """Carry just the two event fields the monitor needs from the subscription."""

    pid: int
    name: str


class WmiSource(Protocol):
    """Hide COM so the monitor can use the same worker with a fake source."""

    def watch(self, stop: Event, ready: Callable[[], None]) -> Iterator[WmiStart]:
        """Call ready once subscribed, even with no events, and return when stop is set."""
        ...

    def close(self) -> None:
        """Release resources on the same thread that opened them, even after a failed watch."""
        ...


_WBEM_E_TIMED_OUT = -2147209215  # 0x80043001: "no event arrived in time", not a failure


def is_wmi_timeout(error: object) -> bool:
    """True when a COM error from `NextEvent` only means "nothing happened yet".

    The scripting API wraps the WMI status in an `excepinfo` tuple whose sixth item is the
    real status code; the outer `hresult` is only a generic "exception occurred".
    """
    info = getattr(error, "excepinfo", None)
    if isinstance(info, tuple) and len(info) >= 6 and info[5] == _WBEM_E_TIMED_OUT:
        return True
    return getattr(error, "hresult", None) == _WBEM_E_TIMED_OUT


class _WindowsWmiSource:
    """Keep COM initialization and cleanup on the worker that reads the events."""

    def __init__(self) -> None:
        self._com_initialized = False

    def watch(self, stop: Event, ready: Callable[[], None]) -> Iterator[WmiStart]:
        import pythoncom
        import pywintypes
        import win32com.client

        pythoncom.CoInitialize()
        self._com_initialized = True

        # Subscribe to the start trace directly through the WMI scripting objects. The `wmi`
        # convenience package cannot be used here: its watcher expects a `TargetInstance`
        # property that the event class Win32_ProcessStartTrace does not have (measured on
        # the Windows 10 test machine).
        service = win32com.client.GetObject(r"winmgmts:\\.\root\cimv2")
        source = service.ExecNotificationQuery("SELECT * FROM Win32_ProcessStartTrace")
        ready()
        while not stop.is_set():
            try:
                event = source.NextEvent(1000)
            except pywintypes.com_error as error:
                if is_wmi_timeout(error):
                    continue  # Wake periodically so an idle watcher can still stop.
                raise
            yield {"pid": int(event.ProcessID), "name": str(event.ProcessName)}

    def close(self) -> None:
        if self._com_initialized:
            import pythoncom

            pythoncom.CoUninitialize()
            self._com_initialized = False


@dataclass
class _WatchRun:
    """Give each worker its own signals and queue so a restart starts fresh."""

    loop: asyncio.AbstractEventLoop
    ready: asyncio.Future[bool]
    stop: Event = field(default_factory=Event)
    queue: StartQueue = field(default_factory=StartQueue)
    finished: bool = False

    def mark_ready(self) -> None:
        if not self.ready.done():
            self.ready.set_result(True)

    def finish(self) -> None:
        if not self.finished:
            self.finished = True
            if not self.ready.done():
                self.ready.set_result(False)
            self.queue.close()  # Wake a consumer even when no starts arrived.


class WmiProcessMonitor(ProcessMonitor):
    """Report new processes to the agent while WMI waits for events on its own thread."""

    kind = "wmi"

    def __init__(
        self,
        source: WmiSource | None = None,
        session_lookup: SessionLookup = default_session_lookup,
        max_pending: int = MAX_PENDING_STARTS,
        handle_api: ProcessHandleApi | Literal["auto"] | None = "auto",
    ) -> None:
        # "auto": the real handle API on Windows, None elsewhere. None: always use psutil.
        self._handles = available_handle_api() if handle_api == "auto" else handle_api
        self._source = _WindowsWmiSource() if source is None else source
        self._session_lookup = session_lookup
        self._max_pending = max_pending
        self._run: _WatchRun | None = None
        self._thread: Thread | None = None
        self._lifecycle = asyncio.Lock()

    async def start(self) -> None:
        """Wait for a usable subscription so the caller can fall back if WMI is unavailable."""
        async with self._lifecycle:
            if self.healthy():
                return
            if self._thread is not None and self._thread.is_alive():
                raise RuntimeError("wmi_unavailable")

            loop = asyncio.get_running_loop()
            run = _WatchRun(loop, loop.create_future(), queue=StartQueue(self._max_pending))
            thread = Thread(target=self._watch, args=(run,), name="ogk-wmi-monitor", daemon=True)
            self._run, self._thread = run, thread
            try:
                thread.start()
            except RuntimeError:
                run.finish()
                raise RuntimeError("wmi_unavailable") from None

            try:
                done, _ = await asyncio.wait({run.ready}, timeout=_START_TIMEOUT_SECONDS)
            except asyncio.CancelledError:
                self._request_stop(run)
                raise
            if not done or not run.ready.result():
                self._request_stop(run)
                raise RuntimeError("wmi_unavailable")

    async def stop(self) -> None:
        """Wake the consumer and let the worker release COM without blocking the event loop."""
        async with self._lifecycle:
            if self._run is not None:
                self._request_stop(self._run)
            thread = self._thread
            if thread is not None and thread.is_alive():
                await asyncio.to_thread(thread.join, _JOIN_TIMEOUT_SECONDS)

    def healthy(self) -> bool:
        """Require a live subscription so the caller can detect a lost event source."""
        run, thread = self._run, self._thread
        return (
            run is not None
            and thread is not None
            and not run.finished
            and run.ready.done()
            and run.ready.result()
            and thread.is_alive()
        )

    @property
    def dropped_events(self) -> int:
        """Starts dropped because the consumer fell behind (the periodic scan covers them)."""
        return self._run.queue.dropped if self._run is not None else 0

    async def events(self) -> AsyncIterator[ProcessStart]:
        """Yield queued starts in order and wake up if the worker stops or fails."""
        run = self._run
        if run is None:
            return
        while not run.stop.is_set():
            event = await run.queue.get()
            if event is None:
                run.queue.close()  # A later reader also needs to see the end.
                return
            if not run.stop.is_set():
                yield event

    def running(self) -> list[ProcessStart]:
        """Read a snapshot for callers that also need to check apps already running."""
        result = []
        for info in scan_processes(["pid", "name", "create_time", "username"]):
            if info["name"] is not None and info["create_time"] is not None:
                pid, name = info["pid"], ntpath.basename(info["name"])
                owner = owner_name(info["username"])
                result.append(ProcessStart(pid, name, info["create_time"], self._session_lookup(pid), owner))
        return result

    def exe_path(self, pid: int, create_time: float) -> Path | None:
        """Check process identity before giving the caller a path to inspect."""
        try:
            process = self._same_process(pid, create_time)
            if process is not None:
                path = process.exe()
                # The PID could have changed owners during the path lookup.
                if path and process.is_running():
                    return Path(path)
        except psutil.Error:
            return None
        return None

    def terminate(self, pid: int, create_time: float) -> bool:
        """Protect system and agent PIDs, then end exactly the process that was checked.

        With a handle API the identity check and the kill use one handle (no PID-reuse gap).
        A refused handle is a failure; it never falls back to the weaker PID-based path.
        """
        if is_protected_pid(pid):
            return False
        if self._handles is not None:
            return terminate_by_handle(self._handles, pid, create_time)
        try:
            process = self._same_process(pid, create_time)
            if process is None:
                return False
            process.terminate()
            try:
                process.wait(timeout=1)
            except psutil.TimeoutExpired:
                process.kill()
                process.wait(timeout=1)
        except psutil.Error:
            return False
        return True

    @staticmethod
    def _image_name(process: psutil.Process, wmi_name: str) -> str:
        """Prefer the full image name: the start trace may cut it (about 15 characters).

        A cut name would never match a name rule such as `RobloxPlayerBeta.exe`.
        """
        try:
            full = process.name()
        except (psutil.Error, OSError):  # a raw OS error must not end the whole stream
            full = None
        return full if isinstance(full, str) and full else ntpath.basename(wmi_name)

    @staticmethod
    def _owner_of(process: psutil.Process) -> str | None:
        """The owner may be refused by Windows: then it stays unknown (None), never guessed."""
        try:
            return owner_name(process.username())
        except psutil.Error:
            return None

    @staticmethod
    def _same_process(pid: int, create_time: float) -> psutil.Process | None:
        process = psutil.Process(pid)
        if abs(process.create_time() - create_time) <= 0.001:
            return process
        return None

    @staticmethod
    def _request_stop(run: _WatchRun) -> None:
        run.stop.set()
        run.finish()

    def _watch(self, run: _WatchRun) -> None:
        def ready() -> None:
            run.loop.call_soon_threadsafe(run.mark_ready)

        # Report source failures by ending the stream, without leaking COM error details.
        try:
            with suppress(Exception):
                for raw in self._source.watch(run.stop, ready):
                    if run.stop.is_set():
                        break
                    pid = raw["pid"]
                    try:
                        process = psutil.Process(pid)
                        create_time = process.create_time()
                    except psutil.Error:
                        continue  # A short-lived or inaccessible process cannot be identified safely.
                    owner = self._owner_of(process)
                    name = self._image_name(process, raw["name"])
                    event = ProcessStart(pid, name, create_time, self._session_lookup(pid), owner)
                    run.loop.call_soon_threadsafe(run.queue.offer, event)
        finally:
            try:
                with suppress(Exception):
                    self._source.close()
            finally:
                # A stalled subscription may return after the loop itself has closed.
                with suppress(RuntimeError):
                    run.loop.call_soon_threadsafe(run.finish)
