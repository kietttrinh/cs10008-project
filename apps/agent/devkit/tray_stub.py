r"""Developer stand-in for the tray: a visible console client of the service pipe.

It says `Hello`, reports idle seconds and the name of the program in front once a second,
prints the code of every message it receives and locks the workstation when told to. It is
used until the real tray (T-022) exists and is never packaged.

Run it in the CHILD's session, from the repository root, while the agent runs:
    .venv\Scripts\python.exe apps\agent\devkit\tray_stub.py

Owner: SV-Client · Task: T-015, T-090, T-098
"""

from __future__ import annotations

import argparse
import os
import struct
import sys
import time
from collections.abc import Callable, Sequence
from typing import Protocol

from ogk_agent.platform.ports import ForegroundReader, PipeClient
from ogk_core.protocol import ipc
from pydantic import ValidationError

_REPORT_SEC = 1.0
_QUERY_SEC = 30.0
_CHANGES_QUERY_SEC = 5.0  # the service answers one changes query per 5 s; asking faster would only be dropped
_POLL_SEC = 0.2
_UNLOCK_ATTEMPT = b'{"type":"unlock"}'  # not part of the contract: the service must drop it


class Desktop(Protocol):
    """The two things the stand-in asks of the desktop (`WindowsLocker`, `FakeLocker`)."""

    def lock(self) -> None: ...

    def sample_activity(self) -> tuple[int | None, int | None]: ...


class TrayStub:
    """One client of the pipe, driven by `step`. It decides nothing about any rule.

    Owner: SV-Client · Task: T-015, T-090, T-098
    """

    def __init__(
        self,
        client: PipeClient,
        desktop: Desktop,
        foreground: ForegroundReader,
        *,
        session_id: int,
        output: Callable[[str], None],
        max_locks: int | None = 2,
        send_unlock: bool = False,
        ask_today: bool = False,
        ask_changes: bool = False,
    ) -> None:
        self._client = client
        self._desktop = desktop
        self._foreground = foreground
        self._session_id = session_id
        self._output = output
        self._max_locks = max_locks
        self._send_unlock = send_unlock
        self._ask_today = ask_today
        self._ask_changes = ask_changes
        self._locks = 0
        self._connected = False
        self._buffer = bytearray()
        self._reported_at: float | None = None
        self._asked_at: float | None = None
        self._changes_asked_at: float | None = None

    def step(self, now: float) -> bool:
        """Connect if needed, report when due and read. False without a working pipe."""
        try:
            if not self._connected and not self._open():
                return False
            if self._reported_at is None or now - self._reported_at >= _REPORT_SEC:
                self._reported_at = now
                self._report()
            if self._ask_today and (self._asked_at is None or now - self._asked_at >= _QUERY_SEC):
                self._send(ipc.QueryView(view="today"))
                self._asked_at = now
            if self._ask_changes and (
                self._changes_asked_at is None or now - self._changes_asked_at >= _CHANGES_QUERY_SEC
            ):
                self._send(ipc.QueryView(view="changes"))
                self._changes_asked_at = now
            self._read()
        except OSError as error:
            code = str(error)
            self._print(f"refused code={code}" if code == "pipe_server_untrusted" else "disconnected")
            self.close()
            return False
        return True

    def close(self) -> None:
        self._connected = False
        self._client.close()

    def _open(self) -> bool:
        if not self._client.connect():
            return False
        self._buffer.clear()
        self._reported_at = None
        self._asked_at = None
        self._changes_asked_at = None
        self._send(ipc.Hello(session_id=self._session_id, tray_version="stub"))
        self._connected = True
        self._print("connected")
        if self._send_unlock:
            self._client.send(struct.pack("!I", len(_UNLOCK_ATTEMPT)) + _UNLOCK_ATTEMPT)
            self._print("sent=unlock_attempt")
        return True

    def _send(self, message: ipc.TrayToService) -> None:
        self._client.send(ipc.frame(message))

    def _report(self) -> None:
        idle_sec, _ = self._desktop.sample_activity()
        if idle_sec is not None:  # None: Windows is locked, so there is no activity to report
            self._send(ipc.InputActivity(idle_sec=idle_sec))
        name = self._foreground.exe_name()
        if name and name.lower().endswith(".exe"):
            try:
                self._send(ipc.ForegroundApp(exe=name[:-4] + ".exe"))  # the contract wants ".exe"
            except ValidationError:  # anything that is not a plain file name stays here
                return

    def _read(self) -> None:
        self._buffer += self._client.receive()
        while len(self._buffer) >= 4:
            try:
                length = ipc.read_length(bytes(self._buffer[:4]))
            except ValueError:
                raise OSError("pipe_frame_too_large") from None
            if len(self._buffer) < 4 + length:
                return
            body = bytes(self._buffer[4 : 4 + length])
            del self._buffer[: 4 + length]
            self._handle(body)

    def _handle(self, body: bytes) -> None:
        try:
            message = ipc.parse_from_service(body)
        except ValidationError:
            self._print("received=unknown")
            return
        if isinstance(message, ipc.TodayReport):
            # The totals are enough to check counting without exposing program names.
            seconds = sum(item.seconds for item in message.items)
            self._print(f"received=today items={len(message.items)} seconds={seconds}")
            return
        if isinstance(message, ipc.PolicyChanges):
            self._print_changes(message)
            return
        # Codes only: the app or site name in a decision is not printed.
        decision = getattr(message, "decision", None)
        reason = f" reason={decision.reason_code}" if decision is not None else ""
        self._print(f"received={message.type}{reason}")
        if isinstance(message, ipc.LockNow):
            self._lock()
        elif isinstance(message, ipc.ShowLockScreen):
            self._send(ipc.LockScreenShown(generation=message.generation))  # no window: a test ack

    def _print_changes(self, message: ipc.PolicyChanges) -> None:
        """Print how many items arrived and the codes of the newest and the oldest. No names, no targets."""
        if not message.items:
            self._print("received=changes items=0")
            return
        first, last = message.items[0].action_code, message.items[-1].action_code
        self._print(f"received=changes items={len(message.items)} first={first} last={last}")

    def _lock(self) -> None:
        if self._desktop.sample_activity()[0] is None:
            return  # already locked
        if self._max_locks is not None and self._locks >= self._max_locks:
            self._print("lock_skipped reason=demo_limit")  # leaves the tester able to stop
            return
        self._locks += 1
        try:
            self._desktop.lock()
        except OSError:
            self._print("lock_failed")

    def _print(self, line: str) -> None:
        self._output(f"tray_stub: {line}")


def run(stub: TrayStub, *, clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None]) -> int:
    """Poll until Ctrl+C. Without a pipe, wait a full second before trying again."""
    try:
        while True:
            connected = stub.step(clock())
            sleep(_POLL_SEC if connected else _REPORT_SEC)
    except KeyboardInterrupt:
        stub.close()
        return 0


def _windows_stub(
    max_locks: int,
    send_unlock: bool,
    *,
    allow_any_server: bool = False,
    ask_today: bool = False,
    ask_changes: bool = False,
) -> TrayStub:
    from ogk_agent.platform.windows.foreground import WindowsForegroundReader
    from ogk_agent.platform.windows.lock import WindowsLocker
    from ogk_agent.platform.windows.pipe_client import Win32PipeClient
    from ogk_agent.platform.windows.session import WtsSessionInfo

    session_id = WtsSessionInfo().session_of_pid(os.getpid())
    if session_id is None:
        raise SystemExit("tray_stub: session_unknown")
    return TrayStub(
        Win32PipeClient(allow_any_server=allow_any_server),
        WindowsLocker(),
        WindowsForegroundReader(),
        session_id=session_id,
        output=lambda line: print(line, flush=True),
        max_locks=max_locks or None,
        send_unlock=send_unlock,
        ask_today=ask_today,
        ask_changes=ask_changes,
    )


def main(
    argv: Sequence[str] | None = None,
    *,
    platform: str = sys.platform,
    build_stub: Callable[..., TrayStub] | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> int:
    parser = argparse.ArgumentParser(description="Developer stand-in for the OGK tray (console).")
    parser.add_argument("--max-locks", type=int, default=2, help="lock at most this often; 0 means no limit")
    parser.add_argument("--send-unlock", action="store_true", help="send a forged unlock message once")
    parser.add_argument(
        "--ask-today", action="store_true", help="ask for today's usage on connect and every 30 seconds"
    )
    parser.add_argument(
        "--ask-changes",
        action="store_true",
        help="ask for the rule-change history on connect and every 5 seconds (prints counts and codes only)",
    )
    parser.add_argument(
        "--allow-any-server",
        action="store_true",
        help="dev only: accept a pipe owned by any user (for a service run from a normal console)",
    )
    args = parser.parse_args(argv)
    if platform != "win32":
        print("tray_stub: windows_only")
        return 2
    print("tray_stub: developer stand-in, visible on purpose (NT1); Ctrl+C stops it", flush=True)
    if args.allow_any_server:
        # Make it obvious in the console that anti-squatting server verification is off.
        print("tray_stub: warning=pipe_owner_check_disabled (dev only: accepts any pipe owner)", flush=True)
    factory = build_stub if build_stub is not None else _windows_stub
    # Passed only when set, so a factory written before this flag existed keeps working.
    extra = {"ask_changes": True} if args.ask_changes else {}
    stub = factory(
        args.max_locks, args.send_unlock, allow_any_server=args.allow_any_server, ask_today=args.ask_today, **extra
    )
    return run(stub, sleep=sleep)


if __name__ == "__main__":
    sys.exit(main())
