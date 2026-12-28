"""Owner: SV-UI · Task: T-015 — Pure-Python tests for tray NamedPipeBridge (NT1, NT2, NT3)."""

from __future__ import annotations

import os
import struct
import sys
import threading
import time
from datetime import UTC, datetime

import pytest
from ogk_core.protocol import ipc
from pydantic import ValidationError
from tray import bridge as bridge_module
from tray.bridge import (
    PIPE_CLIENT_ACCESS,
    TRUSTED_PIPE_OWNER_SIDS,
    NamedPipeBridge,
    PipeTransport,
    WindowsNamedPipeTransport,
    current_session_id,
)


class _FakeTransport(PipeTransport):
    """In-memory byte stream transport with optional fragmented reads and write hooks."""

    def __init__(
        self,
        incoming: bytes = b"",
        *,
        max_chunk: int = 65536,
        fail_read: Exception | None = None,
        write_delay: float = 0.0,
    ) -> None:
        self._buf = bytearray(incoming)
        self._max_chunk = max_chunk
        self._fail_read = fail_read
        self._write_delay = write_delay
        self.written = bytearray()
        self.closed = False

    def read_exact(self, n: int) -> bytes:
        if self.closed:
            raise EOFError("transport closed")
        out = bytearray()
        while len(out) < n:
            if not self._buf:
                if self._fail_read is not None:
                    raise self._fail_read
                raise EOFError("pipe closed")
            take = min(n - len(out), self._max_chunk, len(self._buf))
            out.extend(self._buf[:take])
            del self._buf[:take]
        return bytes(out)

    def write_all(self, data: bytes) -> None:
        if self.closed:
            raise OSError("transport closed")
        if self._write_delay > 0:
            mid = len(data) // 2
            self.written.extend(data[:mid])
            time.sleep(self._write_delay)
            self.written.extend(data[mid:])
            return
        self.written.extend(data)

    def close(self) -> None:
        self.closed = True


def _decode_all_tray_frames(raw: bytes) -> list[ipc.TrayToService]:
    msgs: list[ipc.TrayToService] = []
    idx = 0
    while idx < len(raw):
        length = ipc.read_length(raw[idx : idx + 4])
        idx += 4
        msgs.append(ipc.parse_from_tray(raw[idx : idx + length]))
        idx += length
    return msgs


def test_nt1_bridge_connect_sends_hello_and_roundtrips_messages() -> None:
    status = ipc.StatusUpdate(phase="ACTIVE", remaining_sec=1800, quota_sec=3600, budgets={"games": 600})
    rules = ipc.RulesSummary(
        quota_weekday_min=90,
        quota_weekend_min=120,
        weekday_b64="A" * 56,
        weekend_b64="B" * 56,
        category_budgets={"games": 45},
        category_verdicts={"games": "limit"},
        safesearch="strict",
        set_by="Mom",
        updated_at=datetime(2026, 10, 27, 12, 0, tzinfo=UTC),
    )
    changes = ipc.PolicyChanges(
        items=[
            ipc.AuditItemView(
                ts=datetime(2026, 10, 27, 12, 0, tzinfo=UTC),
                actor_display="Mom",
                action_code="policy.quota_updated",
                target="An",
                params={"quota_weekday_min": 90},
            )
        ]
    )
    incoming = ipc.frame(status) + ipc.frame(rules) + ipc.frame(changes)
    transport = _FakeTransport(incoming, max_chunk=3)
    bridge = NamedPipeBridge(transport_factory=lambda: transport, session_id=2, tray_version="0.2.0")

    bridge.connect()
    bridge.send(ipc.InputActivity(idle_sec=12))
    bridge.send(ipc.ForegroundApp(exe="code.exe"))
    bridge.send(ipc.ChildRequest(kind="more_time", minutes=15, reason="homework"))
    bridge.send(ipc.QueryView(view="rules"))

    sent = _decode_all_tray_frames(bytes(transport.written))
    assert sent[0] == ipc.Hello(session_id=2, tray_version="0.2.0")
    assert sent[1] == ipc.InputActivity(idle_sec=12)
    assert sent[2] == ipc.ForegroundApp(exe="code.exe")
    assert sent[3] == ipc.ChildRequest(kind="more_time", minutes=15, reason="homework")
    assert sent[4] == ipc.QueryView(view="rules")

    assert bridge.recv_one() == status
    assert bridge.recv_one() == rules
    assert bridge.recv_one() == changes

    bridge.close()
    assert transport.closed


def test_nt1_bridge_rejects_oversized_frame() -> None:
    oversized_header = struct.pack("!I", ipc.MAX_FRAME + 1)
    transport = _FakeTransport(oversized_header)
    bridge = NamedPipeBridge(transport_factory=lambda: transport, session_id=1)
    bridge.connect()

    with pytest.raises(ValueError, match="too large"):
        bridge.recv_one()


def test_nt1_bridge_handles_malformed_json() -> None:
    bad_body = b'{"type":"warn","minutes_left":5,"unexpected":"x"}'
    bad_frame = struct.pack("!I", len(bad_body)) + bad_body
    transport = _FakeTransport(bad_frame)
    bridge = NamedPipeBridge(transport_factory=lambda: transport, session_id=1)
    bridge.connect()

    with pytest.raises(ValidationError):
        bridge.recv_one()


def test_nt1_bridge_send_when_disconnected_raises() -> None:
    transport = _FakeTransport()
    bridge = NamedPipeBridge(transport_factory=lambda: transport, session_id=1)

    with pytest.raises(ConnectionError):
        bridge.send(ipc.QueryView(view="today"))

    bridge.connect()
    bridge.close()

    with pytest.raises(ConnectionError):
        bridge.send(ipc.QueryView(view="today"))


def test_nt1_bridge_send_thread_safe() -> None:
    transport = _FakeTransport(write_delay=0.002)
    bridge = NamedPipeBridge(transport_factory=lambda: transport, session_id=1)
    bridge.connect()

    errors: list[Exception] = []

    def worker(i: int) -> None:
        try:
            bridge.send(ipc.InputActivity(idle_sec=i))
        except Exception as exc:  # pragma: no cover - defensive
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors
    decoded = _decode_all_tray_frames(bytes(transport.written))
    assert len(decoded) == 13  # 1 Hello + 12 InputActivity
    assert {m.idle_sec for m in decoded[1:] if isinstance(m, ipc.InputActivity)} == set(range(12))


def test_nt1_bridge_reconnects_and_resends_hello() -> None:
    status = ipc.StatusUpdate(phase="ACTIVE", remaining_sec=600, quota_sec=3600)
    warn = ipc.Warn(minutes_left=5)
    t1 = _FakeTransport(ipc.frame(status))
    t2 = _FakeTransport(ipc.frame(warn))

    attempts = 0

    def factory() -> PipeTransport:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise OSError("pipe not ready")
        if attempts == 2:
            return t1
        return t2

    sleeps: list[float] = []
    events: list[str] = []
    received: list[ipc.ServiceToTray] = []

    bridge = NamedPipeBridge(
        transport_factory=factory,
        session_id=3,
        tray_version="0.1.0",
        sleep_fn=sleeps.append,
    )

    def on_message(msg: ipc.ServiceToTray) -> None:
        received.append(msg)
        events.append(f"msg:{msg.type}")
        if isinstance(msg, ipc.Warn):
            bridge.stop()

    bridge.run_loop(
        on_message=on_message,
        on_connect=lambda: events.append("connect"),
        on_disconnect=lambda: events.append("disconnect"),
    )

    assert received == [status, warn]
    assert events == ["connect", "msg:status", "disconnect", "connect", "msg:warn"]
    assert sleeps == [1.0, 1.0]
    assert _decode_all_tray_frames(bytes(t1.written)) == [ipc.Hello(session_id=3, tray_version="0.1.0")]
    assert _decode_all_tray_frames(bytes(t2.written)) == [ipc.Hello(session_id=3, tray_version="0.1.0")]
    assert t1.closed and t2.closed


@pytest.mark.skipif(sys.platform != "win32", reason="Windows named pipe test")
def test_nt1_windows_named_pipe_transport_roundtrip() -> None:
    import win32api
    import win32file
    import win32pipe
    import win32security
    from ogk_agent.platform.windows.pipe_api import PIPE_SDDL

    assert PIPE_CLIENT_ACCESS == 0x0012008B
    assert TRUSTED_PIPE_OWNER_SIDS == frozenset({"S-1-5-18", "S-1-5-32-544"})

    sa = win32security.SECURITY_ATTRIBUTES()
    sa.SECURITY_DESCRIPTOR = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
        PIPE_SDDL,
        win32security.SDDL_REVISION_1,
    )
    sa.bInheritHandle = False

    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
    try:
        user_sid = win32security.ConvertSidToStringSid(
            win32security.GetTokenInformation(token, win32security.TokenUser)[0]
        )
    finally:
        win32api.CloseHandle(token)

    pipe_name = rf"\\.\pipe\ogk-test-bridge-{os.getpid()}-{time.monotonic_ns()}"
    server = win32pipe.CreateNamedPipe(
        pipe_name,
        win32pipe.PIPE_ACCESS_DUPLEX,
        win32pipe.PIPE_TYPE_BYTE | win32pipe.PIPE_READMODE_BYTE | win32pipe.PIPE_WAIT,
        1,
        65536,
        65536,
        0,
        sa,
    )
    server_seen: list[ipc.TrayToService] = []
    expected_reply = ipc.StatusUpdate(phase="ACTIVE", remaining_sec=1200, quota_sec=3600)

    def serve() -> None:
        try:
            win32pipe.ConnectNamedPipe(server, None)
            _hr, header = win32file.ReadFile(server, 4)
            length = ipc.read_length(bytes(header))
            _hr, body = win32file.ReadFile(server, length)
            server_seen.append(ipc.parse_from_tray(bytes(body)))
            win32file.WriteFile(server, ipc.frame(expected_reply))
        finally:
            win32file.CloseHandle(server)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()

    stop_ev = threading.Event()
    bridge = NamedPipeBridge(
        transport_factory=lambda: WindowsNamedPipeTransport(
            pipe_name,
            stop_event=stop_ev,
            trusted_owner_sids=TRUSTED_PIPE_OWNER_SIDS | {str(user_sid)},
        ),
        session_id=current_session_id(),
        tray_version="0.1.0",
    )
    try:
        bridge.connect()
        assert bridge.recv_one() == expected_reply
    finally:
        bridge.close()
        thread.join(timeout=5)

    assert len(server_seen) == 1
    assert isinstance(server_seen[0], ipc.Hello)
    assert server_seen[0].session_id == current_session_id()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows named pipe S9 trust test")
def test_s9_windows_named_pipe_rejects_untrusted_owner() -> None:
    import pywintypes
    import win32file
    import win32pipe
    import win32security
    from ogk_agent.platform.windows.pipe_api import PIPE_SDDL

    sa = win32security.SECURITY_ATTRIBUTES()
    sa.SECURITY_DESCRIPTOR = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
        PIPE_SDDL,
        win32security.SDDL_REVISION_1,
    )
    sa.bInheritHandle = False

    pipe_name = rf"\\.\pipe\ogk-test-untrusted-{os.getpid()}-{time.monotonic_ns()}"
    server = win32pipe.CreateNamedPipe(
        pipe_name,
        win32pipe.PIPE_ACCESS_DUPLEX,
        win32pipe.PIPE_TYPE_BYTE | win32pipe.PIPE_READMODE_BYTE | win32pipe.PIPE_WAIT,
        1,
        65536,
        65536,
        0,
        sa,
    )
    received = bytearray()

    def serve() -> None:
        try:
            win32pipe.ConnectNamedPipe(server, None)
            try:
                _hr, data = win32file.ReadFile(server, 64)
                received.extend(data)
            except pywintypes.error:
                pass
        finally:
            win32file.CloseHandle(server)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        with pytest.raises(PermissionError, match="pipe_server_untrusted"):
            WindowsNamedPipeTransport(pipe_name, trusted_owner_sids=frozenset({"S-1-5-18-9999"}))
    finally:
        thread.join(timeout=2)
    assert bytes(received) == b""


def test_s9_verify_owner_fails_closed_on_none_or_error() -> None:
    class _NoneOwnerSec:
        SE_KERNEL_OBJECT = 6
        OWNER_SECURITY_INFORMATION = 1

        class _SD:
            def GetSecurityDescriptorOwner(self) -> None:
                return None

        def GetSecurityInfo(self, _h: object, _t: int, _i: int) -> _SD:
            return self._SD()

    class _RaisingSec:
        SE_KERNEL_OBJECT = 6
        OWNER_SECURITY_INFORMATION = 1

        def GetSecurityInfo(self, _h: object, _t: int, _i: int) -> object:
            raise RuntimeError("simulated pywintypes.error")

    with pytest.raises(PermissionError, match="pipe_server_untrusted"):
        WindowsNamedPipeTransport._verify_owner(_NoneOwnerSec(), object(), TRUSTED_PIPE_OWNER_SIDS)

    with pytest.raises(PermissionError, match="pipe_server_untrusted"):
        WindowsNamedPipeTransport._verify_owner(_RaisingSec(), object(), TRUSTED_PIPE_OWNER_SIDS)


def test_nt1_bridge_backoff_grows_when_hello_refused() -> None:
    sleeps: list[float] = []

    def on_sleep(sec: float) -> None:
        sleeps.append(sec)
        if len(sleeps) >= 3:
            bridge.stop()

    bridge = NamedPipeBridge(
        transport_factory=lambda: _FakeTransport(b""),  # EOF immediately: 0 valid frames
        session_id=1,
        sleep_fn=on_sleep,
    )
    bridge.run_loop(on_message=lambda _m: None)
    assert sleeps == [1.0, 2.0, 4.0]


def test_nt1_bridge_skips_unknown_frame_without_dropping_session() -> None:
    unknown_body = b'{"type":"future_message","foo":1}'
    unknown_frame = struct.pack("!I", len(unknown_body)) + unknown_body
    warn = ipc.Warn(minutes_left=5)
    transport = _FakeTransport(unknown_frame + ipc.frame(warn))

    connects = 0
    received: list[ipc.ServiceToTray] = []

    def stop_guard(_sec: float) -> None:
        bridge.stop()

    bridge = NamedPipeBridge(transport_factory=lambda: transport, session_id=1, sleep_fn=stop_guard)

    def on_connect() -> None:
        nonlocal connects
        connects += 1

    def on_message(msg: ipc.ServiceToTray) -> None:
        received.append(msg)
        bridge.stop()

    bridge.run_loop(on_message=on_message, on_connect=on_connect)
    assert connects == 1
    assert received == [warn]


def test_nt1_bridge_callback_exception_does_not_kill_loop() -> None:
    s1 = ipc.Warn(minutes_left=10)
    s2 = ipc.Warn(minutes_left=5)
    transport = _FakeTransport(ipc.frame(s1) + ipc.frame(s2))

    seen: list[int] = []
    bridge = NamedPipeBridge(transport_factory=lambda: transport, session_id=1, sleep_fn=lambda _: None)

    def bad_connect() -> None:
        raise RuntimeError("ui not ready")

    def flaky_message(msg: ipc.ServiceToTray) -> None:
        assert isinstance(msg, ipc.Warn)
        seen.append(msg.minutes_left)
        if msg.minutes_left == 10:
            raise RuntimeError("slot error")
        bridge.stop()

    bridge.run_loop(on_message=flaky_message, on_connect=bad_connect)
    assert seen == [10, 5]


class _FakeWin32Pipe:
    """PeekNamedPipe over an in-memory buffer: no data means "keep waiting", as on a hung service."""

    def __init__(self, data: bytes) -> None:
        self.buf = bytearray(data)
        self.waiting = threading.Event()

    def PeekNamedPipe(self, _handle: object, _size: int) -> tuple[bytes, int, int]:
        if not self.buf:
            self.waiting.set()
        return b"", len(self.buf), 0

    def ReadFile(self, _handle: object, size: int) -> tuple[int, bytes]:
        chunk = bytes(self.buf[:size])
        del self.buf[:size]
        return 0, chunk

    def WriteFile(self, _handle: object, data: bytes) -> tuple[int, int]:
        return 0, len(data)


class _PollingTransport(WindowsNamedPipeTransport):
    """The real read/poll code on a fake Win32 API, so it also runs on macOS and Linux."""

    def __init__(
        self, fake: _FakeWin32Pipe, *, stop_event: threading.Event, disconnect_event: threading.Event | None = None
    ) -> None:
        self._win32file = self._win32pipe = fake
        self._pywintypes = type("_Errors", (), {"error": RuntimeError})
        self._stop, self._disconnect, self._poll_interval = stop_event, disconnect_event, 0.01
        self._handle: object | None = object()
        self.closed_on: int | None = None

    def close(self) -> None:
        self.closed_on = threading.get_ident()
        self._handle = None


def test_nt1_bridge_request_disconnect_ends_the_session_on_the_reader_thread(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pipes = [_FakeWin32Pipe(ipc.frame(ipc.Warn(minutes_left=10))), _FakeWin32Pipe(ipc.frame(ipc.Warn(minutes_left=5)))]
    opened: list[_PollingTransport] = []

    def open_pipe(**events: threading.Event) -> _PollingTransport:
        opened.append(_PollingTransport(pipes[len(opened)], **events))
        return opened[-1]

    monkeypatch.setattr(bridge_module, "WindowsNamedPipeTransport", open_pipe)
    bridge = NamedPipeBridge(session_id=1, sleep_fn=lambda _sec: None)
    bridge.request_disconnect()  # no session is open yet: this must not end the first one
    events: list[str] = []
    received: list[int] = []
    second = threading.Event()

    def on_message(msg: ipc.ServiceToTray) -> None:
        assert isinstance(msg, ipc.Warn)
        received.append(msg.minutes_left)
        if msg.minutes_left == 5:
            second.set()

    reader = threading.Thread(
        target=bridge.run_loop,
        kwargs={"on_message": on_message, "on_disconnect": lambda: events.append("disconnect")},
        daemon=True,
    )
    reader.start()
    try:
        assert pipes[0].waiting.wait(timeout=2)
        bridge.request_disconnect()
        assert second.wait(timeout=2)
        assert pipes[1].waiting.wait(timeout=2)
        assert opened[0].closed_on == reader.ident
        assert events == ["disconnect"]
        assert received == [10, 5]
        assert opened[1].closed_on is None  # the request did not leak into the next session
    finally:
        bridge.stop()
        reader.join(timeout=2)
    assert not reader.is_alive()


def test_nt1_bridge_request_disconnect_drops_frames_still_being_read() -> None:
    class _RequestDuringRead(_FakeTransport):
        """Ask for the disconnect while the body of the second frame is being read."""

        reads = 0

        def read_exact(self, n: int) -> bytes:
            self.reads += 1
            if self.reads == 4:  # header and body of frame 1, header and body of frame 2
                bridge.request_disconnect()
            return super().read_exact(n)

    frames = ipc.frame(ipc.Warn(minutes_left=10)) + ipc.frame(ipc.Warn(minutes_left=5))
    transports = [_RequestDuringRead(frames), _FakeTransport(ipc.frame(ipc.Warn(minutes_left=1)))]
    opened: list[_FakeTransport] = []
    received: list[int] = []

    def factory() -> PipeTransport:
        opened.append(transports[len(opened)])
        return opened[-1]

    bridge = NamedPipeBridge(transport_factory=factory, session_id=1, sleep_fn=lambda _sec: None)

    def on_message(msg: ipc.ServiceToTray) -> None:
        assert isinstance(msg, ipc.Warn)
        received.append(msg.minutes_left)
        if msg.minutes_left != 10:
            bridge.stop()

    bridge.run_loop(on_message=on_message)
    assert received == [10, 1]
    assert transports[0].closed


def test_nt1_bridge_request_disconnect_never_waits_for_a_blocked_write() -> None:
    bridge = NamedPipeBridge(transport_factory=_FakeTransport, session_id=1)
    bridge.connect()
    with bridge._write_lock:  # a write that is blocked holds this lock
        caller = threading.Thread(target=bridge.request_disconnect, daemon=True)
        caller.start()
        caller.join(timeout=1)
        assert not caller.is_alive()


def test_nt1_bridge_invalid_frame_does_not_reach_on_message() -> None:
    body = b'{"type":"warn","minutes_left":5,"unexpected":"x"}'
    valid = ipc.Warn(minutes_left=3)
    transport = _FakeTransport(struct.pack("!I", len(body)) + body + ipc.frame(valid))
    received: list[ipc.ServiceToTray] = []
    bridge = NamedPipeBridge(transport_factory=lambda: transport, session_id=1, sleep_fn=lambda _s: bridge.stop())
    bridge.run_loop(on_message=received.append)
    assert received == [valid]  # the bad frame is skipped, the session goes on
