"""Owner: SV-Client - F4.6 / F1.3 (session and power events reach the EventBus, T-021).

The path under test, on any OS:

    SCM control-handler thread -> event_from_control -> ServiceHost.publish
        -> Agent.publish_threadsafe -> loop.call_soon_threadsafe -> EventBus handlers

`OGKService.SvcOtherEx` itself needs pywin32 and is exercised on the Windows VM; every
decision it makes is in the functions tested here. Real threads are used (the whole
point is crossing from a foreign thread to the loop thread), and waits are on events
with a timeout so a bug fails the test instead of freezing it.
"""

from __future__ import annotations

import asyncio
import sys
import threading
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from ogk_agent.platform import session_signals as se
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.platform.fake.service_control import FakeServiceControl
from ogk_agent.service.agent import build_agent
from ogk_agent.service.bus_messages import PowerEvent, SessionChanged
from ogk_agent.service.host import ServiceHost

LIMIT = 5.0
SESSION = se.SERVICE_CONTROL_SESSIONCHANGE
POWER = se.SERVICE_CONTROL_POWEREVENT


@pytest.fixture(autouse=True)
def no_leaked_threads() -> Iterator[None]:
    before = set(threading.enumerate())
    yield
    for thread in set(threading.enumerate()) - before:
        thread.join(LIMIT)
    assert set(threading.enumerate()) <= before


class RecordingAgent:
    """Just enough agent for `ServiceHost.publish`: records events, answers as scripted."""

    def __init__(self, accepts: bool = True) -> None:
        self.launched = threading.Event()
        self.launched.set()
        self.accepts = accepts
        self.events: list[object] = []
        self._stop = threading.Event()

    async def run(self) -> None:
        await asyncio.to_thread(self._stop.wait, LIMIT)  # returns as soon as request_stop() runs

    def request_stop(self) -> None:
        self._stop.set()

    def shutdown_budget(self) -> float:
        return 5.0

    def publish_threadsafe(self, event: object) -> bool:
        self.events.append(event)
        return self.accepts


def started_host(agent: object) -> tuple[ServiceHost, FakeServiceControl]:
    control = FakeServiceControl()
    host = ServiceHost(lambda: agent, control, tick=0.01, start_wait_hint_ms=3000)  # type: ignore[arg-type]
    assert host.start() is True
    return host, control


# ---------------------------------------------------------------- event_from_control (the SvcOtherEx brain)


@pytest.mark.parametrize(
    ("code", "kind"),
    [
        (se.WTS_SESSION_LOCK, "lock"),
        (se.WTS_SESSION_UNLOCK, "unlock"),
        (se.WTS_SESSION_LOGON, "logon"),
        (se.WTS_SESSION_LOGOFF, "logoff"),
        (se.WTS_CONSOLE_CONNECT, "console_connect"),
        (se.WTS_CONSOLE_DISCONNECT, "console_disconnect"),
    ],
)
def test_f4_6_session_codes_mapped(code: int, kind: str) -> None:
    """The tuple shape pywin32 really sends, `(session_id,)`, becomes the right bus event."""
    assert se.event_from_control(SESSION, code, (4,)) == SessionChanged(kind=kind, session_id=4)  # type: ignore[arg-type]


def test_f4_6_power_codes_mapped_ignoring_data() -> None:
    assert se.event_from_control(POWER, se.PBT_APMSUSPEND, None) == PowerEvent(kind="suspend")
    assert se.event_from_control(POWER, se.PBT_APMRESUMEAUTOMATIC, None) == PowerEvent(kind="resume")
    assert se.event_from_control(POWER, se.PBT_APMRESUMESUSPEND, None) is None  # 0x12 already said it


@pytest.mark.parametrize(
    ("control", "event_type", "data"),
    [
        (SESSION, se.WTS_SESSION_LOCK, None),  # no session id: nothing to publish
        (SESSION, se.WTS_SESSION_LOCK, ()),
        (SESSION, se.WTS_REMOTE_CONNECT, (1,)),
        (SESSION, 99, (1,)),
        (POWER, 0x8013, None),
        (1, se.WTS_SESSION_LOCK, (1,)),  # SERVICE_CONTROL_STOP is not ours to map
        (4, 0, None),  # SERVICE_CONTROL_INTERROGATE
        (0x20, se.WTS_SESSION_LOCK, (1,)),
    ],
)
def test_f4_6_unhandled_controls_give_no_event(control: int, event_type: int, data: object) -> None:
    assert se.event_from_control(control, event_type, data) is None


# ---------------------------------------------------------------- ServiceHost.publish with a recording agent


def test_f4_6_host_publish_hands_the_event_to_a_running_agent() -> None:
    agent = RecordingAgent()
    host, control = started_host(agent)
    try:
        event = SessionChanged(kind="lock", session_id=1)
        assert host.publish(event) is True
        assert agent.events == [event]
        assert control.errors() == []
    finally:
        host.stop(LIMIT)


def test_f4_6_host_publish_before_the_agent_exists_drops_and_logs_one_code() -> None:
    control = FakeServiceControl()
    host = ServiceHost(lambda: RecordingAgent(), control)  # never started  # type: ignore[arg-type]
    assert host.publish(SessionChanged(kind="lock", session_id=1)) is False
    assert control.infos() == ["event_dropped"]  # a fixed code: no session id, no event data


def test_f4_6_host_publish_reports_false_when_the_agent_refuses() -> None:
    agent = RecordingAgent(accepts=False)
    host, control = started_host(agent)
    try:
        assert host.publish(PowerEvent(kind="resume")) is False
        assert "event_dropped" in control.infos()
    finally:
        host.stop(LIMIT)


def test_f4_6_host_publish_after_a_stop_request_drops_without_touching_the_agent() -> None:
    agent = RecordingAgent()
    host, _ = started_host(agent)
    host.request_stop()
    assert host.publish(PowerEvent(kind="suspend")) is False
    assert agent.events == []
    host.stop(LIMIT)


# ---------------------------------------------------------------- the real Agent and its loop thread


def run_in_thread(fn: Callable[[], object]) -> list[object]:
    out: list[object] = []
    thread = threading.Thread(target=lambda: out.append(fn()), name="scm-control-handler")
    thread.start()
    thread.join(LIMIT)
    assert not thread.is_alive()
    return out


def test_f4_6_event_from_a_foreign_thread_reaches_a_handler_on_the_loop_thread(tmp_path: Path) -> None:
    agent = build_agent(data_dir=tmp_path, clock=FakeClock())
    got = threading.Event()
    seen: list[tuple[object, str]] = []

    async def handler(event: object) -> None:
        seen.append((event, threading.current_thread().name))
        got.set()

    agent.bus.subscribe(SessionChanged, handler)
    host, control = started_host(agent)
    try:
        event = se.event_from_control(SESSION, se.WTS_SESSION_UNLOCK, (2,))
        assert event is not None
        assert run_in_thread(lambda: host.publish(event)) == [True]
        assert got.wait(LIMIT)
        # The handler ran on the agent's own loop thread, not on the SCM thread:
        # `publish_nowait` is not thread-safe, so only the scheduling call may cross.
        assert seen == [(SessionChanged(kind="unlock", session_id=2), "ogk-agent-loop")]
    finally:
        assert host.stop(LIMIT) is True
    assert control.errors() == []


def test_f4_6_publishing_after_the_agent_stopped_never_raises(tmp_path: Path) -> None:
    agent = build_agent(data_dir=tmp_path, clock=FakeClock())
    ran = threading.Event()

    async def handler(event: object) -> None:
        ran.set()

    agent.bus.subscribe(PowerEvent, handler)
    host, _ = started_host(agent)
    assert host.stop(LIMIT) is True
    run_in_thread(lambda: host.publish(PowerEvent(kind="resume")))  # must not raise in the thread
    assert not ran.wait(0.1)  # the bus is closed and the loop is gone: nothing runs


def test_f4_6_agent_publish_threadsafe_is_false_before_run(tmp_path: Path) -> None:
    agent = build_agent(data_dir=tmp_path, clock=FakeClock())
    assert agent.publish_threadsafe(PowerEvent(kind="suspend")) is False


# ---------------------------------------------------------------- Windows only (VM and CI runner)
# `OGKService` is built with `__new__`, as in test_windows_service.py, so no SCM handler is
# registered. The imports sit inside the tests because pywin32 exists only on Windows.

windows_only = pytest.mark.skipif(sys.platform != "win32", reason="needs pywin32 (Windows only)")


@pytest.mark.windows
@windows_only
def test_f4_6_windows_control_codes_match_pywin32() -> None:
    from ogk_agent.platform.windows import service_framework

    win32service = service_framework.win32service
    assert se.SERVICE_CONTROL_SESSIONCHANGE == win32service.SERVICE_CONTROL_SESSIONCHANGE
    assert se.SERVICE_CONTROL_POWEREVENT == win32service.SERVICE_CONTROL_POWEREVENT


@pytest.mark.windows
@windows_only
def test_f4_6_windows_service_accepts_stop_session_and_power_controls() -> None:
    from ogk_agent.platform.windows import service_framework

    win32service = service_framework.win32service
    service = service_framework.OGKService.__new__(service_framework.OGKService)
    assert service.GetAcceptedControls() == (
        win32service.SERVICE_ACCEPT_STOP
        | win32service.SERVICE_ACCEPT_SESSIONCHANGE
        | win32service.SERVICE_ACCEPT_POWEREVENT
    )


@pytest.mark.windows
@windows_only
def test_f4_6_windows_svcotherex_publishes_mapped_events_and_returns_none() -> None:
    from ogk_agent.platform.windows import service_framework

    class Host:
        def __init__(self) -> None:
            self.events: list[object] = []

        def publish(self, event: object) -> bool:
            self.events.append(event)
            return True

    win32service = service_framework.win32service
    service = service_framework.OGKService.__new__(service_framework.OGKService)
    host = Host()
    service._host = host  # type: ignore[assignment]
    assert service.SvcOtherEx(win32service.SERVICE_CONTROL_SESSIONCHANGE, se.WTS_SESSION_LOCK, (3,)) is None
    assert service.SvcOtherEx(win32service.SERVICE_CONTROL_POWEREVENT, se.PBT_APMSUSPEND, None) is None
    assert service.SvcOtherEx(win32service.SERVICE_CONTROL_STOP, 0, None) is None  # not ours: ignored
    assert host.events == [SessionChanged(kind="lock", session_id=3), PowerEvent(kind="suspend")]


@pytest.mark.windows
@windows_only
def test_f4_6_windows_svcotherex_logs_publish_exception_and_returns_none(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import servicemanager
    from ogk_agent.platform.windows.service_framework import OGKService

    events: list[object] = []

    class FailingHost:
        def publish(self, event: object) -> bool:
            events.append(event)
            raise RuntimeError("private.example")

    errors: list[str] = []
    monkeypatch.setattr(servicemanager, "LogErrorMsg", errors.append)
    service = OGKService.__new__(OGKService)
    service._host = FailingHost()  # type: ignore[assignment]
    assert service.SvcOtherEx(SESSION, se.WTS_SESSION_LOCK, (3,)) is None
    assert events == [SessionChanged(kind="lock", session_id=3)]
    assert errors == ["OGK control_failed"]
