"""TrayBridge on the fake pipe: who may open the NT1 gate and what crosses the pipe.

No test sleeps to order events: each one waits for the event, the message or the closed
connection it expects, and calls `tick()` itself.

Owner: SV-Client · Task: T-015
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any

import pytest
from ogk_agent.ipc.tray_link import TrayLink
from ogk_agent.ipc.tray_presence import TrayPresence
from ogk_agent.modules.base import AgentContext
from ogk_agent.modules.tray_bridge import BridgeTimings, TrayBridge
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.platform.fake.pipe import FakePipeConnection, FakePipeServer
from ogk_agent.platform.fake.session import FakeSessionInfo
from ogk_agent.service.bus_messages import (
    AppBlocked,
    ChildRequested,
    DomainBlocked,
    ForegroundReported,
    GraceStarted,
    LockRequested,
    LockShown,
    PolicyActivated,
    QuotaWarning,
    RequestAnswered,
    RequestOffered,
    SessionChanged,
    TrayConnected,
    TrayLost,
    UnlockGranted,
    UserInput,
)
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.gate import EnforcementGate
from ogk_core.domain.clock import TrustedTime
from ogk_core.domain.today_usage import TodayUsage, UsageRow
from ogk_core.protocol import ipc
from structlog.testing import capture_logs

from apps.agent.tests.service.test_dns_guard_policy_wiring import make_policy

CHILD = 1
OTHER = 2
_GUARD_SEC = 1.0
_FROM_TRAY = (TrayConnected, TrayLost, UserInput, ForegroundReported, ChildRequested, LockShown)


class Harness:
    """A fake pipe and a bridge with every tray event recorded.

    Owner: SV-Client · Task: T-090
    """

    def __init__(self, tmp_path: Path, *, taken: bool = False, **options: Any) -> None:
        self.bus = EventBus()
        self.sessions = FakeSessionInfo(active=CHILD)
        self.gate = EnforcementGate(session_info=self.sessions)
        self.gate.attach(self.bus)
        self.clock = FakeClock()
        self.server = FakePipeServer(taken=taken)
        self.status: dict[str, object] = {
            "phase": "ACTIVE",
            "remaining_sec": 600,
            "quota_sec": 3600,
            "budgets_left": {"games": 60},
            "policy_version": 7,
        }
        self.rows: list[UsageRow] = []
        options.setdefault("timings", BridgeTimings(hello_sec=60.0, tick_sec=3600.0, status_sec=5.0))
        options.setdefault("send_lock_now", True)
        options.setdefault("status", lambda: dict(self.status))
        options.setdefault("today", lambda: self.rows)
        ctx = AgentContext(self.clock, TrustedTime(self.clock), tmp_path)
        self.bridge = TrayBridge(self.bus, ctx, server=self.server, sessions=self.sessions, **options)
        self.events: asyncio.Queue[object] = asyncio.Queue()
        for event_type in _FROM_TRAY:
            self.bus.subscribe(event_type, self.events.put)

    async def event(self) -> object:
        return await asyncio.wait_for(self.events.get(), _GUARD_SEC)

    def open_pipe(
        self, session_id: int | None = CHILD, hello: int | None = CHILD, **options: Any
    ) -> FakePipeConnection:
        client = self.server.connect(session_id, **options)
        if hello is not None:
            client.client_send_message(ipc.Hello(session_id=hello, tray_version="1"))
        return client

    async def tray(self, session_id: int = CHILD) -> FakePipeConnection:
        """An authenticated tray whose first status and usage messages have been read."""
        client = self.open_pipe(session_id, session_id)
        assert await self.event() == TrayConnected(session_id)
        assert isinstance(await client.next_message(), ipc.StatusUpdate)
        assert isinstance(await client.next_message(), ipc.TodayReport)
        return client


async def closed(client: FakePipeConnection) -> None:
    await asyncio.wait_for(client.closed.wait(), _GUARD_SEC)


async def until(condition: Callable[[], bool]) -> None:
    """Let ready tasks run until `condition` holds (no clock involved)."""
    for _ in range(1000):
        if condition():
            return
        await asyncio.sleep(0)
    raise AssertionError("condition never became true")


@pytest.fixture
async def h(tmp_path: Path) -> AsyncIterator[Harness]:
    harness = Harness(tmp_path)
    await harness.bridge.start()
    yield harness
    await harness.bridge.stop()


@pytest.fixture
async def silent_tray(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[Harness]:
    """Drive the reader's asyncio timeout with the harness clock."""
    # Large clock jumps should exercise the silence deadline without timing out a status write.
    h = Harness(tmp_path, timings=BridgeTimings(hello_sec=60.0, tick_sec=3600.0, send_sec=3600.0))
    loop = asyncio.get_running_loop()
    offset = loop.time() - h.clock.monotonic()
    with monkeypatch.context() as patch:
        patch.setattr(loop, "time", lambda: offset + h.clock.monotonic())
        await h.bridge.start()
        try:
            yield h
        finally:
            await h.bridge.stop()


async def advance_silence_clock(h: Harness, seconds: float) -> None:
    """Let expired timers run before checking whether the tray is still present."""
    h.clock.advance(seconds)
    loop = asyncio.get_running_loop()
    ready = loop.create_future()
    loop.call_at(loop.time(), ready.set_result, None)
    await ready


# ------------------------------------------------------------------ who may open the gate


async def test_nt1_hello_opens_gate(h: Harness) -> None:
    client = h.open_pipe()
    assert await h.event() == TrayConnected(CHILD)
    assert h.gate.is_open
    status = await client.next_message()
    assert status == ipc.StatusUpdate(
        phase="ACTIVE", remaining_sec=600, quota_sec=3600, budgets={"games": 60}, policy_version=7
    )


async def test_nt1_closing_the_owning_connection_publishes_tray_lost(h: Harness) -> None:
    client = await h.tray()
    client.client_close()
    assert await h.event() == TrayLost()
    assert not h.gate.is_open
    await h.tray()  # the next connection can open it again
    assert h.gate.is_open


@pytest.mark.parametrize(
    ("session_id", "hello"),
    [(OTHER, OTHER), (CHILD, OTHER), (OTHER, CHILD), (None, CHILD)],
    ids=["foreign_session", "hello_lies", "client_lies_about_console", "unknown_session"],
)
async def test_nt1_only_the_console_session_with_a_matching_hello_is_accepted(
    h: Harness, session_id: int | None, hello: int
) -> None:
    client = h.open_pipe(session_id, hello)
    await closed(client)
    assert h.events.empty()
    assert not h.gate.is_open


async def test_nt1_hello_must_be_the_first_message(h: Harness) -> None:
    client = h.open_pipe(hello=None)
    client.client_send_message(ipc.InputActivity(idle_sec=0))
    client.client_send_message(ipc.Hello(session_id=CHILD, tray_version="1"))
    await closed(client)
    assert h.events.empty()


async def test_nt1_a_silent_connection_is_closed_after_the_hello_timeout(tmp_path: Path) -> None:
    h = Harness(tmp_path, timings=BridgeTimings(hello_sec=0.01, tick_sec=3600.0))
    await h.bridge.start()
    try:
        await closed(h.open_pipe(hello=None))
        assert h.events.empty()
    finally:
        await h.bridge.stop()


async def test_nt1_a_silent_owning_tray_is_closed_and_publishes_tray_lost(tmp_path: Path) -> None:
    h = Harness(tmp_path, timings=BridgeTimings(hello_sec=60.0, tick_sec=3600.0, silent_sec=0.02))
    await h.bridge.start()
    try:
        with capture_logs() as logs:
            client = await h.tray()
            await closed(client)
            assert await h.event() == TrayLost()
        assert not h.gate.is_open
        assert "pipe_tray_silent" in [entry["event"] for entry in logs]
    finally:
        await h.bridge.stop()


@pytest.mark.parametrize("lock_before_hello", [False, True], ids=["connected", "connecting"])
async def test_nt1_owner_can_stay_silent_while_locked(silent_tray: Harness, lock_before_hello: bool) -> None:
    h = silent_tray
    if lock_before_hello:
        await h.bus.publish(SessionChanged("lock", CHILD))
    client = await h.tray()
    if not lock_before_hello:
        await h.bus.publish(SessionChanged("lock", CHILD))
    with capture_logs() as logs:
        await advance_silence_clock(h, 75)
        client.client_send_message(ipc.InputActivity(idle_sec=0))
        assert await h.event() == UserInput(0)
    assert logs == []
    assert h.gate.is_open


async def test_nt1_unlock_restarts_the_full_silence_timeout(silent_tray: Harness) -> None:
    h = silent_tray
    await h.tray()
    await advance_silence_clock(h, 10)
    await h.bus.publish(SessionChanged("lock", CHILD))
    await advance_silence_clock(h, 60)
    await h.bus.publish(SessionChanged("unlock", CHILD))
    await advance_silence_clock(h, 14.9)
    assert h.events.empty()
    assert h.gate.is_open
    await advance_silence_clock(h, 0.2)
    assert await h.event() == TrayLost()
    assert not h.gate.is_open


async def test_nt1_other_session_lock_does_not_suspend_silence_timeout(silent_tray: Harness) -> None:
    h = silent_tray
    await h.tray()
    await h.bus.publish(SessionChanged("lock", OTHER))
    await advance_silence_clock(h, 16)
    assert await h.event() == TrayLost()


async def test_nt1_closed_tray_is_lost_immediately_while_locked(silent_tray: Harness) -> None:
    h = silent_tray
    client = await h.tray()
    await h.bus.publish(SessionChanged("lock", CHILD))
    client.client_close()
    assert await h.event() == TrayLost()
    await closed(client)


async def test_nt1_logoff_clears_the_session_lock(silent_tray: Harness) -> None:
    h = silent_tray
    await h.bus.publish(SessionChanged("lock", CHILD))
    await h.tray()
    await h.bus.publish(SessionChanged("logoff", CHILD))
    assert await h.event() == TrayLost()
    await h.tray()
    await advance_silence_clock(h, 16)
    assert await h.event() == TrayLost()


async def test_nt1_console_disconnect_keeps_the_session_lock(silent_tray: Harness) -> None:
    # Fast user switch: the child's session leaves the console still locked, and its tray
    # reconnects on the lock screen. It must not be dropped for silence there.
    h = silent_tray
    await h.bus.publish(SessionChanged("lock", CHILD))
    await h.tray()
    await h.bus.publish(SessionChanged("console_disconnect", CHILD))
    assert await h.event() == TrayLost()
    await h.tray()
    await advance_silence_clock(h, 75)
    assert h.events.empty()
    assert h.gate.is_open


async def test_nt1_silent_stranger_timeout_keeps_the_owning_tray_gate_open(tmp_path: Path) -> None:
    h = Harness(tmp_path, timings=BridgeTimings(hello_sec=0.01, tick_sec=3600.0, silent_sec=60.0))
    await h.bridge.start()
    try:
        owner = await h.tray()
        stranger = h.open_pipe(hello=None)
        await closed(stranger)
        assert not owner.closed.is_set()
        assert h.gate.is_open
        assert h.events.empty()
    finally:
        await h.bridge.stop()


async def test_nt1_foreign_disconnect_keeps_gate(h: Harness) -> None:
    owner = await h.tray()
    second = h.open_pipe(CHILD, CHILD)
    await closed(second)
    foreign = h.open_pipe(OTHER, OTHER)
    await closed(foreign)
    second.client_close()
    foreign.client_close()
    owner.client_send_message(ipc.InputActivity(idle_sec=1))
    assert await h.event() == UserInput(1)  # no TrayLost and no TrayConnected came first
    assert h.gate.is_open
    assert not owner.closed.is_set()


async def test_nt1_owner_that_left_the_console_is_dropped_before_its_message_counts(h: Harness) -> None:
    client = await h.tray()
    h.sessions.set_active(OTHER)
    client.client_send_message(ipc.InputActivity(idle_sec=0))
    await closed(client)
    assert await h.event() == TrayLost()
    assert h.events.empty()


async def test_nt1_tick_drops_a_tray_whose_session_left_the_console(h: Harness) -> None:
    client = await h.tray()
    h.sessions.set_active(None)
    await h.bridge.tick()
    assert await h.event() == TrayLost()
    assert client.closed.is_set()


async def test_nt1_logoff_of_the_owner_session_releases_the_tray(h: Harness) -> None:
    client = await h.tray()
    await h.bus.publish(SessionChanged("logoff", OTHER))
    await h.bus.publish(SessionChanged("lock", CHILD))
    assert not client.closed.is_set()
    await h.bus.publish(SessionChanged("logoff", CHILD))
    assert client.closed.is_set()
    assert await h.event() == TrayLost()


async def test_nt1_a_tray_of_the_new_console_session_replaces_a_stale_owner(h: Harness) -> None:
    old = await h.tray()
    h.sessions.set_active(OTHER)
    h.open_pipe(OTHER, OTHER)
    assert await h.event() == TrayLost()
    assert await h.event() == TrayConnected(OTHER)
    assert old.closed.is_set()
    assert h.gate.is_open


# ------------------------------------------------------------------ tray to bus


async def test_nt1_input_and_foreground_reports_reach_the_bus(h: Harness) -> None:
    client = await h.tray()
    client.client_send_message(ipc.InputActivity(idle_sec=12))
    client.client_send_message(ipc.ForegroundApp(exe="game.exe"))
    assert await h.event() == UserInput(12)
    assert await h.event() == ForegroundReported("game.exe")


@pytest.mark.parametrize("query", [ipc.QueryView(view="rules"), ipc.QueryView(view="changes")])
async def test_nt1_query_view_is_accepted_without_an_event_or_reply(h: Harness, query: ipc.QueryView) -> None:
    client = await h.tray()
    with capture_logs() as logs:
        client.client_send_message(query)
        client.client_send_message(ipc.InputActivity(idle_sec=2))
        assert await h.event() == UserInput(2)
    assert logs == []
    assert h.events.empty()
    await h.bus.publish(QuotaWarning(1))
    assert await client.next_message() == ipc.Warn(minutes_left=1)
    assert not client.closed.is_set()


async def test_nt1_lock_acknowledgement_carries_the_connection_session(h: Harness) -> None:
    client = await h.tray()
    client.client_send_message(ipc.LockScreenShown(generation=3))
    assert await h.event() == LockShown(generation=3, session_id=CHILD)


async def test_nt3_child_request_is_published(h: Harness) -> None:
    client = await h.tray()
    client.client_send_message(ipc.ChildRequest(kind="more_time", minutes=15, reason="homework"))
    assert await h.event() == ChildRequested("more_time", "", 15, "homework", CHILD)


async def test_nt3_request_answer_reaches_the_tray_as_a_request_update(h: Harness) -> None:
    client = await h.tray()
    await h.bus.publish(RequestAnswered("req-1", "rejected", "wrong_block", "games.test", None, "not_blocked", CHILD))
    assert await client.next_message() == ipc.RequestUpdate(
        request_id="req-1", status="rejected", kind="wrong_block", subject="games.test", reason_code="not_blocked"
    )
    await h.bus.publish(RequestAnswered("req-2", "pending", "more_time", "", 15, "", CHILD))
    assert await client.next_message() == ipc.RequestUpdate(
        request_id="req-2", status="pending", kind="more_time", minutes=15
    )


async def test_nt3_bridge_says_offered_only_when_it_queued_the_answer(h: Harness) -> None:
    offered: list[RequestOffered] = []

    async def note(event: RequestOffered) -> None:
        offered.append(event)

    h.bus.subscribe(RequestOffered, note)
    await h.bus.publish(RequestAnswered("req-0", "pending", "more_time", "", 15, "", CHILD))  # no tray yet
    assert offered == []
    client = await h.tray()
    await h.bus.publish(RequestAnswered("req-1", "rejected", "more_time", "", None, "unsent", CHILD))
    assert isinstance(await client.next_message(), ipc.RequestUpdate)
    assert offered == [RequestOffered("req-1", CHILD)]


async def test_nt3_answer_for_another_session_is_not_sent_to_this_tray(h: Harness) -> None:
    offered: list[RequestOffered] = []

    async def note(event: RequestOffered) -> None:
        offered.append(event)

    h.bus.subscribe(RequestOffered, note)
    client = await h.tray()
    await h.bus.publish(RequestAnswered("req-1", "pending", "wrong_block", "games.test", None, "", OTHER))
    await h.bus.publish(RequestAnswered("req-2", "pending", "more_time", "", 5, "", CHILD))
    update = await client.next_message()
    assert isinstance(update, ipc.RequestUpdate) and update.request_id == "req-2"  # req-1 never arrived
    assert [event.request_id for event in offered] == ["req-2"]


async def test_nt3_request_answer_without_a_tray_is_dropped_quietly(h: Harness) -> None:
    await h.bus.publish(RequestAnswered("req-1", "pending", "more_time", "", 15, "", CHILD))  # must not raise
    assert h.bridge.send(ipc.Warn(minutes_left=1)) is False


@pytest.mark.parametrize(
    "body",
    [
        b'{"type":"unlock"}',
        b'{"type":"input","idle_sec":1,"keys":"abc"}',
        b'{"type":"foreground","exe":"C:\\\\Games\\\\game.exe"}',
        b'{"type":"hello","session_id":1,"tray_version":"1"}',
        b'{"type":"today","items":[]}',
        b"not json",
        b"\xff\xfe",
        b"",
    ],
)
async def test_nt1_pipe_rejects_unknown_message(h: Harness, body: bytes) -> None:
    client = await h.tray()
    with capture_logs() as logs:
        client.client_send(len(body).to_bytes(4, "big") + body)
        client.client_send_message(ipc.InputActivity(idle_sec=2))
        assert await h.event() == UserInput(2)  # nothing was published for the bad frame
    assert logs == [{"event": "pipe_message_dropped", "log_level": "warning"}]
    assert not client.closed.is_set()


async def test_nt1_a_flood_of_bad_messages_is_logged_at_most_ten_times(h: Harness) -> None:
    client = await h.tray()
    with capture_logs() as logs:
        for _ in range(25):
            client.client_send(b"\x00\x00\x00\x02{}")
        client.client_send_message(ipc.InputActivity(idle_sec=0))
        assert await h.event() == UserInput(0)
    assert [entry["event"] for entry in logs] == ["pipe_message_dropped"] * 10


async def test_nt1_oversized_frame_drops_connection(h: Harness) -> None:
    client = await h.tray()
    with capture_logs() as logs:
        client.client_send((ipc.MAX_FRAME + 1).to_bytes(4, "big"))
        await closed(client)
        assert await h.event() == TrayLost()
    assert "pipe_frame_too_large" in [entry["event"] for entry in logs]


# ------------------------------------------------------------------ bus to tray


async def test_nt4_warnings_and_grace_reach_the_tray_with_codes_and_the_rule_owner(h: Harness) -> None:
    policy = make_policy()
    client = await h.tray()
    await h.bus.publish(PolicyActivated(policy))
    assert isinstance(await client.next_message(), ipc.StatusUpdate)
    await h.bus.publish(QuotaWarning(5))
    await h.bus.publish(GraceStarted(60, "quota_exhausted"))
    assert await client.next_message() == ipc.Warn(minutes_left=5)
    expected = ipc.DecisionView(
        kind="quota", subject="", reason_code="quota_exhausted", category="", set_by=policy.set_by_display
    )
    assert await client.next_message() == ipc.GraceStart(seconds=60, decision=expected)


@pytest.mark.parametrize(
    ("reason", "kind"),
    [("quota_exhausted", "quota"), ("schedule_closed", "schedule"), ("parent_lock", "schedule")],
)
async def test_nt4_lock_request_sends_lock_now_in_windows_mode(h: Harness, reason: Any, kind: str) -> None:
    client = await h.tray()
    await h.bus.publish(LockRequested(reason, "Parent"))
    message = await client.next_message()
    assert isinstance(message, ipc.LockNow)
    assert (message.decision.kind, message.decision.reason_code, message.decision.set_by) == (kind, reason, "Parent")


async def test_nt1_overlay_mode_never_sends_lock_now(tmp_path: Path) -> None:
    h = Harness(tmp_path, send_lock_now=False)
    await h.bridge.start()
    try:
        client = await h.tray()
        await h.bus.publish(LockRequested("quota_exhausted", "Parent"))
        await h.bus.publish(QuotaWarning(1))
        assert await client.next_message() == ipc.Warn(minutes_left=1)
    finally:
        await h.bridge.stop()


async def test_nt4_blocked_apps_and_domains_are_explained(h: Harness) -> None:
    client = await h.tray()
    await h.bus.publish(AppBlocked("game.exe", "games", "app_blocked", "Parent"))
    await h.bus.publish(DomainBlocked("blocked.example", "games", "domain_blocked", "Parent"))
    app = ipc.DecisionView(kind="app", subject="game.exe", reason_code="app_blocked", category="games", set_by="Parent")
    assert await client.next_message() == ipc.ShowBlocked(decision=app)
    domain = await client.next_message()
    assert isinstance(domain, ipc.ShowBlocked)
    assert (domain.decision.kind, domain.decision.subject) == ("domain", "blocked.example")


async def test_nt4_over_long_fields_are_cut_to_the_contract_limits(h: Harness) -> None:
    client = await h.tray()
    await h.bus.publish(AppBlocked("a" * 300, "c" * 40, "r" * 70, "s" * 70))
    message = await client.next_message()
    assert isinstance(message, ipc.ShowBlocked)
    view = message.decision
    assert (len(view.subject), len(view.category), len(view.reason_code), len(view.set_by)) == (253, 32, 64, 64)


@pytest.mark.parametrize("change", [{"phase": "GRACE"}, {"quota_sec": 7200}, {"policy_version": 8}])
async def test_nt1_status_is_sent_at_once_when_it_changes(h: Harness, change: dict[str, object]) -> None:
    client = await h.tray()
    h.status.update(change)
    await h.bridge.tick()
    message = await client.next_message()
    assert isinstance(message, ipc.StatusUpdate)
    assert message.model_dump()[next(iter(change))] == next(iter(change.values()))


async def test_nt1_unchanged_status_is_repeated_only_after_the_interval(h: Harness) -> None:
    client = await h.tray()
    h.status["remaining_sec"] = 599
    h.clock.advance(4.9)
    await h.bridge.tick()
    await h.bus.publish(QuotaWarning(1))
    assert isinstance(await client.next_message(), ipc.Warn)  # no status before it
    h.clock.advance(0.1)
    await h.bridge.tick()
    message = await client.next_message()
    assert isinstance(message, ipc.StatusUpdate)
    assert message.remaining_sec == 599


async def test_nt4_a_new_policy_and_a_grant_push_the_status_immediately(h: Harness) -> None:
    client = await h.tray()
    await h.bus.publish(PolicyActivated(make_policy()))
    assert isinstance(await client.next_message(), ipc.StatusUpdate)
    await h.bus.publish(UnlockGranted("cmd-1"))
    assert isinstance(await client.next_message(), ipc.StatusUpdate)


async def test_nt1_a_broken_status_provider_keeps_the_tray_connected(tmp_path: Path) -> None:
    h = Harness(tmp_path, status=dict)  # an empty snapshot lacks every field
    await h.bridge.start()
    try:
        with capture_logs() as logs:
            client = h.open_pipe()
            assert await h.event() == TrayConnected(CHILD)
            assert await client.next_message() == ipc.TodayReport(items=[])
            await h.bus.publish(QuotaWarning(1))
            assert await client.next_message() == ipc.Warn(minutes_left=1)
        assert "pipe_status_failed" in [entry["event"] for entry in logs]
    finally:
        await h.bridge.stop()


async def test_nt1_events_without_a_tray_are_dropped_quietly(h: Harness) -> None:
    await h.bus.publish(QuotaWarning(1))
    await h.bridge.tick()
    client = await h.tray()
    await h.bus.publish(QuotaWarning(5))
    assert await client.next_message() == ipc.Warn(minutes_left=5)


@pytest.mark.parametrize(
    ("queue_size", "send_sec", "messages"), [(2, 60.0, 6), (64, 0.01, 2)], ids=["queue_full", "send_timeout"]
)
async def test_nt1_a_slow_tray_is_disconnected_without_blocking_the_service(
    tmp_path: Path, queue_size: int, send_sec: float, messages: int
) -> None:
    timings = BridgeTimings(hello_sec=60.0, tick_sec=3600.0, send_sec=send_sec, flush_sec=0.01)
    h = Harness(tmp_path, queue_size=queue_size, timings=timings)
    await h.bridge.start()
    try:
        client = h.open_pipe(capacity=1)  # the tray never reads, so only one frame fits
        assert await h.event() == TrayConnected(CHILD)
        for _ in range(messages):
            await asyncio.wait_for(h.bus.publish(QuotaWarning(1)), _GUARD_SEC)
        await closed(client)
        assert await h.event() == TrayLost()
    finally:
        await h.bridge.stop()


# ------------------------------------------------------------------ lifecycle and health


async def test_nt1_pipe_squatted_is_not_served(tmp_path: Path) -> None:
    h = Harness(tmp_path, taken=True)
    with capture_logs() as logs:
        await h.bridge.start()  # must not raise: health carries the code
    report = await h.bridge.health()
    assert (report.ok, report.code) == (False, "pipe_squatted")
    assert h.server.accepts == 0
    assert "pipe_squatted" in [entry["event"] for entry in logs]
    await h.bridge.stop()
    h.server.taken = False
    await h.bridge.start()  # the supervisor's restart retries the name
    assert (await h.bridge.health()).ok
    await h.tray()
    await h.bridge.stop()


async def test_nt1_a_broken_accept_is_reported_to_the_supervisor(h: Harness) -> None:
    assert (await h.bridge.health()).ok
    h.server.fail()
    await until(lambda: h.server.accepts == 1 and len(asyncio.all_tasks()) <= 2)
    report = await h.bridge.health()
    assert (report.ok, report.code) == (False, "pipe_accept_failed")


async def test_nt1_stop_releases_the_tray_once_and_leaves_no_task(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    before = asyncio.all_tasks()
    await h.bridge.start()
    owner = await h.tray()
    waiting = h.open_pipe(hello=None)
    await until(lambda: h.server.accepts == 3)
    await h.bus.publish(QuotaWarning(1))
    await h.bridge.stop()
    await h.bridge.stop()
    assert await h.event() == TrayLost()
    assert h.events.empty()
    assert await owner.next_message() == ipc.Warn(minutes_left=1)  # flushed before closing
    assert owner.closed.is_set()
    assert waiting.closed.is_set()
    assert not h.server.running
    assert asyncio.all_tasks() == before
    await h.bus.publish(QuotaWarning(1))  # ignored while stopped


async def test_nt1_a_restarted_bridge_serves_again(h: Harness) -> None:
    await h.bridge.start()  # a second start is harmless
    await h.tray()
    await h.bridge.stop()
    assert await h.event() == TrayLost()
    await h.bridge.start()
    await h.tray()
    assert h.gate.is_open


async def test_nt5_report_after_status_on_adoption(h: Harness) -> None:
    usage = TodayUsage()
    for index in range(100):
        usage.charge(f"program{index}.exe", "games", 1)
    h.rows[:] = usage.rows({"games": 100}, 100)
    client = h.open_pipe()
    assert await h.event() == TrayConnected(CHILD)
    assert isinstance(await client.next_message(), ipc.StatusUpdate)
    report = await client.next_message()
    assert isinstance(report, ipc.TodayReport)
    assert len(report.items) == 50
    assert sum(item.seconds for item in report.items) == 100


async def test_nt5_query_today_answered_on_asking_link(h: Harness, monkeypatch: pytest.MonkeyPatch) -> None:
    client = await h.tray()
    other = h.open_pipe()
    other.client_send_message(ipc.QueryView(view="today"))
    await closed(other)
    assert other.delivered.empty()

    def refuse_broadcast(_presence: TrayPresence, _message: ipc.ServiceToTray) -> bool:
        raise AssertionError("A query reply must go straight to the asking link")

    h.rows[:] = [UsageRow("game.exe", "games", 9)]
    with monkeypatch.context() as patch:
        patch.setattr(TrayPresence, "send", refuse_broadcast)
        client.client_send_message(ipc.QueryView(view="today"))
        assert await client.next_message() == ipc.TodayReport(
            items=[ipc.TodayItem(subject="game.exe", category="games", seconds=9)]
        )

    # Losing the console leaves the old link connected until it reads again or the bridge ticks.
    h.sessions.set_active(OTHER)
    client.client_send_message(ipc.QueryView(view="today"))
    await closed(client)
    assert await h.event() == TrayLost()
    assert client.delivered.empty()


async def test_nt1_report_does_not_flood_the_queue(h: Harness, monkeypatch: pytest.MonkeyPatch) -> None:
    client = await h.tray()
    for seconds in range(1, 5):
        h.clock.advance(1)
        h.rows[:] = [UsageRow("game.exe", "games", seconds)]
        await h.bridge.tick()
    await h.bus.publish(QuotaWarning(1))
    assert await client.next_message() == ipc.Warn(minutes_left=1)

    h.clock.advance(1)
    await h.bridge.tick()
    assert isinstance(await client.next_message(), ipc.StatusUpdate)
    report = await client.next_message()
    assert isinstance(report, ipc.TodayReport)
    assert report.items[0].seconds == 4

    h.clock.advance(5)
    await h.bridge.tick()
    assert isinstance(await client.next_message(), ipc.StatusUpdate)
    for _ in range(3):
        client.client_send_message(ipc.QueryView(view="today"))
    client.client_send_message(ipc.InputActivity(idle_sec=0))
    assert await h.event() == UserInput(0)
    await h.bus.publish(QuotaWarning(1))
    assert await client.next_message() == report
    assert await client.next_message() == ipc.Warn(minutes_left=1)
    h.clock.advance(5)  # the next reply is allowed one status cadence after the previous one
    client.client_send_message(ipc.QueryView(view="today"))
    assert await client.next_message() == report


async def test_nt1_report_retries_after_a_failed_offer(h: Harness, monkeypatch: pytest.MonkeyPatch) -> None:
    client = await h.tray()
    h.rows[:] = [UsageRow("game.exe", "games", 5)]
    client.client_send_message(ipc.QueryView(view="today"))
    reply = await client.next_message()
    assert isinstance(reply, ipc.TodayReport)
    offer = TrayLink.offer
    rejected: list[ipc.TodayReport] = []

    def reject_first_report(link: TrayLink, message: ipc.ServiceToTray) -> bool:
        if isinstance(message, ipc.TodayReport) and not rejected:
            rejected.append(message)
            return False
        return offer(link, message)

    monkeypatch.setattr(TrayLink, "offer", reject_first_report)
    h.rows[:] = [UsageRow("game.exe", "games", 6)]  # a change is due; unchanged rows are not repeated
    h.clock.advance(5)
    await h.bridge.tick()
    assert len(rejected) == 1
    assert isinstance(await client.next_message(), ipc.StatusUpdate)
    await h.bridge.tick()  # the rejected report is still due, so the next tick sends it
    assert await client.next_message() == rejected[0]
    assert rejected[0].items[0].seconds == 6


async def test_nt1_a_broken_today_provider_keeps_the_tray_connected(tmp_path: Path) -> None:
    def broken() -> list[UsageRow]:
        raise OSError("game.exe")

    h = Harness(tmp_path, today=broken)
    await h.bridge.start()
    try:
        with capture_logs() as logs:
            client = h.open_pipe()
            assert await h.event() == TrayConnected(CHILD)
            assert isinstance(await client.next_message(), ipc.StatusUpdate)
            client.client_send_message(ipc.QueryView(view="today"))
            client.client_send_message(ipc.InputActivity(idle_sec=0))
            assert await h.event() == UserInput(0)
            await h.bridge.tick()
            await h.bus.publish(QuotaWarning(1))
            assert await client.next_message() == ipc.Warn(minutes_left=1)
        assert logs == [{"event": "pipe_today_failed", "log_level": "warning"}] * 3
        assert h.gate.is_open
    finally:
        await h.bridge.stop()


async def test_nt1_a_failing_report_build_is_throttled_like_a_reply(tmp_path: Path) -> None:
    """A tray that keeps asking while the report cannot be built must not make the service retry every time."""
    calls: list[int] = []

    def broken() -> list[UsageRow]:
        calls.append(1)
        raise OSError("simulated")

    h = Harness(tmp_path, today=broken)
    await h.bridge.start()
    try:
        client = h.open_pipe()
        assert await h.event() == TrayConnected(CHILD)
        assert isinstance(await client.next_message(), ipc.StatusUpdate)
        calls.clear()  # the forced attempt on adoption is not a query
        for _ in range(10):
            client.client_send_message(ipc.QueryView(view="today"))
        client.client_send_message(ipc.InputActivity(idle_sec=0))
        assert await h.event() == UserInput(0)
        assert len(calls) == 1
    finally:
        await h.bridge.stop()


async def test_nt5_a_query_reply_counts_as_sent_so_a_stale_tray_is_corrected(h: Harness) -> None:
    """After a reply with fresh rows the feed must not believe the tray still shows the older rows."""
    client = await h.tray()
    h.rows[:] = [UsageRow("game.exe", "games", 1)]
    h.clock.advance(5)
    await h.bridge.tick()
    assert isinstance(await client.next_message(), ipc.StatusUpdate)
    assert (await client.next_message()).items[0].seconds == 1  # type: ignore[union-attr]
    h.rows[:] = []  # a new day emptied the ledger
    client.client_send_message(ipc.QueryView(view="today"))
    assert await client.next_message() == ipc.TodayReport(items=[])
    h.rows[:] = [UsageRow("game.exe", "games", 1)]  # the same program reaches one second again
    h.clock.advance(5)
    await h.bridge.tick()
    assert isinstance(await client.next_message(), ipc.StatusUpdate)
    assert (await client.next_message()).items[0].seconds == 1  # type: ignore[union-attr]


async def test_t101_gate_closes_before_transport_close_finishes(h: Harness, monkeypatch: pytest.MonkeyPatch) -> None:
    """Loss must close the NT1 gate immediately even if transport cleanup is still pending."""
    client = await h.tray()
    assert h.gate.is_open
    closing = asyncio.Event()
    allow_close = asyncio.Event()
    real_close = client.close

    async def slow_close() -> None:
        closing.set()
        await allow_close.wait()
        await real_close()

    monkeypatch.setattr(client, "close", slow_close)
    try:
        client.client_close()
        await asyncio.wait_for(closing.wait(), _GUARD_SEC)
        assert not h.gate.is_open
        assert await h.event() == TrayLost()
    finally:
        allow_close.set()


async def test_t084_a_queued_block_of_the_previous_child_is_not_shown(tmp_path: Path) -> None:
    harness = Harness(tmp_path, child_at_console=lambda: "child-an")
    await harness.bridge.start()
    try:
        client = await harness.tray()
        for child, name in (("child-minh", "minh.test"), (None, "both.test"), ("child-an", "an.test")):
            await harness.bus.publish(DomainBlocked(name, "games", "category", "Parent", child_id=child))
        await harness.bus.publish(AppBlocked("minh.exe", "games", "app_rule", "Parent", child_id="child-minh"))
        await harness.bus.publish(QuotaWarning(5))
        shown = [await client.next_message() for _ in range(3)]
        assert [m.decision.subject for m in shown[:2]] == ["both.test", "an.test"]  # type: ignore[union-attr]
        assert isinstance(shown[2], ipc.Warn)
    finally:
        await harness.bridge.stop()
