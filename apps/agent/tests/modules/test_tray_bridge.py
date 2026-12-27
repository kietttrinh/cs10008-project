"""TrayBridge on the fake pipe: who may open the NT1 gate and what crosses the pipe.

No test sleeps to order events: each one waits for the event, the message or the closed
connection it expects, and calls `tick()` itself.

Owner: SV-Client · Task: T-015
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from ogk_agent.ipc.tray_changes import ConsoleChangesSource
from ogk_agent.ipc.tray_conversation import TrayConversation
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
from ogk_agent.store.rule_changes import MAX_TRAY_LINES, RuleChangesRead, RuleChangeStore
from ogk_core.domain.clock import TrustedTime
from ogk_core.domain.policy import safe_default_policy
from ogk_core.domain.rule_diff import RuleChange, RuleChangeCode, RuleChangeView, RulesSnapshot
from ogk_core.domain.today_usage import TodayUsage, UsageRow
from ogk_core.protocol import ipc
from structlog.testing import capture_logs

from apps.agent.tests.ipc.test_tray_changes import ScriptedStore, blocked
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


async def test_nt1_rules_query_without_a_source_gets_no_event_or_reply(h: Harness) -> None:
    client = await h.tray()
    with capture_logs() as logs:
        client.client_send_message(ipc.QueryView(view="rules"))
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


# ------------------------------------------------------------------ the changes reply (T-098)

_ISSUED_AT = datetime(2026, 4, 15, 19, 30, tzinfo=UTC)
_QUERY_SEC = 5.0  # BridgeTimings.query_sec, the default the harness uses


def change_row(version: int) -> RuleChange:
    return RuleChange(
        version=version,
        ts=_ISSUED_AT.isoformat(),
        actor_display=f"Parent {version}",
        action_code=RuleChangeCode.APP_BLOCKED,
        target="game.exe",
        params={},
    )


def write_log(path: Path, versions: int) -> RuleChangeStore:
    """A valid log on disk with one row per version 1..versions."""
    store = RuleChangeStore(path)
    snapshot = RulesSnapshot.from_policy(safe_default_policy(child_id="child", now=_ISSUED_AT))
    store.commit(max(versions, 1), snapshot, tuple(change_row(version) for version in range(1, versions + 1)))
    return store


def audit_view(name: str, *, naive: bool = False) -> RuleChangeView:
    stamp = _ISSUED_AT.replace(tzinfo=None) if naive else _ISSUED_AT
    return {
        "ts": stamp.isoformat(),
        "actor_display": name,
        "action_code": RuleChangeCode.APP_BLOCKED.value,
        "target": "game.exe",
        "params": {},
    }


def parents(report: ipc.ServiceToTray) -> list[str]:
    assert isinstance(report, ipc.PolicyChanges)
    return [item.actor_display for item in report.items]


async def changes_harness(
    tmp_path: Path, store: RuleChangeStore, *, policy_active: bool = False
) -> AsyncIterator[Harness]:
    harness = Harness(tmp_path, changes=(store, lambda: policy_active))
    await harness.bridge.start()
    try:
        yield harness
    finally:
        await harness.bridge.stop()


@pytest.fixture
def finished_replies(monkeypatch: pytest.MonkeyPatch) -> asyncio.Queue[None]:
    """One entry per finished changes task (answered, dropped or refused): the barrier for "no reply"."""
    finished: asyncio.Queue[None] = asyncio.Queue()
    original = TrayConversation._reply_changes

    async def wrapper(self: TrayConversation, *args: Any) -> None:
        try:
            await original(self, *args)
        finally:
            finished.put_nowait(None)

    monkeypatch.setattr(TrayConversation, "_reply_changes", wrapper)
    return finished


async def wait_until_idle(source: ConsoleChangesSource) -> None:
    while source.busy:  # noqa: ASYNC110 - a worker thread's end is not an asyncio event, so poll
        await asyncio.sleep(0.001)


async def reply_task_finished(finished: asyncio.Queue[None]) -> None:
    await asyncio.wait_for(finished.get(), 2.0)


async def assert_nothing_queued(h: Harness, client: FakePipeConnection) -> None:
    """The next message is the one the test publishes now, so nothing was queued before it."""
    await h.bus.publish(QuotaWarning(1))
    assert await client.next_message() == ipc.Warn(minutes_left=1)


async def test_nt5_query_changes_answered_on_asking_link(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    async for h in changes_harness(tmp_path, write_log(tmp_path / "log.jsonl", 2)):
        client = await h.tray()
        other = h.open_pipe()  # connected, but not the owner of the console tray
        other.client_send_message(ipc.QueryView(view="changes"))
        await closed(other)

        def refuse_broadcast(_presence: TrayPresence, _message: ipc.ServiceToTray) -> bool:
            raise AssertionError("A query reply must go straight to the asking link")

        with monkeypatch.context() as patch:
            patch.setattr(TrayPresence, "send", refuse_broadcast)
            client.client_send_message(ipc.QueryView(view="changes"))
            assert parents(await client.next_message()) == ["Parent 2", "Parent 1"]  # newest first
        assert other.delivered.empty()


async def test_nt5_missing_log_without_policy_gives_empty_reply(tmp_path: Path) -> None:
    async for h in changes_harness(tmp_path, RuleChangeStore(tmp_path / "missing.jsonl"), policy_active=False):
        client = await h.tray()
        client.client_send_message(ipc.QueryView(view="changes"))
        assert await client.next_message() == ipc.PolicyChanges(items=[])


async def test_nt5_missing_log_with_active_policy_sends_no_reply(
    tmp_path: Path, finished_replies: asyncio.Queue[None]
) -> None:
    async for h in changes_harness(tmp_path, RuleChangeStore(tmp_path / "missing.jsonl"), policy_active=True):
        client = await h.tray()
        with capture_logs() as logs:
            client.client_send_message(ipc.QueryView(view="changes"))
            await reply_task_finished(finished_replies)
        assert logs == [{"event": "pipe_changes_unavailable", "log_level": "warning"}]
        await assert_nothing_queued(h, client)


async def test_nt5_unreadable_log_sends_no_reply(tmp_path: Path, finished_replies: asyncio.Queue[None]) -> None:
    unreadable = tmp_path / "log.jsonl"
    unreadable.mkdir()  # opening a directory as a file fails with an OSError, like a sharing violation
    async for h in changes_harness(tmp_path, RuleChangeStore(unreadable)):
        client = await h.tray()
        with capture_logs() as logs:
            client.client_send_message(ipc.QueryView(view="changes"))
            await reply_task_finished(finished_replies)
        assert logs == [
            {"event": "pipe_changes_unavailable", "log_level": "warning", "error_type": "RuleChangesUnavailable"}
        ]
        await assert_nothing_queued(h, client)
        assert not client.closed.is_set()  # the connection stays up


async def test_nt5_unusable_header_sends_no_reply(tmp_path: Path, finished_replies: asyncio.Queue[None]) -> None:
    damaged = tmp_path / "log.jsonl"
    damaged.write_bytes(b"this is not a header\n")
    async for h in changes_harness(tmp_path, RuleChangeStore(damaged)):
        client = await h.tray()
        with capture_logs() as logs:
            client.client_send_message(ipc.QueryView(view="changes"))
            await reply_task_finished(finished_replies)
        assert [log["event"] for log in logs] == ["pipe_changes_unavailable"]
        await assert_nothing_queued(h, client)


async def test_nt5_all_rows_invalid_sends_no_reply(tmp_path: Path, finished_replies: asyncio.Queue[None]) -> None:
    """Rows that the store accepts but the reply builder rejects must not become a false "no changes"."""
    store = ScriptedStore(tmp_path, RuleChangesRead((audit_view("a", naive=True), audit_view("b", naive=True)), 1))
    async for h in changes_harness(tmp_path, store):
        client = await h.tray()
        with capture_logs() as logs:
            client.client_send_message(ipc.QueryView(view="changes"))
            await reply_task_finished(finished_replies)
        assert [log["event"] for log in logs] == ["pipe_changes_unavailable"]  # not "rows skipped" as well
        await assert_nothing_queued(h, client)


async def test_nt5_changes_recover_after_transient_oserror(
    tmp_path: Path, finished_replies: asyncio.Queue[None]
) -> None:
    store = ScriptedStore(tmp_path, PermissionError("locked by a scanner"))
    async for h in changes_harness(tmp_path, store):
        client = await h.tray()
        client.client_send_message(ipc.QueryView(view="changes"))
        await reply_task_finished(finished_replies)  # the failed read is over
        assert len(store.limits) == 1
        store.outcome = RuleChangesRead((audit_view("Parent 1"),), 0)
        h.clock.advance(_QUERY_SEC)  # the next query after the interval is admitted
        client.client_send_message(ipc.QueryView(view="changes"))
        assert parents(await client.next_message()) == ["Parent 1"]


async def test_nt5_skipped_rows_are_logged_by_count_only(tmp_path: Path) -> None:
    views = (audit_view("Parent A"), audit_view("Parent B", naive=True), audit_view("Parent C"))
    async for h in changes_harness(tmp_path, ScriptedStore(tmp_path, RuleChangesRead(views, 2))):
        client = await h.tray()
        with capture_logs() as logs:
            client.client_send_message(ipc.QueryView(view="changes"))
            assert parents(await client.next_message()) == ["Parent A", "Parent C"]
        assert logs == [{"event": "pipe_changes_rows_skipped", "log_level": "warning", "count": 3}]
        assert "Parent" not in repr(logs) and "game.exe" not in repr(logs)


async def test_nt1_today_query_does_not_suppress_changes_query(tmp_path: Path) -> None:
    async for h in changes_harness(tmp_path, write_log(tmp_path / "log.jsonl", 1)):
        client = await h.tray()
        client.client_send_message(ipc.QueryView(view="today"))
        client.client_send_message(ipc.QueryView(view="changes"))
        assert isinstance(await client.next_message(), ipc.TodayReport)
        assert parents(await client.next_message()) == ["Parent 1"]


async def test_nt1_repeated_changes_query_is_rate_limited(
    tmp_path: Path, finished_replies: asyncio.Queue[None]
) -> None:
    store = ScriptedStore(tmp_path, RuleChangesRead((audit_view("Parent 1"),), 0))
    async for h in changes_harness(tmp_path, store):
        client = await h.tray()
        client.client_send_message(ipc.QueryView(view="changes"))
        assert parents(await client.next_message()) == ["Parent 1"]
        await reply_task_finished(finished_replies)
        for _ in range(3):
            client.client_send_message(ipc.QueryView(view="changes"))
        client.client_send_message(ipc.InputActivity(idle_sec=0))
        assert await h.event() == UserInput(0)
        await assert_nothing_queued(h, client)
        assert store.limits == [MAX_TRAY_LINES]  # one read only
        h.clock.advance(_QUERY_SEC)
        client.client_send_message(ipc.QueryView(view="changes"))
        assert parents(await client.next_message()) == ["Parent 1"]


async def test_nt1_failed_changes_attempt_still_counts(tmp_path: Path, finished_replies: asyncio.Queue[None]) -> None:
    store = ScriptedStore(tmp_path, PermissionError("locked"))
    async for h in changes_harness(tmp_path, store):
        client = await h.tray()
        client.client_send_message(ipc.QueryView(view="changes"))
        await reply_task_finished(finished_replies)
        for _ in range(5):
            client.client_send_message(ipc.QueryView(view="changes"))
        client.client_send_message(ipc.InputActivity(idle_sec=0))
        assert await h.event() == UserInput(0)
        assert len(store.limits) == 1  # a tray that keeps asking cannot make the service re-read in a loop


async def test_nt1_rejected_changes_query_does_not_slide_the_limit(
    tmp_path: Path, finished_replies: asyncio.Queue[None]
) -> None:
    store = ScriptedStore(tmp_path, RuleChangesRead((audit_view("Parent 1"),), 0))
    async for h in changes_harness(tmp_path, store):
        client = await h.tray()
        client.client_send_message(ipc.QueryView(view="changes"))
        await client.next_message()
        await reply_task_finished(finished_replies)
        h.clock.advance(_QUERY_SEC - 1)
        client.client_send_message(ipc.QueryView(view="changes"))  # rejected: too early
        client.client_send_message(ipc.InputActivity(idle_sec=0))
        assert await h.event() == UserInput(0)
        h.clock.advance(1)  # one full interval after the ADMITTED query
        client.client_send_message(ipc.QueryView(view="changes"))
        assert parents(await client.next_message()) == ["Parent 1"]
        assert len(store.limits) == 2


async def test_nt1_slow_changes_read_does_not_delay_input_reports(tmp_path: Path) -> None:
    store = ScriptedStore(tmp_path, RuleChangesRead((audit_view("Parent 1"),), 0))
    async for h in changes_harness(tmp_path, store):
        client = await h.tray()
        with blocked(store):
            client.client_send_message(ipc.QueryView(view="changes"))
            assert await asyncio.to_thread(store.entered.wait, 2.0)
            client.client_send_message(ipc.InputActivity(idle_sec=3))
            client.client_send_message(ipc.ForegroundApp(exe="game.exe"))
            assert await h.event() == UserInput(3)  # published while the read is still blocked
            assert await h.event() == ForegroundReported("game.exe")
        assert parents(await client.next_message()) == ["Parent 1"]


async def test_nt1_one_changes_read_in_flight_service_wide(
    tmp_path: Path, finished_replies: asyncio.Queue[None]
) -> None:
    store = ScriptedStore(tmp_path, RuleChangesRead((audit_view("Parent 1"),), 0))
    async for h in changes_harness(tmp_path, store):
        source = h.bridge._changes
        assert isinstance(source, ConsoleChangesSource)
        first = await h.tray()
        with blocked(store):
            first.client_send_message(ipc.QueryView(view="changes"))
            assert await asyncio.to_thread(store.entered.wait, 2.0)
            first.client_close()
            assert await h.event() == TrayLost()
            second = await h.tray()  # a reconnect while the old worker still runs
            second.client_send_message(ipc.QueryView(view="changes"))
            await reply_task_finished(finished_replies)  # the cancelled first task
            await reply_task_finished(finished_replies)  # the refused second one
            assert len(store.limits) == 1
            await assert_nothing_queued(h, second)
        # A refused query did not move the connection's limit: the same tray may ask again at once.
        await asyncio.to_thread(store.returned.wait, 2.0)  # the first worker has finished its read
        await wait_until_idle(source)  # and the loop has seen it finish
        second.client_send_message(ipc.QueryView(view="changes"))  # at once: the refused query did not count
        assert parents(await asyncio.wait_for(second.next_message(), 5.0)) == ["Parent 1"]
        assert len(store.limits) == 2


async def test_nt1_changes_task_cancelled_on_close_worker_outlives_it(tmp_path: Path) -> None:
    store = ScriptedStore(tmp_path, RuleChangesRead((audit_view("Parent 1"),), 0))
    h = Harness(tmp_path, changes=(store, lambda: False))
    await h.bridge.start()
    source = h.bridge._changes
    assert isinstance(source, ConsoleChangesSource)
    with blocked(store):
        client = await h.tray()
        client.client_send_message(ipc.QueryView(view="changes"))
        assert await asyncio.to_thread(store.entered.wait, 2.0)
        await asyncio.wait_for(h.bridge.stop(), 2.0)  # closing does not wait for the blocked thread
        assert [task for task in asyncio.all_tasks() if task.get_name() == "ogk-pipe-changes"] == []
        assert source.busy  # the connection and its task are gone, but the worker is still inside its read
    await asyncio.wait_for(wait_until_idle(source), 2.0)  # the flag clears only when the worker returned
    assert not source.busy


async def test_nt5_changes_reply_dropped_when_console_switches_mid_read(
    tmp_path: Path, finished_replies: asyncio.Queue[None], monkeypatch: pytest.MonkeyPatch
) -> None:
    store = ScriptedStore(tmp_path, RuleChangesRead((audit_view("Parent 1"),), 0))
    offered: list[ipc.ServiceToTray] = []
    real_offer = TrayLink.offer

    def record_offer(link: TrayLink, message: ipc.ServiceToTray) -> bool:
        if isinstance(message, ipc.PolicyChanges):
            offered.append(message)
        return real_offer(link, message)

    monkeypatch.setattr(TrayLink, "offer", record_offer)
    async for h in changes_harness(tmp_path, store):
        client = await h.tray()
        with blocked(store):
            client.client_send_message(ipc.QueryView(view="changes"))
            assert await asyncio.to_thread(store.entered.wait, 2.0)
            h.sessions.set_active(OTHER)  # the console moves to another session during the read
        await reply_task_finished(finished_replies)
        assert offered == []  # the result was discarded: nothing was even queued for that link
        assert client.delivered.empty()


async def test_nt5_no_changes_replay_after_reconnect(tmp_path: Path) -> None:
    log = tmp_path / "log.jsonl"
    async for h in changes_harness(tmp_path, write_log(log, 1)):
        first = await h.tray()
        first.client_send_message(ipc.QueryView(view="changes"))
        assert parents(await first.next_message()) == ["Parent 1"]
        first.client_close()
        assert await h.event() == TrayLost()
        write_log(log, 2)  # the log changed while the tray was away
        second = h.open_pipe()
        assert await h.event() == TrayConnected(CHILD)
        assert isinstance(await second.next_message(), ipc.StatusUpdate)
        assert isinstance(await second.next_message(), ipc.TodayReport)
        await assert_nothing_queued(h, second)  # nothing about changes until the new tray asks
        second.client_send_message(ipc.QueryView(view="changes"))
        assert parents(await second.next_message()) == ["Parent 2", "Parent 1"]  # a fresh read, not a replay


async def test_nt5_changes_query_without_a_source_gets_no_reply_and_no_error(h: Harness) -> None:
    client = await h.tray()
    with capture_logs() as logs:
        client.client_send_message(ipc.QueryView(view="changes"))
        client.client_send_message(ipc.InputActivity(idle_sec=2))
        assert await h.event() == UserInput(2)
    assert logs == []
    await assert_nothing_queued(h, client)
    assert not client.closed.is_set()
