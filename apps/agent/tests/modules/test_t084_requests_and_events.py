"""TDD tests for T-084 multi-child ChildRequestService and EventRecorder.

Owner: SV-Client · Task: T-084
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator, Mapping
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from ogk_agent.modules.base import AgentContext
from ogk_agent.modules.child_requests import ChildRequestService, RequestTimings
from ogk_agent.modules.event_recorder import EventRecorder
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.service.bus_messages import (
    ActiveProfileChanged,
    AppBlocked,
    ChildRequested,
    PolicyActivated,
    RequestAnswered,
    TrayConnected,
)
from ogk_agent.service.event_bus import EventBus
from ogk_agent.store.outbox import Outbox
from ogk_agent.store.request_store import RequestStore, StoredRequest
from ogk_core.domain.clock import TrustedTime
from ogk_core.domain.policy import Policy, safe_default_policy

DEVICE = UUID("00000000-0000-4000-8000-000000000001")
CHILD_A = "00000000-0000-4000-8000-00000000000a"
CHILD_B = "00000000-0000-4000-8000-00000000000b"
CHILD_UNBOUND = "00000000-0000-4000-8000-00000000000c"
POLICY_A = "00000000-0000-4000-8000-0000000000a1"
POLICY_B = "00000000-0000-4000-8000-0000000000b1"
TIME = datetime(2026, 12, 15, 10, 0, tzinfo=UTC)


class FakeRequestApi:
    """In-memory RequestApi that accepts every POST /requests as pending."""

    def __init__(self) -> None:
        self.sent: list[bytes] = []

    async def request(
        self,
        method: str,
        path: str,
        *,
        limit: int,
        content: bytes | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> tuple[int, bytes]:
        del method, path, limit, headers
        self.sent.append(content or b"")
        return 201, b'{"status":"pending"}'


def _stored(child_id: str, *, state: str = "sent", decision: str | None = None) -> StoredRequest:
    return StoredRequest(
        eid=str(uuid4()),
        child_id=child_id,
        kind="more_time",
        subject="",
        minutes=15,
        reason="homework",
        state=state,  # type: ignore[arg-type]
        created_at=TIME,
        decision=decision,  # type: ignore[arg-type]
        decided_at=TIME if state == "decided" else None,
    )


def _policy(child_id: str, policy_id: str) -> Policy:
    base = safe_default_policy(child_id=child_id, now=TIME)
    return replace(base, policy_id=policy_id, version=2)


@pytest.fixture
def outbox(tmp_path: Path) -> Iterator[Outbox]:
    box = Outbox(tmp_path / "outbox.db")
    try:
        yield box
    finally:
        box.close()


async def _wait_for_saved(store: RequestStore, count: int) -> None:
    """Wait until `count` requests are on disk. The service saves in the background, and a busy disk is slow."""
    for _ in range(500):  # at least 5 seconds
        if len(store.load()) == count:
            return
        await asyncio.sleep(0.01)
    pytest.fail(f"{count} saved requests expected, {len(store.load())} found")


async def test_requests_start_drops_only_unbound_children(tmp_path: Path) -> None:
    store = RequestStore(tmp_path / "requests.json")
    req_a = _stored(CHILD_A)
    req_b = _stored(CHILD_B)
    req_old = _stored(CHILD_UNBOUND)
    store.save([req_a, req_b, req_old])

    clock = FakeClock(TIME)
    trusted = TrustedTime(clock)
    trusted.sync(TIME)
    bus = EventBus()
    ctx = AgentContext(clock, trusted, tmp_path)
    svc = ChildRequestService(
        bus,
        ctx,
        store,
        child_id=None,
        bound_children=lambda: frozenset({CHILD_A, CHILD_B}),
        api=FakeRequestApi(),
        timings=RequestTimings(poll_sec=60.0),
    )
    await svc.start()
    try:
        saved = store.load()
        assert {entry.child_id for entry in saved} == {CHILD_A, CHILD_B}
    finally:
        await svc.stop()


@pytest.mark.parametrize("decision, minutes, code", [("rejected", None, "by_parent"), ("approved", 15, "")])
async def test_a_cleared_request_still_tells_the_decision_the_tray_never_heard(
    tmp_path: Path, decision: str, minutes: int | None, code: str
) -> None:
    """A parent may decide while the child is being removed: the tray hears that answer, not "expired"."""
    store = RequestStore(tmp_path / "requests.json")
    unheard = _stored(CHILD_A, state="decided", decision=decision).model_copy(
        update={"decision_minutes": minutes, "reason_code": code}
    )
    heard = _stored(CHILD_A, state="decided", decision="rejected").model_copy(update={"offered_at": TIME})
    store.save([unheard, heard])
    clock = FakeClock(TIME)
    bus, answers = EventBus(), list[RequestAnswered]()

    async def on_answer(event: RequestAnswered) -> None:
        answers.append(event)

    bus.subscribe(RequestAnswered, on_answer)
    svc = ChildRequestService(
        bus,
        AgentContext(clock, TrustedTime(clock), tmp_path),
        store,
        child_id=None,
        bound_children=lambda: frozenset({CHILD_A, CHILD_B}),
        api=FakeRequestApi(),
    )
    await svc.clear(CHILD_A, 1)
    said = [(a.request_id, a.status, a.minutes, a.reason_code, a.session_id) for a in answers]
    assert said == [(unheard.eid, decision, minutes, code, 1)]
    assert store.load() == []


async def test_a_shared_pc_grants_no_minutes_before_its_requests_are_read(tmp_path: Path) -> None:
    """With an unread file every request looks unknown, and an unknown one accepts minutes."""
    clock = FakeClock(TIME)
    svc = ChildRequestService(
        EventBus(),
        AgentContext(clock, TrustedTime(clock), tmp_path),
        RequestStore(tmp_path / "requests.json"),
        child_id=None,
        bound_children=lambda: frozenset({CHILD_A, CHILD_B}),
        api=FakeRequestApi(),
    )
    with pytest.raises(OSError, match="requests_not_loaded"):
        svc.accepts_minutes(str(uuid4()))


async def test_unmapped_session_request_refused_with_code(tmp_path: Path) -> None:
    store = RequestStore(tmp_path / "requests.json")
    clock = FakeClock(TIME)
    trusted = TrustedTime(clock)
    trusted.sync(TIME)
    bus = EventBus()
    answers: list[RequestAnswered] = []

    async def on_ans(ev: RequestAnswered) -> None:
        answers.append(ev)

    bus.subscribe(RequestAnswered, on_ans)
    ctx = AgentContext(clock, trusted, tmp_path)
    svc = ChildRequestService(
        bus,
        ctx,
        store,
        child_id=None,
        bound_children=lambda: frozenset({CHILD_A, CHILD_B}),
        api=FakeRequestApi(),
        timings=RequestTimings(poll_sec=60.0),
    )
    await svc.start()
    try:
        # Parent (unmapped) is active
        await bus.publish(ActiveProfileChanged(None, resolved=True))
        await bus.publish(ChildRequested("more_time", "", 15, "homework", session_id=1))
        await asyncio.sleep(0.05)
        assert len(answers) == 1
        assert answers[0].status == "rejected"
        assert answers[0].reason_code == "unmapped_session"
        assert store.load() == []
    finally:
        await svc.stop()


async def test_sibling_tray_never_sees_other_child_answers_and_scoped_clear(tmp_path: Path) -> None:
    store = RequestStore(tmp_path / "requests.json")
    clock = FakeClock(TIME)
    trusted = TrustedTime(clock)
    trusted.sync(TIME)
    bus = EventBus()
    answers: list[RequestAnswered] = []

    async def on_ans(ev: RequestAnswered) -> None:
        answers.append(ev)

    bus.subscribe(RequestAnswered, on_ans)
    ctx = AgentContext(clock, trusted, tmp_path)
    svc = ChildRequestService(
        bus,
        ctx,
        store,
        child_id=None,
        bound_children=lambda: frozenset({CHILD_A, CHILD_B}),
        api=FakeRequestApi(),
        timings=RequestTimings(poll_sec=60.0),
    )
    await svc.start()
    try:
        # CHILD_A files a request in session 1
        await bus.publish(ActiveProfileChanged(CHILD_A, resolved=True))
        await bus.publish(TrayConnected(session_id=1))
        await bus.publish(ChildRequested("more_time", "", 15, "homework", session_id=1))
        await _wait_for_saved(store, 1)
        eid_a = store.load()[0].eid

        # Switch to CHILD_B in session 2 -> replay must NOT show CHILD_A's request to session 2!
        answers.clear()
        await bus.publish(ActiveProfileChanged(CHILD_B, resolved=True))
        await bus.publish(TrayConnected(session_id=2))
        await asyncio.sleep(0.05)
        assert [a for a in answers if a.session_id == 2] == []

        # CHILD_B can also file a more_time request (not blocked by CHILD_A's pending request)
        await bus.publish(ChildRequested("more_time", "", 20, "homework", session_id=2))
        await _wait_for_saved(store, 2)

        # Parent decides CHILD_A's request while CHILD_B is at the console -> session 2 must NOT see it!
        answers.clear()
        await svc.decide(eid_a, "approved", minutes=15)
        await asyncio.sleep(0.05)
        assert [a for a in answers if a.session_id == 2] == []

        # Clear CHILD_A only -> CHILD_B's request stays on disk
        await svc.clear(CHILD_A)
        remaining = store.load()
        assert len(remaining) == 1
        assert remaining[0].child_id == CHILD_B
    finally:
        await svc.stop()


async def test_event_recorder_captures_active_child_at_capture_time(tmp_path: Path, outbox: Outbox) -> None:
    clock = FakeClock(TIME)
    trusted = TrustedTime(clock)
    trusted.sync(TIME)
    bus = EventBus()
    ctx = AgentContext(clock, trusted, tmp_path)
    recorder = EventRecorder(bus, ctx, outbox, device_id=DEVICE, child_id=None)
    await recorder.start()
    try:
        await bus.publish(PolicyActivated(_policy(CHILD_A, POLICY_A)))
        await bus.publish(PolicyActivated(_policy(CHILD_B, POLICY_B)))

        # Activate CHILD_A and capture an event
        await bus.publish(ActiveProfileChanged(CHILD_A, resolved=True))
        await bus.publish(AppBlocked("game.exe", "games", "app_blocked", "Parent"))

        # Switch to parent (unmapped) -> nothing recorded
        await bus.publish(ActiveProfileChanged(None, resolved=True))
        await bus.publish(AppBlocked("game.exe", "games", "app_blocked", "Parent"))

        # Switch to CHILD_B -> same exe is NOT throttled by CHILD_A and carries CHILD_B + POLICY_B
        await bus.publish(ActiveProfileChanged(CHILD_B, resolved=True))
        await bus.publish(AppBlocked("game.exe", "games", "app_blocked", "Parent"))

        events = outbox.batch(limit=10)
        assert len(events) == 2
        assert str(events[0].child_id) == CHILD_A
        assert str(events[0].policy_id) == POLICY_A
        assert str(events[1].child_id) == CHILD_B
        assert str(events[1].policy_id) == POLICY_B
    finally:
        await recorder.stop()
