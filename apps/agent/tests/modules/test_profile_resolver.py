"""F4.1 on a shared PC: the resolver says which child is at the console, or that it does not know.

Owner: SV-Client · Task: T-084
"""

from __future__ import annotations

import asyncio
import threading
from collections.abc import AsyncIterator, Callable, MutableMapping
from pathlib import Path
from typing import Any

import pytest
from ogk_agent.modules.base import AgentContext
from ogk_agent.modules.profile_resolver import MAX_LOOKUPS_IN_FLIGHT, ProfileResolver
from ogk_agent.platform.fake.session import FakeSessionInfo
from ogk_agent.platform.session_signals import NO_SESSION_ID, normalise_session_id
from ogk_agent.platform.system_clock import SystemClock
from ogk_agent.service.bus_messages import ActiveProfileChanged, PowerEvent, SessionChanged
from ogk_agent.service.event_bus import EventBus
from ogk_core.domain.clock import TrustedTime
from structlog.testing import capture_logs

SID_AN = "S-1-5-21-111-222-333-1001"
SID_MINH = "S-1-5-21-111-222-333-1002"
SID_PARENT = "S-1-5-21-111-222-333-500"
AN = "11111111-1111-4111-8111-111111111111"
MINH = "22222222-2222-4222-8222-222222222222"

# Longer than one step of the Windows loop clock (15.6 ms): a shorter timer fires in the same loop turn, and
# `wait_idle` would then never find the resolver idle between two tries.
RETRY = 0.04

IS_AN = ActiveProfileChanged(AN, resolved=True)
IS_MINH = ActiveProfileChanged(MINH, resolved=True)
IS_PARENT = ActiveProfileChanged(None, resolved=True)
UNKNOWN = ActiveProfileChanged(None, resolved=False)


class FakeProfiles:
    def __init__(self) -> None:
        self.children = {SID_AN: AN, SID_MINH: MINH}
        self.error: Exception | None = None

    def child_of(self, sid: str) -> str | None:
        if self.error is not None:
            raise self.error
        return self.children.get(sid)


class Sessions(FakeSessionInfo):
    """Adds what a test needs to see: counted lookups, a failure, and a lookup held open."""

    def __init__(self) -> None:
        super().__init__(active=1)
        self.set_sid(SID_AN)
        self.lookups = 0
        self.error: Exception | None = None
        self.hold_next: threading.Event | None = None
        self.held = threading.Event()

    def active_console_sid(self) -> str | None:
        self.lookups += 1
        sid = super().active_console_sid()
        gate, self.hold_next = self.hold_next, None
        if gate is not None:
            self.held.set()
            gate.wait(5)
        if self.error is not None:
            raise self.error
        return sid


class Rig:
    def __init__(self, path: Path, delays: tuple[float, ...] = (30.0,), timeout: float = 5.0) -> None:
        clock = SystemClock()
        self.bus, self.sessions, self.profiles = EventBus(), Sessions(), FakeProfiles()
        self.seen: list[ActiveProfileChanged] = []
        self.bus.subscribe(ActiveProfileChanged, self._record)
        ctx = AgentContext(clock=clock, trusted_time=TrustedTime(clock), data_dir=path)
        self.resolver = ProfileResolver(
            self.bus,
            ctx,
            sessions=self.sessions,
            profiles=self.profiles,
            retry_delays=delays,
            lookup_timeout=timeout,
        )

    async def _record(self, event: ActiveProfileChanged) -> None:
        self.seen.append(event)

    async def session(self, kind: str) -> None:
        await self.bus.publish(SessionChanged(kind=kind, session_id=1))  # type: ignore[arg-type]
        await self.settle()

    async def settle(self) -> None:
        await self.resolver.wait_idle()

    async def switch(self, sid: str | None) -> None:
        self.sessions.set_sid(sid)
        await self.session("console_connect")


async def until(condition: Callable[[], bool]) -> None:
    async with asyncio.timeout(3):
        while not condition():  # noqa: ASYNC110 - the condition is set by a worker thread
            await asyncio.sleep(0.002)


@pytest.fixture
async def rig(tmp_path: Path) -> AsyncIterator[Rig]:
    built = Rig(tmp_path)
    yield built
    await built.resolver.stop()


async def started(rig: Rig) -> Rig:
    await rig.resolver.start()
    await rig.settle()
    return rig


async def test_an_parent_an(rig: Rig) -> None:
    await started(rig)
    await rig.switch(SID_PARENT)
    assert rig.resolver.active_child is None and rig.resolver.resolved
    await rig.switch(SID_AN)
    assert rig.seen == [IS_AN, IS_PARENT, IS_AN]
    assert rig.resolver.active_child == AN


async def test_an_to_minh(rig: Rig) -> None:
    await started(rig)
    await rig.switch(SID_MINH)
    assert rig.seen == [IS_AN, IS_MINH]


async def test_publishes_only_when_the_outcome_changes(rig: Rig) -> None:
    await started(rig)
    for kind in ("logon", "unlock", "console_connect"):
        await rig.session(kind)
    assert rig.seen == [IS_AN]


async def test_no_console_session_is_unresolved_not_parent(rig: Rig) -> None:
    rig.sessions.set_active(normalise_session_id(NO_SESSION_ID))
    await started(rig)
    assert rig.seen == [UNKNOWN]
    assert not rig.resolver.resolved
    assert (await rig.resolver.health()).code == "profile_unresolved"


async def test_a_failed_token_lookup_is_retried_until_it_works(tmp_path: Path) -> None:
    rig = Rig(tmp_path, delays=(RETRY, RETRY))
    rig.sessions.set_sid(None)
    await started(rig)
    await until(lambda: rig.sessions.lookups >= 4)  # the last delay repeats
    assert rig.seen == [UNKNOWN]
    rig.sessions.set_sid(SID_AN)
    await until(lambda: rig.seen == [UNKNOWN, IS_AN])
    done = rig.sessions.lookups
    await asyncio.sleep(4 * RETRY)
    assert rig.sessions.lookups == done  # no polling once resolved
    await rig.resolver.stop()


@pytest.mark.parametrize("error", [ValueError(f"bad map near {SID_AN}"), OSError("unreadable")])
async def test_a_damaged_map_is_unresolved_never_parent(rig: Rig, error: Exception) -> None:
    rig.profiles.error = error
    await started(rig)
    assert rig.seen == [UNKNOWN]
    assert (await rig.resolver.health()).code == "profile_map_unavailable"


async def test_lock_keeps_the_binding_and_unlock_checks_again(rig: Rig) -> None:
    await started(rig)
    rig.sessions.set_sid(None)  # a token lookup would fail while locked
    before = rig.sessions.lookups
    await rig.session("lock")
    assert (rig.seen, rig.sessions.lookups, rig.resolver.active_child) == ([IS_AN], before, AN)
    rig.sessions.set_sid(SID_MINH)
    await rig.session("unlock")
    assert rig.seen == [IS_AN, IS_MINH]


@pytest.mark.parametrize("kind", ["logon", "logoff", "console_connect", "console_disconnect", "unlock"])
async def test_every_other_session_event_resolves_again(rig: Rig, kind: str) -> None:
    await started(rig)
    rig.sessions.set_sid(SID_MINH)
    await rig.session(kind)
    assert rig.seen == [IS_AN, IS_MINH]


async def test_resume_resolves_again_and_suspend_does_not(rig: Rig) -> None:
    await started(rig)
    rig.sessions.set_sid(SID_MINH)
    await rig.bus.publish(PowerEvent(kind="suspend"))
    await rig.settle()
    assert rig.seen == [IS_AN]
    await rig.bus.publish(PowerEvent(kind="resume"))
    await rig.settle()
    assert rig.seen == [IS_AN, IS_MINH]


async def test_refresh_after_a_profile_was_added_or_removed(rig: Rig) -> None:
    await started(rig)
    del rig.profiles.children[SID_AN]
    rig.resolver.refresh()
    await rig.settle()
    rig.profiles.children[SID_AN] = MINH
    rig.resolver.refresh()
    await rig.settle()
    assert rig.seen == [IS_AN, IS_PARENT, IS_MINH]


async def test_a_slow_old_answer_never_overwrites_a_newer_one(rig: Rig) -> None:
    release = threading.Event()
    rig.sessions.hold_next = release
    await rig.resolver.start()
    await until(rig.sessions.held.is_set)  # the first lookup holds An's answer
    rig.sessions.set_sid(SID_MINH)
    await rig.bus.publish(SessionChanged(kind="console_connect", session_id=2))
    await until(lambda: rig.seen == [IS_MINH])
    release.set()
    await rig.settle()
    assert rig.seen == [IS_MINH] and rig.resolver.active_child == MINH


async def test_a_change_during_a_slow_consumer_reaches_everyone_in_order(rig: Rig) -> None:
    release, late = asyncio.Event(), []

    async def slow(_event: ActiveProfileChanged) -> None:
        await release.wait()

    async def after(event: ActiveProfileChanged) -> None:
        late.append(event)

    rig.bus.subscribe(ActiveProfileChanged, slow)
    rig.bus.subscribe(ActiveProfileChanged, after)
    await rig.resolver.start()
    await until(lambda: rig.seen == [IS_AN])
    rig.sessions.set_sid(SID_MINH)
    await rig.bus.publish(SessionChanged(kind="console_connect", session_id=2))
    await asyncio.sleep(0.05)
    release.set()
    await rig.settle()
    assert late == [IS_AN, IS_MINH] == rig.seen


async def test_a_consumer_may_call_refresh_from_its_handler(rig: Rig) -> None:
    async def again(_event: ActiveProfileChanged) -> None:
        rig.resolver.refresh()

    rig.bus.subscribe(ActiveProfileChanged, again)
    await started(rig)
    assert rig.seen == [IS_AN]


async def test_stop_silences_and_start_publishes_once_again(rig: Rig) -> None:
    await started(rig)
    await rig.resolver.stop()
    await rig.resolver.stop()
    assert not rig.resolver.resolved
    await rig.switch(SID_MINH)
    assert rig.seen == [IS_AN]
    await started(rig)
    await rig.session("unlock")
    assert rig.seen == [IS_AN, IS_MINH]


async def test_stop_cancels_the_retry(tmp_path: Path) -> None:
    rig = Rig(tmp_path, delays=(RETRY,))
    rig.sessions.set_sid(None)
    await started(rig)
    await rig.resolver.stop()
    done = rig.sessions.lookups
    await asyncio.sleep(4 * RETRY)
    assert rig.sessions.lookups == done


async def test_a_second_user_session_is_reported_on_a_change(rig: Rig) -> None:
    rig.sessions.set_session_count(2)
    with capture_logs() as logs:
        await started(rig)
        await rig.session("unlock")
    assert [line["event"] for line in logs].count("concurrent_user_sessions_detected") == 1


async def test_a_second_user_session_is_reported_when_the_answer_is_unknown(rig: Rig) -> None:
    rig.sessions.set_session_count(2)
    rig.sessions.set_sid(None)
    with capture_logs() as logs:
        await started(rig)
    assert [line["event"] for line in logs].count("concurrent_user_sessions_detected") == 1


async def test_a_failing_session_count_does_not_lose_the_child(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    def broken() -> int:
        raise RuntimeError("no list")

    monkeypatch.setattr(rig.sessions, "user_session_count", broken)
    await started(rig)
    assert rig.seen == [IS_AN]


def warnings_in(logs: list[MutableMapping[str, Any]]) -> int:
    return [line["event"] for line in logs].count("concurrent_user_sessions_detected")


async def test_a_second_session_is_reported_although_the_child_stays(rig: Rig) -> None:
    rig.sessions.set_session_count(1)
    with capture_logs() as logs:
        await started(rig)
        for count, expected in ((2, 1), (3, 1), (0, 1), (2, 1), (1, 1), (2, 2)):
            rig.sessions.set_session_count(count)
            await rig.session("logon")
            assert warnings_in(logs) == expected, count
    assert rig.seen == [IS_AN]


async def test_a_stalled_session_count_blocks_neither_the_answer_nor_the_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig, release, calls = Rig(tmp_path, delays=(RETRY,)), threading.Event(), []

    def stalled() -> int:
        calls.append(1)
        release.wait(5)
        return 2

    monkeypatch.setattr(rig.sessions, "user_session_count", stalled)
    try:
        rig.sessions.set_sid(None)
        await rig.resolver.start()
        await until(lambda: rig.sessions.lookups >= 4)  # retries go on
        rig.sessions.set_sid(SID_MINH)
        await until(lambda: rig.seen == [UNKNOWN, IS_MINH])
        assert len(calls) == 1  # one stuck thread, not one per lookup
    finally:
        release.set()
        await rig.resolver.stop()


async def test_a_lookup_that_does_not_answer_is_unresolved_and_retried(tmp_path: Path) -> None:
    rig = Rig(tmp_path, delays=(RETRY,), timeout=0.05)
    await started(rig)
    release = threading.Event()
    try:
        rig.sessions.hold_next = release
        rig.sessions.set_sid(SID_MINH)
        await rig.bus.publish(SessionChanged(kind="console_connect", session_id=2))
        await until(lambda: rig.seen == [IS_AN, UNKNOWN, IS_MINH])
        rig.sessions.set_sid(SID_PARENT)  # the stuck call still holds Minh's account
        await rig.session("unlock")
        release.set()
        await asyncio.sleep(0.05)
        assert rig.seen == [IS_AN, UNKNOWN, IS_MINH, IS_PARENT]
    finally:
        release.set()
        await rig.resolver.stop()


async def test_hung_lookups_do_not_pile_up(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rig, release, calls = Rig(tmp_path, delays=(RETRY,), timeout=RETRY), threading.Event(), []

    def hung() -> str:
        calls.append(1)
        release.wait(5)
        return SID_AN

    healthy = rig.sessions.active_console_sid
    monkeypatch.setattr(rig.sessions, "active_console_sid", hung)
    try:
        await rig.resolver.start()
        await until(lambda: len(calls) == MAX_LOOKUPS_IN_FLIGHT)
        for _ in range(10):
            rig.resolver.refresh()
        await asyncio.sleep(4 * RETRY)  # room for the lookups that must not start
        assert len(calls) == MAX_LOOKUPS_IN_FLIGHT
        assert rig.seen == [UNKNOWN]
        monkeypatch.setattr(rig.sessions, "active_console_sid", healthy)
        release.set()
        await until(lambda: rig.seen == [UNKNOWN, IS_AN])
    finally:
        release.set()
        await rig.resolver.stop()


async def test_a_burst_of_events_waits_for_a_free_worker(rig: Rig) -> None:
    await started(rig)
    release = threading.Event()
    rig.sessions.set_sid(SID_MINH)
    with capture_logs():
        for _ in range(MAX_LOOKUPS_IN_FLIGHT * 3):
            rig.sessions.hold_next = release
            rig.resolver.refresh()
            await asyncio.sleep(0.005)
        release.set()
        await rig.settle()
    assert rig.seen == [IS_AN, IS_MINH]  # no flash of "unknown"


@pytest.mark.parametrize("delays", [(), (0.0,), (1.0, -1.0)])
def test_retry_delays_are_checked_at_construction(tmp_path: Path, delays: tuple[float, ...]) -> None:
    with pytest.raises(ValueError, match="retry_delays"):
        Rig(tmp_path, delays=delays)


def test_the_lookup_timeout_is_checked_at_construction(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="lookup_timeout"):
        Rig(tmp_path, timeout=0)


def failures_in(logs: list[MutableMapping[str, Any]]) -> list[tuple[str, str]]:
    return [(line["code"], line["error_type"]) for line in logs if line["event"] == "profile_lookup_failed"]


@pytest.mark.parametrize("sid", ["", 0, b"S-1-5-18"])
async def test_an_unusable_sid_is_unresolved_never_parent(rig: Rig, sid: object) -> None:
    rig.sessions.set_sid(sid)  # type: ignore[arg-type]
    await started(rig)
    assert rig.seen == [UNKNOWN]


async def test_a_failure_is_logged_once_per_change_from_the_first_lookup(rig: Rig) -> None:
    failed = ("profile_unresolved", "RuntimeError")
    rig.sessions.error = RuntimeError("no")
    with capture_logs() as logs:
        await started(rig)
        await rig.session("unlock")  # the same failure again
        assert failures_in(logs) == [failed]
        rig.sessions.error = OSError("other")
        await rig.session("unlock")
        assert failures_in(logs) == [failed, ("profile_unresolved", "OSError")]
        rig.sessions.error = None
        await rig.session("unlock")  # success resets
        rig.sessions.error = OSError("other")
        await rig.session("unlock")
    assert failures_in(logs) == [failed, ("profile_unresolved", "OSError"), ("profile_unresolved", "OSError")]


async def test_no_account_identifier_leaves_the_pc(rig: Rig) -> None:
    with capture_logs() as logs:
        rig.sessions.set_session_count(2)
        await started(rig)
        await rig.switch(SID_PARENT)
        rig.profiles.error = ValueError(f"damaged near {SID_MINH}")
        await rig.switch(SID_MINH)
        rig.sessions.error = RuntimeError(f"token of {SID_AN}")
        await rig.switch(SID_AN)
        health = await rig.resolver.health()
    everything = repr((logs, rig.seen, health, rig.resolver, vars(rig.resolver)))
    assert logs and rig.seen
    assert "S-1-" not in everything
