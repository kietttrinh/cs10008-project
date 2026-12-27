"""Check the in-memory feed of server notices for the child (NT5).

The tests talk to the module in two ways. A real `SyncApi` over `httpx.MockTransport` proves that the
real exceptions (`HTTPStatusError`, `InvalidResponse`, `Unauthorized`) are classified correctly. A small
`FakeApi` that waits on an `asyncio.Event` makes the "one request in flight" cases deterministic.

Owner: SV-Client · Task: T-108
"""

from __future__ import annotations

import ast
import asyncio
import json
from collections import deque
from collections.abc import AsyncIterator, Callable, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import ogk_agent.modules.server_notices as feed_module
import pytest
from ogk_agent.modules.base import AgentContext
from ogk_agent.modules.server_notices import NoticesApi, ServerNotices
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.platform.fake.secrets import FakeSecretStore
from ogk_agent.service.bus_messages import PolicyActivated, ServerContact, StatusChanged
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.sync_api import InvalidResponse, SyncApi
from ogk_agent.service.sync_tls import PinMismatch
from ogk_agent.store.tokens import RefreshUncertain, TokenStore, Unauthorized
from ogk_core.domain.clock import TrustedTime
from ogk_core.domain.policy import safe_default_policy
from structlog.testing import capture_logs

CHILD = "11111111-1111-4111-8111-111111111111"
OTHER = "22222222-2222-4222-8222-222222222222"
START = datetime(2026, 10, 27, 9, 0, tzinfo=UTC)
TAMPER = "device.clock_tamper_detected"
QUOTA = "device.event_quota_exceeded"
UNBOUND = "device.profile_unbound"
HOUR = timedelta(hours=1)


def page(*entries: tuple[str, datetime]) -> bytes:
    """A server answer holding the given (code, time) pairs."""
    return json.dumps({"entries": [{"ts": ts.isoformat(), "action_code": code} for code, ts in entries]}).encode()


ONE = page((TAMPER, START - HOUR))
TWO = page((UNBOUND, START - 2 * HOUR), (QUOTA, START - 3 * HOUR))
EMPTY = page()


async def settle(rounds: int = 12) -> None:
    """Let every ready task run. `FakeClock.advance` does not drive asyncio by itself."""
    for _ in range(rounds):
        await asyncio.sleep(0)


def httpx_status(code: int) -> httpx.HTTPStatusError:
    """The error the real `SyncApi` raises for a 4xx or 5xx answer."""
    request = httpx.Request("GET", "https://server.example.test/api/v1/notices")
    return httpx.HTTPStatusError("status", request=request, response=httpx.Response(code, request=request))


class FakeApi:
    """A stand-in for `SyncApi.request` that records calls and can hold the answer back."""

    def __init__(self, *script: tuple[int, bytes] | BaseException) -> None:
        self.script: deque[tuple[int, bytes] | BaseException] = deque(script or [(200, EMPTY)])
        self.calls: list[tuple[str, str, int]] = []
        self.gate: asyncio.Event | None = None

    async def request(
        self,
        method: str,
        path: str,
        *,
        limit: int,
        content: bytes | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> tuple[int, bytes]:
        self.calls.append((method, path, limit))
        if self.gate is not None:
            await self.gate.wait()
        item = self.script.popleft() if len(self.script) > 1 else self.script[0]
        if isinstance(item, BaseException):
            raise item
        return item


class Rig:
    """One module on a fake clock, with every random number and sleep recorded."""

    def __init__(self, api: NoticesApi, tmp_path: Path) -> None:
        self.clock = FakeClock(START)
        self.bus = EventBus()
        self.ctx = AgentContext(self.clock, TrustedTime(self.clock), tmp_path)
        self.ranges: list[tuple[float, float]] = []
        self.sleeps: list[float] = []
        self.block_sleep = False
        self.sleep_gate: asyncio.Event | None = None
        self.module = ServerNotices(self.bus, self.ctx, api=api, uniform=self._uniform, sleep=self._sleep)

    def _uniform(self, low: float, high: float) -> float:
        # Always the top of the range: a jitter of 0 would make every cooldown vanish and prove nothing.
        self.ranges.append((low, high))
        return high

    async def _sleep(self, delay: float) -> None:
        self.sleeps.append(delay)
        if self.sleep_gate is not None:
            await self.sleep_gate.wait()
        if self.block_sleep:
            await asyncio.Event().wait()

    async def bind(self, child: str = CHILD) -> None:
        await self.bus.publish(PolicyActivated(safe_default_policy(child_id=child, now=START)))

    async def refresh(self) -> bool:
        """Ask for a fetch whatever the snapshot's age."""
        return await self.module.refresh_if_stale(max_age_sec=0)


class Server:
    """A fake HTTP server behind a real `SyncApi`; tests swap `respond` between calls."""

    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []
        self.respond: Callable[[httpx.Request], httpx.Response] = answer(200, ONE)

    def handle(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/token/refresh":
            return httpx.Response(
                200,
                json={
                    "access_token": "access.claims.signature",
                    "refresh_token": "next".ljust(43, "x"),
                    "access_expires_in": 60,
                    "refresh_expires_in": 600,
                },
            )
        self.requests.append(request)
        return self.respond(request)


@pytest.fixture
async def server() -> AsyncIterator[tuple[Server, SyncApi]]:
    fake = Server()
    client = httpx.AsyncClient(
        base_url="https://server.example.test/api/v1/",
        transport=httpx.MockTransport(fake.handle),
        headers={"X-OGK-Agent": "1.0"},
    )
    secrets = FakeSecretStore()
    secrets.save("refresh_token", b"initial")
    try:
        yield fake, SyncApi(client, TokenStore(secrets))
    finally:
        await client.aclose()


def answer(
    status: int, content: bytes = b"", headers: Mapping[str, str] | None = None
) -> Callable[[httpx.Request], httpx.Response]:
    """A handler that builds a fresh response each time (a response can only be read once)."""
    return lambda request: httpx.Response(status, content=content, headers=headers)


def raising(error: Exception) -> Callable[[httpx.Request], httpx.Response]:
    def respond(request: httpx.Request) -> httpx.Response:
        raise error

    return respond


# ---------------------------------------------------------------- 1. no child, no request


async def test_nt5_notice_feed_waits_for_a_policy(tmp_path: Path) -> None:
    api = FakeApi()
    rig = Rig(api, tmp_path)
    assert await rig.refresh() is False
    assert api.calls == []
    assert rig.module.state == "unavailable"
    await rig.bind("")  # the built-in policy of a PC without a child has an empty child id
    assert await rig.refresh() is False
    assert api.calls == []
    assert rig.module.state == "unavailable"


# ---------------------------------------------------------------- 2. when the feed fetches


async def test_nt5_notice_feed_fetches_after_first_contact(tmp_path: Path) -> None:
    api = FakeApi((200, ONE))
    rig = Rig(api, tmp_path)
    await rig.module.start()
    await rig.bind()
    await rig.bus.publish(ServerContact(START))
    assert api.calls == []  # the heartbeat path only schedules a task, it never fetches inline
    await settle()
    assert (0, 60) in rig.ranges
    assert rig.sleeps == [60]
    assert len(api.calls) == 1
    assert rig.module.state == "ok"
    await rig.bus.publish(ServerContact(START))  # later contacts do nothing
    await settle()
    assert rig.sleeps == [60]
    assert len(api.calls) == 1
    await rig.module.stop()


async def test_nt5_notice_feed_no_idle_polling(tmp_path: Path) -> None:
    api = FakeApi((200, ONE))
    rig = Rig(api, tmp_path)
    await rig.module.start()
    await rig.bind()
    await rig.bus.publish(ServerContact(START))
    await settle()
    assert len(api.calls) == 1
    for _ in range(8):  # eight hours with no event and no query
        rig.clock.advance(3600)
        await settle()
    assert len(api.calls) == 1
    current = asyncio.current_task()
    assert [task for task in asyncio.all_tasks() if task is not current and not task.done()] == []
    await rig.module.stop()


async def test_nt5_notice_feed_refreshes_on_demand_only_when_stale(tmp_path: Path) -> None:
    api = FakeApi((200, ONE), (200, TWO))
    rig = Rig(api, tmp_path)
    await rig.bind()
    assert await rig.module.refresh_if_stale() is True
    rig.clock.advance(299)
    assert await rig.module.refresh_if_stale() is False  # still fresh
    assert len(api.calls) == 1
    rig.clock.advance(2)
    assert await rig.module.refresh_if_stale() is True  # older than 300 s on the monotonic clock
    assert len(api.calls) == 2
    assert [notice.action_code for notice in rig.module.snapshot()] == [UNBOUND, QUOTA]


async def test_nt5_notice_unauthorized_does_not_retry_on_every_tab_open(tmp_path: Path) -> None:
    api = FakeApi(Unauthorized("sync_unauthorized"))
    rig = Rig(api, tmp_path)
    await rig.bind()
    for _ in range(5):  # five tab opens in a row
        assert await rig.refresh() is False
    assert len(api.calls) == 1
    rig.clock.advance(31)  # past the first backoff (30 s)
    await rig.refresh()
    assert len(api.calls) == 2


async def test_nt5_notice_first_fetch_waits_for_the_child(tmp_path: Path) -> None:
    # On a new PC the heartbeat reports contact BEFORE the first policy (and its child) arrives.
    api = FakeApi((200, ONE))
    rig = Rig(api, tmp_path)
    await rig.module.start()
    await rig.bus.publish(ServerContact(START))
    await settle()
    assert api.calls == []  # no child yet: nothing to ask, nothing lost
    await rig.bind()
    await settle()
    assert len(api.calls) == 1
    assert rig.module.state == "ok"
    await rig.bind()  # the same policy again does not start another first fetch
    await settle()
    assert len(api.calls) == 1
    await rig.module.stop()


async def test_nt5_notice_first_fetch_is_kept_when_the_child_vanishes_during_the_delay(tmp_path: Path) -> None:
    api = FakeApi((200, ONE))
    rig = Rig(api, tmp_path)
    rig.sleep_gate = asyncio.Event()
    await rig.module.start()
    await rig.bind()
    await rig.bus.publish(ServerContact(START))
    await settle()  # the delayed task is now waiting
    await rig.bind("")  # the PC falls back to the built-in policy: no child
    rig.sleep_gate.set()
    await settle()
    assert api.calls == []  # nothing to ask, and the trigger was not used up
    await rig.bind()
    await settle()
    assert len(api.calls) == 1
    await rig.module.stop()


async def test_nt5_notice_404_hold_follows_the_child_not_the_generation(tmp_path: Path) -> None:
    api = FakeApi(httpx_status(404), (200, ONE))
    rig = Rig(api, tmp_path)
    await rig.bind()
    await rig.refresh()
    assert len(api.calls) == 1
    rig.module.bump_generation()  # a console switch lands on the same child again
    assert await rig.refresh() is False
    assert len(api.calls) == 1  # the one-hour hold is a fact about this child, so it stays
    await rig.bind(OTHER)  # another child is not held
    await rig.refresh()
    assert len(api.calls) == 2
    await rig.bind()  # back to the held child: still held, nothing asked
    await rig.refresh()
    assert len(api.calls) == 2


async def test_nt5_notice_answer_after_stop_is_not_applied(tmp_path: Path) -> None:
    class StubbornApi:
        """A transport that swallows the cancellation and still answers."""

        def __init__(self) -> None:
            self.started = asyncio.Event()
            self.release = asyncio.Event()

        async def request(self, method: str, path: str, *, limit: int, **_: object) -> tuple[int, bytes]:
            self.started.set()
            while not self.release.is_set():
                try:
                    await self.release.wait()
                except asyncio.CancelledError:
                    continue
            return 200, ONE

    api = StubbornApi()
    rig = Rig(api, tmp_path)
    await rig.module.start()
    await rig.bind()
    caller = asyncio.create_task(rig.refresh())
    await api.started.wait()
    stopper = asyncio.create_task(rig.module.stop())
    await settle()
    api.release.set()
    await asyncio.gather(stopper, caller)
    assert rig.module.state == "unavailable"
    assert rig.module.snapshot() == ()


async def test_nt5_notice_first_contact_is_rearmed_after_restart(tmp_path: Path) -> None:
    api = FakeApi((200, ONE))
    rig = Rig(api, tmp_path)
    await rig.module.start()
    await rig.bind()
    rig.block_sleep = True
    await rig.bus.publish(ServerContact(START))
    await settle()
    await rig.module.stop()  # cancels the delayed fetch before it ran
    assert api.calls == []
    rig.block_sleep = False
    await rig.module.start()
    await rig.bus.publish(ServerContact(START))
    await settle()
    assert len(api.calls) == 1
    await rig.module.stop()


# ---------------------------------------------------------------- 3. the child comes from the policy only


async def test_nt5_notice_request_uses_policy_child_only(tmp_path: Path) -> None:
    api = FakeApi((200, ONE))
    rig = Rig(api, tmp_path)
    await rig.bind(CHILD)
    await rig.refresh()
    assert api.calls == [("GET", f"/notices?child_id={CHILD}&limit=50", 64 * 1024)]
    await rig.bind(OTHER)
    await rig.refresh()
    assert api.calls[-1] == ("GET", f"/notices?child_id={OTHER}&limit=50", 64 * 1024)


async def test_nt5_notice_child_id_is_url_encoded(tmp_path: Path) -> None:
    api = FakeApi((200, ONE))
    rig = Rig(api, tmp_path)
    await rig.bind("a&limit=1 b")
    await rig.refresh()
    assert api.calls[0][1] == "/notices?child_id=a%26limit%3D1+b&limit=50"


async def test_nt5_notice_snapshot_dropped_when_child_changes(tmp_path: Path) -> None:
    api = FakeApi((200, ONE))
    rig = Rig(api, tmp_path)
    await rig.bind(CHILD)
    await rig.refresh()
    assert rig.module.state == "ok"
    assert len(rig.module.snapshot()) == 1
    generation = rig.module.generation
    await rig.bind(CHILD)  # a newer policy version of the same child changes nothing
    assert rig.module.generation == generation
    assert len(rig.module.snapshot()) == 1
    await rig.bind(OTHER)
    assert rig.module.generation == generation + 1
    assert rig.module.snapshot() == ()
    assert rig.module.state == "unavailable"
    await rig.refresh()
    assert rig.module.state == "ok"
    await rig.bind("")  # the child left this PC: also a new binding
    assert rig.module.generation == generation + 2
    assert rig.module.snapshot() == ()
    assert rig.module.state == "unavailable"


async def test_nt5_notice_bump_generation_drops_snapshot(tmp_path: Path) -> None:
    rig = Rig(FakeApi((200, ONE)), tmp_path)
    await rig.bind()
    await rig.refresh()
    generation = rig.module.generation
    rig.module.bump_generation()
    assert rig.module.generation == generation + 1
    assert rig.module.snapshot() == ()
    assert rig.module.state == "unavailable"


# ---------------------------------------------------------------- 4. one request in flight


async def test_nt5_notice_concurrent_queries_share_one_request(tmp_path: Path) -> None:
    api = FakeApi((200, ONE))
    api.gate = asyncio.Event()
    rig = Rig(api, tmp_path)
    await rig.bind()
    callers = [asyncio.create_task(rig.module.refresh_if_stale()) for _ in range(10)]
    await settle()
    assert len(api.calls) == 1
    api.gate.set()
    assert await asyncio.gather(*callers) == [True] * 10
    assert len(api.calls) == 1


async def test_nt5_notice_cancelled_caller_does_not_cancel_the_shared_request(tmp_path: Path) -> None:
    api = FakeApi((200, ONE))
    api.gate = asyncio.Event()
    rig = Rig(api, tmp_path)
    await rig.bind()
    callers = [asyncio.create_task(rig.module.refresh_if_stale()) for _ in range(10)]
    await settle()
    callers[3].cancel()
    api.gate.set()
    results = await asyncio.gather(*callers, return_exceptions=True)
    assert isinstance(results[3], asyncio.CancelledError)
    assert [result for index, result in enumerate(results) if index != 3] == [True] * 9
    assert len(api.calls) == 1
    assert rig.module.state == "ok"


# ---------------------------------------------------------------- 5. generation


async def test_nt5_notice_inflight_result_discarded_after_rebind(tmp_path: Path) -> None:
    api = FakeApi((200, ONE), (200, TWO))
    api.gate = asyncio.Event()
    rig = Rig(api, tmp_path)
    await rig.bind(CHILD)
    old = asyncio.create_task(rig.module.refresh_if_stale())
    await settle()
    assert len(api.calls) == 1
    await rig.bind(OTHER)  # the answer for CHILD is still on its way
    new = asyncio.create_task(rig.module.refresh_if_stale())  # waits for the old request, never joins it
    await settle()
    api.gate.set()
    assert await old is False  # discarded: nothing changed for the new binding
    assert await new is True
    assert len(api.calls) == 2
    assert api.calls[1][1] == f"/notices?child_id={OTHER}&limit=50"
    assert [notice.action_code for notice in rig.module.snapshot()] == [UNBOUND, QUOTA]


async def test_nt5_notice_discarded_result_leaves_state_and_cooldown_alone(tmp_path: Path) -> None:
    api = FakeApi(httpx.ReadTimeout("slow"))
    api.gate = asyncio.Event()
    rig = Rig(api, tmp_path)
    await rig.bind(CHILD)
    old = asyncio.create_task(rig.module.refresh_if_stale())
    await settle()
    await rig.bind(OTHER)
    api.gate.set()
    assert await old is False
    assert rig.ranges == []  # the old failure started no backoff for the new binding
    assert rig.module.state == "unavailable"
    api.script = deque([(200, ONE)])
    assert await rig.refresh() is True  # the new child may fetch at once


# ---------------------------------------------------------------- 6. status matrix


async def test_nt5_notice_feed_status_matrix_200_replaces_the_snapshot(
    tmp_path: Path, server: tuple[Server, SyncApi]
) -> None:
    fake, api = server
    rig = Rig(api, tmp_path)
    await rig.bind()
    assert await rig.refresh() is True
    assert rig.module.state == "ok"
    assert [notice.action_code for notice in rig.module.snapshot()] == [TAMPER]
    assert fake.requests[0].method == "GET"
    assert fake.requests[0].url.path == "/api/v1/notices"
    assert dict(fake.requests[0].url.params) == {"child_id": CHILD, "limit": "50"}
    fake.respond = answer(200, TWO)
    assert await rig.refresh() is True
    assert [notice.action_code for notice in rig.module.snapshot()] == [UNBOUND, QUOTA]
    assert await rig.refresh() is False  # the same page again changes nothing


async def test_nt5_notice_feed_status_matrix_empty_page_is_ok(tmp_path: Path, server: tuple[Server, SyncApi]) -> None:
    fake, api = server
    fake.respond = answer(200, EMPTY)
    rig = Rig(api, tmp_path)
    await rig.bind()
    assert await rig.refresh() is True  # "unavailable" became "ok", even if the list is empty
    assert rig.module.state == "ok"
    assert rig.module.snapshot() == ()


async def test_nt5_notice_feed_status_matrix_404_drops_the_snapshot_for_an_hour(
    tmp_path: Path, server: tuple[Server, SyncApi]
) -> None:
    fake, api = server
    rig = Rig(api, tmp_path)
    await rig.bind()
    await rig.refresh()
    fake.respond = answer(404)
    assert await rig.refresh() is True
    assert rig.module.state == "unavailable"
    assert rig.module.snapshot() == ()
    calls = len(fake.requests)
    rig.clock.advance(3599)
    assert await rig.refresh() is False
    assert len(fake.requests) == calls
    rig.clock.advance(2)
    fake.respond = answer(200, ONE)
    assert await rig.refresh() is True
    assert rig.module.state == "ok"


async def test_nt5_notice_404_hold_belongs_to_the_binding(tmp_path: Path, server: tuple[Server, SyncApi]) -> None:
    fake, api = server
    fake.respond = answer(404)
    rig = Rig(api, tmp_path)
    await rig.bind(CHILD)
    await rig.refresh()
    await rig.bind(OTHER)  # another child is bound: the old child's hour does not apply
    fake.respond = answer(200, ONE)
    assert await rig.refresh() is True
    assert fake.requests[-1].url.params["child_id"] == OTHER


@pytest.mark.parametrize("error", [Unauthorized("sync_unauthorized"), RefreshUncertain("refresh_outcome_unknown")])
async def test_nt5_notice_feed_status_matrix_unauthorized_is_swallowed(error: Exception, tmp_path: Path) -> None:
    api = FakeApi((200, ONE), error)
    rig = Rig(api, tmp_path)
    await rig.bind()
    await rig.refresh()
    assert await rig.refresh() is False  # a held snapshot stays and the state stays "ok"
    assert rig.module.state == "ok"
    assert len(rig.module.snapshot()) == 1
    assert rig.ranges == [(0, 30)]  # swallowed, but it backs off so a stale tab cannot hammer token refresh
    other = Rig(FakeApi(error), tmp_path)
    await other.bind()
    assert await other.refresh() is False
    assert other.module.state == "unavailable"


async def test_nt5_notice_feed_status_matrix_401_status_after_the_api_retry(
    tmp_path: Path, server: tuple[Server, SyncApi]
) -> None:
    fake, api = server
    fake.respond = answer(401)
    rig = Rig(api, tmp_path)
    await rig.bind()
    assert await rig.refresh() is False  # SyncApi rotates once, then raises Unauthorized
    assert rig.module.state == "unavailable"
    assert len(fake.requests) == 2  # the original try and the one rotate-and-retry inside SyncApi
    assert rig.ranges == [(0, 30)]


async def test_nt5_notice_feed_status_matrix_429_honours_retry_after(
    tmp_path: Path, server: tuple[Server, SyncApi]
) -> None:
    fake, api = server
    fake.respond = answer(429, headers={"Retry-After": "120"})
    rig = Rig(api, tmp_path)
    await rig.bind()
    assert await rig.refresh() is False
    assert rig.ranges == [(0, 30)]  # jitter is 0..30 s on top of the server's wait
    rig.clock.advance(149)  # 120 + 30
    assert await rig.refresh() is False
    assert len(fake.requests) == 1
    rig.clock.advance(2)
    fake.respond = answer(200, ONE)
    assert await rig.refresh() is True


async def test_nt5_notice_feed_status_matrix_429_wait_is_capped_at_an_hour(
    tmp_path: Path, server: tuple[Server, SyncApi]
) -> None:
    fake, api = server
    fake.respond = answer(429, headers={"Retry-After": "99999999999"})
    rig = Rig(api, tmp_path)
    await rig.bind()
    await rig.refresh()
    rig.clock.advance(3629)
    assert await rig.refresh() is False
    assert len(fake.requests) == 1
    rig.clock.advance(2)
    fake.respond = answer(200, ONE)
    assert await rig.refresh() is True


@pytest.mark.parametrize("retry_after", [None, "soon", "Wed, 21 Oct 2026 07:28:00 GMT", "-5", ""])
async def test_nt5_notice_feed_status_matrix_429_without_a_usable_hint_backs_off(
    retry_after: str | None, tmp_path: Path, server: tuple[Server, SyncApi]
) -> None:
    fake, api = server
    headers = {} if retry_after is None else {"Retry-After": retry_after}
    fake.respond = answer(429, headers=headers)
    rig = Rig(api, tmp_path)
    await rig.bind()
    await rig.refresh()
    assert rig.ranges == [(0, 30)]
    assert await rig.refresh() is False  # a missing hint is never a cooldown of zero
    assert len(fake.requests) == 1


FAILURES: dict[str, Callable[[httpx.Request], httpx.Response]] = {
    "500": answer(500),
    "502": answer(502),
    "503": answer(503, headers={"Retry-After": "5"}),
    "400": answer(400),
    "403": answer(403),
    "422": answer(422),
    "304": answer(304),
    "204": answer(204),
    "timeout": raising(httpx.ReadTimeout("slow")),
    "connect": raising(httpx.ConnectError("down")),
    "pin": raising(PinMismatch("wrong key")),
    "oserror": raising(OSError("network is unreachable")),
    "valueerror": raising(ValueError("bad path")),
    "invalid_response": raising(InvalidResponse("response_encoding")),
    "body_too_big": answer(200, b"x" * 70_000),
    "not_json": answer(200, b"not json"),
    "empty_object": answer(200, b"{}"),
    "bad_ts": answer(200, b'{"entries":[{"ts":"0","action_code":"device.profile_unbound"}]}'),
    "naive_ts": answer(200, b'{"entries":[{"ts":"2026-10-27T08:00:00","action_code":"device.profile_unbound"}]}'),
    "fifty_one": answer(200, page(*[(TAMPER, START - HOUR)] * 51)),
}


@pytest.mark.parametrize("failure", FAILURES.values(), ids=FAILURES.keys())
async def test_nt5_notice_feed_status_matrix_failures_keep_a_held_snapshot(
    failure: Callable[[httpx.Request], httpx.Response], tmp_path: Path, server: tuple[Server, SyncApi]
) -> None:
    fake, api = server
    rig = Rig(api, tmp_path)
    await rig.bind()
    await rig.refresh()
    held = rig.module.snapshot()
    fake.respond = failure
    assert await rig.refresh() is False
    assert len(fake.requests) == 2
    assert rig.module.state == "ok"
    assert rig.module.snapshot() == held
    assert rig.ranges[-1] == (0, 30)  # a backoff started
    assert await rig.refresh() is False
    assert len(fake.requests) == 2  # the cooldown stopped the third try


@pytest.mark.parametrize("failure", FAILURES.values(), ids=FAILURES.keys())
async def test_nt5_notice_feed_status_matrix_failures_without_snapshot_are_unavailable(
    failure: Callable[[httpx.Request], httpx.Response], tmp_path: Path, server: tuple[Server, SyncApi]
) -> None:
    fake, api = server
    fake.respond = failure
    rig = Rig(api, tmp_path)
    await rig.bind()
    assert await rig.refresh() is False
    assert rig.module.state == "unavailable"
    assert rig.module.snapshot() == ()
    assert len(fake.requests) == 1


async def test_nt5_notice_oversize_page_refused_keeps_snapshot(tmp_path: Path, server: tuple[Server, SyncApi]) -> None:
    fake, api = server
    rig = Rig(api, tmp_path)
    await rig.bind()
    await rig.refresh()
    held = rig.module.snapshot()
    assert len(held) == 1
    for body in (b"x" * 70_000, page(*[(TAMPER, START - HOUR)] * 51), b'{"entries":[{"ts":"0","action_code":"x"}]}'):
        rig.clock.advance(4000)
        fake.respond = answer(200, body)
        assert await rig.refresh() is False
        assert rig.module.state == "ok"
        assert rig.module.snapshot() == held  # the whole page is refused, nothing of it is kept


async def test_nt5_notice_allowlist_applies_and_logs_counts_only(tmp_path: Path) -> None:
    mixed = page(
        (TAMPER, START - HOUR),
        ("policy.quota_updated", START - 2 * HOUR),
        ("command.issued", START - 3 * HOUR),
        (UNBOUND, START - 4 * HOUR),
    )
    rig = Rig(FakeApi((200, mixed)), tmp_path)
    await rig.bind()
    with capture_logs() as logs:
        await rig.refresh()
    assert [notice.action_code for notice in rig.module.snapshot()] == [TAMPER, UNBOUND]
    (line,) = [entry for entry in logs if entry["event"] == "server_notices_fetched"]
    (cut,) = [entry for entry in logs if entry["event"] == "server_notices_dropped"]
    assert (line["count"], cut["count"]) == (2, 2)
    assert "policy.quota_updated" not in str(logs)
    assert CHILD not in str(logs)


async def test_nt5_notice_failure_logs_a_code_never_the_input(tmp_path: Path) -> None:
    marker = "leaky-code-" + "x" * 60  # 71 characters: the model refuses it and its message would quote it
    rig = Rig(FakeApi((200, page((marker, START - HOUR)))), tmp_path)
    await rig.bind()
    with capture_logs() as logs:
        await rig.refresh()
    assert logs
    assert "leaky-code" not in str(logs)


async def test_nt5_notice_future_cutoff_uses_trusted_time_not_the_wall_clock(tmp_path: Path) -> None:
    far = page((TAMPER, START + timedelta(days=5)), (UNBOUND, START + timedelta(hours=23)))
    rig = Rig(FakeApi((200, far)), tmp_path)
    await rig.bind()
    rig.clock.w += timedelta(days=30)  # the child moves the PC clock forward
    await rig.refresh()
    assert [notice.action_code for notice in rig.module.snapshot()] == [UNBOUND]


# ---------------------------------------------------------------- 6/7. backoff and cooldown on the monotonic clock


async def test_nt5_notice_feed_backoff_uses_monotonic_clock(tmp_path: Path) -> None:
    api = FakeApi(httpx.ReadTimeout("slow"))
    rig = Rig(api, tmp_path)
    await rig.bind()
    await rig.refresh()
    assert rig.ranges == [(0, 30)]
    assert await rig.refresh() is False  # a cooldown runs: no request even though the snapshot is stale
    assert len(api.calls) == 1
    rig.clock.w -= timedelta(days=1)  # only the wall clock moves, backwards ...
    assert await rig.refresh() is False
    rig.clock.w += timedelta(days=30)  # ... and forwards: neither shortens nor extends the wait
    assert await rig.refresh() is False
    assert len(api.calls) == 1
    rig.clock.m += 29
    assert await rig.refresh() is False
    rig.clock.m += 2
    await rig.refresh()
    assert len(api.calls) == 2
    assert rig.ranges == [(0, 30), (0, 60)]  # the ceiling doubles with each failure


async def test_nt5_notice_feed_backoff_ceiling_and_reset(tmp_path: Path) -> None:
    api = FakeApi(httpx.ReadTimeout("slow"))
    rig = Rig(api, tmp_path)
    await rig.bind()
    for _ in range(12):
        rig.clock.advance(4000)
        await rig.refresh()
    assert rig.ranges[:4] == [(0, 30), (0, 60), (0, 120), (0, 240)]
    assert rig.ranges[-1] == (0, 3600)
    assert max(high for _, high in rig.ranges) == 3600
    api.script = deque([(200, ONE)])
    rig.clock.advance(4000)
    assert await rig.refresh() is True
    api.script = deque([httpx.ReadTimeout("slow")])
    rig.clock.advance(4000)
    await rig.refresh()
    assert rig.ranges[-1] == (0, 30)  # a success reset the counter


async def test_nt5_notice_cooldown_is_per_server_and_survives_a_rebind(tmp_path: Path) -> None:
    api = FakeApi(httpx.ReadTimeout("slow"))
    rig = Rig(api, tmp_path)
    await rig.bind(CHILD)
    await rig.refresh()
    await rig.bind(OTHER)  # switching the console must not defeat the backoff of a struggling server
    assert await rig.refresh() is False
    assert len(api.calls) == 1


# ---------------------------------------------------------------- 8. no link to the sync code


async def test_nt5_notice_feed_failure_does_not_set_sync_code(tmp_path: Path, server: tuple[Server, SyncApi]) -> None:
    fake, api = server
    rig = Rig(api, tmp_path)
    seen: list[object] = []

    async def record(event: object) -> None:
        seen.append(event)

    rig.bus.subscribe(ServerContact, record)
    rig.bus.subscribe(StatusChanged, record)
    await rig.bind()
    for failure in (answer(500), answer(404), answer(401)):
        fake.respond = failure
        rig.clock.advance(4000)
        await rig.refresh()
        report = await rig.module.health()
        assert (report.ok, report.code) == (True, "ok")
    fake.respond = answer(200, ONE)
    rig.clock.advance(4000)
    await rig.refresh()
    assert len(fake.requests) == 5  # 500, 404, 401 (plus its one retry inside SyncApi) and 200
    assert rig.module.state == "ok"
    assert seen == []  # the feed publishes nothing about the sync state or the server contact


def test_nt5_notice_feed_does_not_import_the_sync_client() -> None:
    tree = ast.parse(Path(feed_module.__file__).read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
            imported.update(f"{node.module}.{alias.name}" for alias in node.names)
        elif isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
    assert not any("sync_client" in name or "SyncClient" in name for name in imported)
    assert not any(name.startswith("ogk_server") for name in imported)


# ---------------------------------------------------------------- 9. never raises, stop is clean


async def test_nt5_notice_refresh_never_raises(tmp_path: Path) -> None:
    api = FakeApi(RuntimeError("boom"))
    rig = Rig(api, tmp_path)
    await rig.bind()
    assert await rig.refresh() is False
    assert len(api.calls) == 1  # it did ask, and the error stayed inside the module
    assert rig.module.state == "unavailable"


async def test_nt5_notice_stop_cancels_the_background_fetch_and_is_idempotent(tmp_path: Path) -> None:
    api = FakeApi((200, ONE))
    api.gate = asyncio.Event()  # the request never answers
    rig = Rig(api, tmp_path)
    await rig.module.start()
    await rig.bind()
    await rig.bus.publish(ServerContact(START))
    await settle()
    assert len(api.calls) == 1
    await rig.module.stop()
    await rig.module.stop()
    current = asyncio.current_task()
    assert [task for task in asyncio.all_tasks() if task is not current and not task.done()] == []
    assert rig.module.state == "unavailable"
    assert await rig.refresh() is False  # a stopped module asks for nothing
    assert len(api.calls) == 1
    await rig.bus.publish(ServerContact(START))  # and a contact after stop schedules nothing
    await settle()
    assert len(api.calls) == 1


async def test_nt5_notice_stop_releases_callers_that_joined_the_request(tmp_path: Path) -> None:
    api = FakeApi((200, ONE))
    api.gate = asyncio.Event()
    rig = Rig(api, tmp_path)
    await rig.module.start()
    await rig.bind()
    callers = [asyncio.create_task(rig.module.refresh_if_stale()) for _ in range(3)]
    await settle()
    assert len(api.calls) == 1  # one request was in flight and three callers joined it
    await rig.module.stop()
    assert await asyncio.gather(*callers) == [False, False, False]


async def test_nt5_notice_stop_is_safe_without_start(tmp_path: Path) -> None:
    rig = Rig(FakeApi(), tmp_path)
    await rig.module.stop()
    await rig.module.stop()
    await rig.module.start()
    await rig.module.start()
    await rig.module.stop()
