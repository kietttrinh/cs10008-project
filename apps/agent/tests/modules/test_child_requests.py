"""Check the service side of a child's request: receive, keep, deliver, answer the tray (NT3).

The server route (`POST /requests`, T-048) does not exist yet, so the delivery tests talk to a
real `SyncApi` over `httpx.MockTransport` that plays the server the way the spec's section 3.4
describes it. Using the real class matters: it raises `HTTPStatusError` for every 4xx and 5xx,
and a hand-made fake that returned `(404, b"")` would pass tests the real class can never reach.

Owner: SV-Client · Task: T-100
"""

from __future__ import annotations

import asyncio
import json
import threading
from collections.abc import AsyncIterator, Callable, Iterable
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID

import httpx
import pytest
from ogk_agent.modules.base import AgentContext
from ogk_agent.modules.child_requests import ChildRequestService, RequestTimings
from ogk_agent.modules.request_delivery import DeliveryResult, RetrySchedule
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.platform.fake.secrets import FakeSecretStore
from ogk_agent.service.bus_messages import (
    AppBlocked,
    ChildRequested,
    DomainBlocked,
    PolicyActivated,
    RequestAnswered,
    RequestOffered,
    ServerContact,
    TrayConnected,
    TrayLost,
    UserInput,
)
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.sync_api import SyncApi
from ogk_agent.store.request_store import MAX_ENTRIES, RequestStore, StoredRequest
from ogk_agent.store.tokens import TokenStore
from ogk_core.domain.clock import TrustedTime
from ogk_core.domain.policy import AppRule, DomainRule, safe_default_policy
from ogk_core.domain.policy import Verdict as RuleVerdict
from structlog.testing import capture_logs

CHILD = str(UUID(int=2))
START = datetime(2026, 12, 17, 9, tzinfo=UTC)
SESSION = 1
PROBLEM = {"content-type": "application/problem+json"}
MORE_TIME = ChildRequested("more_time", "", 15, "homework", SESSION)


def wrong_block(subject: str) -> ChildRequested:
    return ChildRequested("wrong_block", subject, 0, None, SESSION)


def blocked(domain: str) -> DomainBlocked:
    return DomainBlocked(domain, "games", "domain_blocked", "Parent")


# ---------------------------------------------------------------- a fake server behind a real SyncApi


def jwt(label: str) -> str:
    return f"{label}.claims.signature"


def token_response() -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "access_token": jwt("first"),
            "refresh_token": "next".ljust(43, "x"),
            "access_expires_in": 60,
            "refresh_expires_in": 600,
        },
    )


class FakeServer:
    """Answer `POST /requests` from a script: a response to return or an exception to raise.

    The script is read in order; the last item repeats forever. Every request body is kept.
    """

    def __init__(self, script: Iterable[httpx.Response | Exception] = ()) -> None:
        self.script = list(script) or [httpx.Response(201, json={"status": "pending"})]
        self.bodies: list[dict[str, Any]] = []
        self.paths: list[str] = []
        self.requests_file: Path | None = None  # set by the harness: where the service keeps its requests
        self.on_disk_at_post: list[bool] = []

    def handle(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/token/refresh":
            return token_response()
        assert request.headers["Authorization"] == f"Bearer {jwt('first')}"
        self.paths.append(request.url.path)
        body = json.loads(request.content)
        self.bodies.append(body)
        if self.requests_file is not None:
            stored = RequestStore(self.requests_file).load()
            self.on_disk_at_post.append(body["eid"] in [entry.eid for entry in stored])
        item = self.script.pop(0) if len(self.script) > 1 else self.script[0]
        if isinstance(item, Exception):
            raise item
        return item

    def api(self) -> tuple[SyncApi, httpx.AsyncClient]:
        client = httpx.AsyncClient(
            base_url="https://server.example.test/api/v1/",
            transport=httpx.MockTransport(self.handle),
            headers={"X-OGK-Agent": "1.0"},
        )
        secrets = FakeSecretStore()
        secrets.save("refresh_token", b"initial")
        return SyncApi(client, TokenStore(secrets)), client


# ---------------------------------------------------------------- the harness


class Harness:
    """The real bus, a real file store, a fake clock and a service wired together."""

    def __init__(
        self,
        tmp_path: Path,
        server: FakeServer,
        *,
        has_api: bool = True,
        synced: bool = True,
        offer_ok: bool = True,
        store_class: type[RequestStore] = RequestStore,
    ) -> None:
        self.clock = FakeClock(START)
        self.trusted = TrustedTime(self.clock)
        if synced:
            self.trusted.sync(START)
        self.ctx = AgentContext(self.clock, self.trusted, tmp_path)
        self.bus = EventBus()
        self.path = tmp_path / "requests.json"
        self.store = store_class(self.path)
        self.server = server
        server.requests_file = self.path
        self.api, self.client = server.api()
        self.has_api = has_api
        self.offer_ok = offer_ok  # False plays a bridge that could not hand the answer to a tray
        self.answers: list[RequestAnswered] = []
        self.stored_when_answered: list[list[StoredRequest]] = []
        self.bus.subscribe(RequestAnswered, self._record)
        self.service = self.build()

    def build(self, store: RequestStore | None = None) -> ChildRequestService:
        return ChildRequestService(
            self.bus,
            self.ctx,
            store or self.store,
            child_id=CHILD,
            api=self.api if self.has_api else None,
            uniform=lambda _low, high: high,  # no jitter: the longest delay of each step
            timings=RequestTimings(poll_sec=0.005, attempt_sec=2.0),
        )

    async def _record(self, answer: RequestAnswered) -> None:
        self.stored_when_answered.append(RequestStore(self.path).load())
        # Stands in for the tray bridge: it says "offered" only when it really queued the message.
        if self.offer_ok and answer.session_id is not None:
            await self.bus.publish(RequestOffered(answer.request_id, answer.session_id))
        self.answers.append(answer)

    def advance(self, seconds: float) -> None:
        self.clock.advance(seconds)

    def entries(self) -> list[StoredRequest]:
        return RequestStore(self.path).load()

    def first_state(self) -> str | None:
        """The state of the first stored request, or None while the file has nothing yet."""
        stored = self.entries()
        return stored[0].state if stored else None

    async def until(self, condition: Callable[[], bool], within: float = 3.0) -> None:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + within
        while not condition():
            if loop.time() > deadline:
                raise AssertionError("condition was not met in time")
            await asyncio.sleep(0.002)

    async def settle(self) -> None:
        """Give the service tasks time to do everything they can do right now."""
        await asyncio.sleep(0.05)

    async def activate_policy(self, *, rules: tuple[DomainRule, ...] = (), app_rules: tuple[AppRule, ...] = ()) -> None:
        policy = safe_default_policy(child_id=CHILD, now=START)
        await self.bus.publish(PolicyActivated(replace(policy, domain_rules=rules, app_rules=app_rules)))


@pytest.fixture
async def make(tmp_path: Path) -> AsyncIterator[Callable[..., Harness]]:
    started: list[Harness] = []

    def factory(script: Iterable[httpx.Response | Exception] = (), **options: Any) -> Harness:
        harness = Harness(tmp_path, FakeServer(script), **options)
        started.append(harness)
        return harness

    yield factory
    for harness in started:
        await harness.service.stop()
        await harness.client.aclose()


# ---------------------------------------------------------------- 2.1 intake and validation


@pytest.mark.parametrize(
    "event",
    [
        ChildRequested("more_time", "", 0, "homework", SESSION),  # no minutes
        ChildRequested("more_time", "", 121, "homework", SESSION),  # over the dialog's limit
        ChildRequested("more_time", "", 15, None, SESSION),  # no reason
        ChildRequested("more_time", "games.test", 15, "homework", SESSION),  # a time request names nothing
        ChildRequested("wrong_block", "games.test", 5, None, SESSION),  # a block report has no minutes
        ChildRequested("wrong_block", "games.test", 0, "other", SESSION),  # and no reason
    ],
)
async def test_nt3_intake_rejects_invalid_requests(make: Callable[..., Harness], event: ChildRequested) -> None:
    h = make()
    await h.bus.publish(blocked("games.test"))
    await h.service.start()
    with capture_logs() as logs:
        await h.bus.publish(event)
        await h.settle()
    assert h.answers == [] and h.entries() == [] and h.server.bodies == []
    assert [entry["event"] for entry in logs] == ["child_request_dropped"]
    assert logs[0]["code"] == "request_malformed"


@pytest.mark.parametrize(
    "subject",
    [
        "https://games.test/page?x=1",
        "games.test/page",
        "games.test:8080",
        "please unblock my game",
        "games.test.",
        "localhost",
        r"C:\Games\game.exe",
        "my game.exe",
        "game",
        "x" * 253,
    ],
)
async def test_nt3_intake_rejects_url_and_free_text_subject(make: Callable[..., Harness], subject: str) -> None:
    h = make()
    await h.service.start()
    await h.bus.publish(wrong_block(subject))
    await h.settle()
    assert h.answers == [] and h.entries() == [] and h.server.bodies == []


async def test_nt3_wrong_block_must_name_a_blocked_subject(make: Callable[..., Harness]) -> None:
    h = make()
    await h.service.start()
    await h.bus.publish(wrong_block("games.test"))
    await h.until(lambda: len(h.answers) == 1)
    answer = h.answers[0]
    assert (answer.status, answer.reason_code, answer.kind, answer.subject) == (
        "rejected",
        "not_blocked",
        "wrong_block",
        "games.test",
    )
    assert h.entries() == [] and h.server.bodies == []


async def test_nt3_wrong_block_is_accepted_when_a_rule_or_a_recent_block_matches(
    make: Callable[..., Harness],
) -> None:
    h = make()
    rule = DomainRule("domain:rule.test", "games", RuleVerdict.BLOCK, "Parent", "rule.test")
    allow = DomainRule("domain:fine.test", "games", RuleVerdict.ALLOW, "Parent", "fine.test")
    app = AppRule("app:game.exe", "games", RuleVerdict.BLOCK, "Parent", None, "Game.exe")
    await h.activate_policy(rules=(rule, allow), app_rules=(app,))
    await h.bus.publish(blocked("seen.test"))
    await h.bus.publish(AppBlocked("Seen.EXE", "games", "app_blocked", "Parent"))
    await h.service.start()
    # The answer carries the matched name (the rule's domain or exe, the blocked name), not the typed text.
    accepted = {"sub.rule.test": "rule.test", "game.exe": "Game.exe", "seen.test": "seen.test", "seen.exe": "seen.exe"}
    for count, (typed, canonical) in enumerate(accepted.items(), start=1):
        h.advance(30)
        await h.bus.publish(wrong_block(typed))
        await h.until(lambda count=count: len(h.answers) == count)
        assert h.answers[-1].subject == canonical
    assert [(a.status, a.reason_code) for a in h.answers] == [("pending", "")] * 4
    # An allowed domain is not blocked here, so there is nothing to report.
    h.advance(30)
    await h.bus.publish(wrong_block("fine.test"))
    await h.until(lambda: len(h.answers) == 5)
    assert h.answers[-1].reason_code == "not_blocked"


async def test_nt3_wrong_block_with_an_unreportable_rule_name_is_refused_locally(
    make: Callable[..., Harness],
) -> None:
    """A rule suffix with one label ("test") is legal in a policy but is not a host the server accepts.

    The report is answered `refused` at once, nothing is stored or sent, and the refused report does
    not use up the 30 s spacing: the next valid report is accepted straight away.
    """
    h = make()
    wide = DomainRule("domain:test", "games", RuleVerdict.BLOCK, "Parent", "test")
    narrow = DomainRule("domain:rule.example", "games", RuleVerdict.BLOCK, "Parent", "rule.example")
    await h.activate_policy(rules=(wide, narrow))
    await h.service.start()
    await h.bus.publish(wrong_block("school.test"))
    await h.until(lambda: len(h.answers) == 1)
    assert (h.answers[0].status, h.answers[0].reason_code, h.answers[0].subject) == (
        "rejected",
        "refused",
        "school.test",  # the child's own text, as for every other refusal
    )
    assert h.entries() == [] and h.server.bodies == []
    await h.bus.publish(wrong_block("sub.rule.example"))
    await h.until(lambda: len(h.answers) == 2)
    assert (h.answers[1].status, h.answers[1].subject) == ("pending", "rule.example")


async def test_nt3_recent_blocks_expire_after_a_day(make: Callable[..., Harness]) -> None:
    h = make()
    await h.bus.publish(blocked("seen.test"))
    await h.service.start()
    h.advance(24 * 3600 + 1)
    await h.bus.publish(wrong_block("seen.test"))
    await h.until(lambda: len(h.answers) == 1)
    assert h.answers[0].reason_code == "not_blocked"


async def test_nt3_eid_and_child_are_service_made(make: Callable[..., Harness]) -> None:
    h = make()
    await h.service.start()
    # The tray cannot choose the id or the child: the event has no field for either.
    await h.bus.publish(MORE_TIME)
    await h.until(lambda: len(h.server.bodies) == 1)
    body = h.server.bodies[0]
    assert UUID(body["eid"]).version == 7
    assert body["child_id"] == CHILD
    assert h.answers[0].request_id == body["eid"]
    stored = h.entries()[0]
    assert (stored.eid, stored.child_id, stored.created_at) == (body["eid"], CHILD, h.trusted.now())


# ---------------------------------------------------------------- 2.2 pending state


async def test_nt1_slow_store_write_does_not_starve_the_pipe(make: Callable[..., Harness]) -> None:
    release = threading.Event()
    entered = threading.Event()

    class SlowStore(RequestStore):
        def save(self, requests: list[StoredRequest]) -> None:
            entered.set()
            release.wait(timeout=3)  # a blocked disk: only a worker thread may wait here
            super().save(requests)

    h = make(store_class=SlowStore)
    await h.service.start()
    ticks = 0

    async def pipe_reader() -> None:
        nonlocal ticks
        while True:  # stands in for the pipe loop reading InputActivity and ForegroundApp
            await h.bus.publish(UserInput(1))
            ticks += 1
            await asyncio.sleep(0.001)

    reader = asyncio.create_task(pipe_reader())
    try:
        await asyncio.wait_for(h.bus.publish(MORE_TIME), 0.5)  # the handler only enqueues
        await h.until(entered.is_set)
        before = ticks
        # The loop must keep running while the write is blocked (the store waits up to 3 s). Wait for the ticks
        # instead of counting them in a fixed 0.1 s: Windows timers tick every ~15.6 ms, so a 1 ms sleep can take
        # 16 ms there and a fixed window holds only 6-10 ticks even when nothing is starved.
        await h.until(lambda: ticks - before > 10, within=1.5)
        assert h.answers == []  # still not stored, so still not answered
        assert h.server.bodies == []  # and, above all, not sent: a POST before the write is a lost request
    finally:
        release.set()
        reader.cancel()
    await h.until(lambda: len(h.answers) == 1)


async def test_nt3_pending_update_follows_the_stored_request(make: Callable[..., Harness]) -> None:
    h = make()
    await h.service.start()
    await h.bus.publish(MORE_TIME)
    await h.until(lambda: len(h.answers) == 1)
    answer = h.answers[0]
    assert (answer.status, answer.kind, answer.minutes, answer.session_id) == ("pending", "more_time", 15, SESSION)
    # The file already held the request when the tray was told.
    assert [e.eid for e in h.stored_when_answered[0]] == [answer.request_id]
    assert h.stored_when_answered[0][0].reason == "homework"


async def test_nt3_one_pending_more_time(make: Callable[..., Harness]) -> None:
    h = make()
    await h.service.start()
    await h.bus.publish(MORE_TIME)
    await h.until(lambda: len(h.answers) == 1)
    await h.bus.publish(replace(MORE_TIME, minutes=30, session_id=9))
    await h.until(lambda: len(h.answers) == 2)
    assert h.answers[1].request_id == h.answers[0].request_id
    assert (h.answers[1].status, h.answers[1].session_id, h.answers[1].minutes) == ("pending", 9, 15)
    assert len(h.entries()) == 1


async def test_nt3_wrong_block_limits_use_monotonic_time(make: Callable[..., Harness]) -> None:
    h = make()
    for number in range(8):
        await h.bus.publish(blocked(f"site{number}.test"))
    await h.service.start()

    async def ask(subject: str) -> RequestAnswered:
        count = len(h.answers)
        await h.bus.publish(wrong_block(subject))
        await h.until(lambda: len(h.answers) == count + 1)
        return h.answers[-1]

    assert (await ask("site0.test")).status == "pending"
    h.advance(29)
    assert (await ask("site1.test")).reason_code == "rate_limited"  # 29 s is too soon
    h.clock.w += timedelta(hours=6)  # the wall clock moving does not count
    assert (await ask("site1.test")).reason_code == "rate_limited"
    h.advance(1)
    assert (await ask("site0.test")).reason_code == "rate_limited"  # one pending per subject
    for number in range(1, 5):
        h.advance(30)
        assert (await ask(f"site{number}.test")).status == "pending"
    h.advance(30)
    assert (await ask("site5.test")).reason_code == "rate_limited"  # five pending already
    assert len([e for e in h.entries() if e.kind == "wrong_block"]) == 5


async def test_nt3_rate_limited_request_gets_an_answer(make: Callable[..., Harness]) -> None:
    h = make()
    await h.bus.publish(blocked("a.test"))
    await h.bus.publish(blocked("b.test"))
    await h.service.start()
    await h.bus.publish(wrong_block("a.test"))
    await h.bus.publish(wrong_block("b.test"))
    await h.until(lambda: len(h.answers) == 2)
    limited = h.answers[1]
    assert (limited.status, limited.reason_code, limited.kind, limited.subject, limited.session_id) == (
        "rejected",
        "rate_limited",
        "wrong_block",
        "b.test",
        SESSION,
    )
    assert limited.request_id != h.answers[0].request_id  # nothing was stored for it
    assert len(h.entries()) == 1


async def test_nt3_pending_update_is_resent_after_tray_restart(make: Callable[..., Harness]) -> None:
    h = make()
    await h.service.start()
    await h.bus.publish(MORE_TIME)
    await h.until(lambda: len(h.answers) == 1)
    await h.bus.publish(TrayLost())
    await h.bus.publish(TrayConnected(5))
    await h.until(lambda: len(h.answers) == 2)
    assert (h.answers[1].status, h.answers[1].request_id, h.answers[1].session_id) == (
        "pending",
        h.answers[0].request_id,
        5,
    )


async def test_nt3_stored_requests_resume_after_service_restart(make: Callable[..., Harness]) -> None:
    h = make([httpx.ConnectError("down"), httpx.Response(201, json={"status": "pending"})])
    await h.service.start()
    await h.bus.publish(MORE_TIME)
    await h.until(lambda: len(h.server.bodies) == 1)
    await h.service.stop()
    eid = h.server.bodies[0]["eid"]

    restarted = h.build(RequestStore(h.path))  # a new process: nothing in memory
    h.service = restarted
    h.advance(2)
    await restarted.start()
    await h.until(lambda: len(h.server.bodies) == 2)
    assert h.server.bodies[1]["eid"] == eid
    await h.until(lambda: h.first_state() == "sent")


async def test_nt3_decision_waits_for_the_tray(make: Callable[..., Harness]) -> None:
    h = make()
    await h.service.start()
    await h.bus.publish(MORE_TIME)
    await h.until(lambda: len(h.answers) == 1)
    eid = h.answers[0].request_id
    await h.bus.publish(TrayLost())
    assert await h.service.decide(eid, "approved", minutes=15)
    assert len(h.answers) == 1  # nobody to tell
    assert h.entries()[0].state == "decided"  # but it is on disk
    await h.bus.publish(TrayConnected(4))
    await h.until(lambda: len(h.answers) == 2)
    assert (h.answers[1].status, h.answers[1].minutes, h.answers[1].session_id) == ("approved", 15, 4)


async def test_nt3_terminal_update_is_replayed_then_dropped(make: Callable[..., Harness]) -> None:
    h = make()
    await h.service.start()
    await h.bus.publish(TrayConnected(SESSION))
    await h.bus.publish(MORE_TIME)
    await h.until(lambda: len(h.answers) == 1)
    eid = h.answers[0].request_id
    assert await h.service.decide(eid, "rejected", reason_code="declined")
    await h.until(lambda: len(h.answers) == 2)  # offered to the connected tray
    assert h.answers[1].status == "rejected" and h.answers[1].reason_code == "declined"

    h.advance(9 * 60)  # inside the 10 minute window: every new tray still hears it
    await h.bus.publish(TrayConnected(2))
    await h.until(lambda: len(h.answers) == 3)
    assert h.answers[2].status == "rejected"

    h.advance(2 * 60)  # past 10 minutes since the first offer: it is dropped at the next pass
    await h.until(lambda: h.entries() == [])
    await h.bus.publish(TrayConnected(3))
    await h.settle()
    assert len(h.answers) == 3


async def test_nt3_unoffered_terminal_update_is_kept_for_a_day(make: Callable[..., Harness]) -> None:
    h = make()
    await h.service.start()
    await h.bus.publish(MORE_TIME)
    await h.until(lambda: len(h.answers) == 1)
    assert await h.service.decide(h.answers[0].request_id, "approved", minutes=15)  # no tray was connected
    h.advance(23 * 3600)
    await h.settle()
    assert len(h.entries()) == 1
    h.advance(2 * 3600)
    await h.until(lambda: h.entries() == [])


async def test_nt3_request_without_server_is_answered_unavailable(make: Callable[..., Harness]) -> None:
    h = make(has_api=False)
    await h.service.start()
    await h.bus.publish(MORE_TIME)
    await h.until(lambda: len(h.answers) == 1)
    answer = h.answers[0]
    assert (answer.status, answer.reason_code, answer.kind, answer.session_id) == (
        "rejected",
        "unavailable",
        "more_time",
        SESSION,
    )
    assert h.entries() == [] and h.server.bodies == []


# ---------------------------------------------------------------- 2.3 delivery


async def test_nt3_request_is_posted_immediately(make: Callable[..., Harness]) -> None:
    h = make()
    await h.service.start()
    await h.bus.publish(MORE_TIME)
    await h.until(lambda: len(h.server.bodies) == 1)
    assert h.server.paths == ["/api/v1/requests"]  # no heartbeat was needed
    assert h.server.on_disk_at_post == [True]  # stored first, then sent (spec 3.2)
    await h.until(lambda: h.first_state() == "sent")


async def test_nt3_unused_fields_are_omitted_from_the_body(make: Callable[..., Harness]) -> None:
    h = make()
    await h.bus.publish(blocked("games.test"))
    await h.service.start()
    await h.bus.publish(MORE_TIME)
    await h.until(lambda: len(h.server.bodies) == 1)
    h.advance(30)
    await h.bus.publish(wrong_block("games.test"))
    await h.until(lambda: len(h.server.bodies) == 2)
    assert set(h.server.bodies[0]) == {"eid", "child_id", "kind", "minutes", "reason"}
    assert h.server.bodies[0]["reason"] == "homework" and h.server.bodies[0]["minutes"] == 15
    assert set(h.server.bodies[1]) == {"eid", "child_id", "kind", "subject"}
    assert h.server.bodies[1]["subject"] == "games.test"


async def test_f4_6_request_retries_without_duplicates(make: Callable[..., Harness]) -> None:
    h = make(
        [
            httpx.ReadTimeout("slow"),
            httpx.Response(503),
            httpx.Response(429, headers={"Retry-After": "30"}),
            httpx.Response(408),
            httpx.Response(201, json={"status": "pending"}),
        ]
    )
    await h.service.start()
    await h.bus.publish(MORE_TIME)
    await h.until(lambda: len(h.server.bodies) == 1)  # attempt 1 (timeout)
    await h.settle()
    assert len(h.server.bodies) == 1  # waiting for the 2 s backoff
    h.advance(2)
    await h.until(lambda: len(h.server.bodies) == 2)  # attempt 2 (503), next wait 4 s
    h.advance(3)
    await h.settle()
    assert len(h.server.bodies) == 2
    h.advance(1)
    await h.until(lambda: len(h.server.bodies) == 3)  # attempt 3 (429 with Retry-After 30)
    h.advance(29)
    await h.settle()
    assert len(h.server.bodies) == 3  # Retry-After is honoured over the 8 s backoff
    h.advance(1)
    await h.until(lambda: len(h.server.bodies) == 4)  # attempt 4 (408)
    h.advance(16)
    await h.until(lambda: len(h.server.bodies) == 5)
    await h.until(lambda: h.first_state() == "sent")
    assert len({body["eid"] for body in h.server.bodies}) == 1  # always the same eid
    assert len(h.entries()) == 1


async def test_nt3_stale_pooled_connection_is_retried_once_at_once(make: Callable[..., Harness]) -> None:
    h = make([httpx.RemoteProtocolError("reset"), httpx.Response(201, json={"status": "pending"})])
    await h.service.start()
    await h.bus.publish(MORE_TIME)
    await h.until(lambda: len(h.server.bodies) == 2)  # no waiting between the two
    await h.until(lambda: h.first_state() == "sent")


async def test_nt3_backoff_resets_on_server_contact(make: Callable[..., Harness]) -> None:
    h = make([httpx.ConnectError("down")] * 3 + [httpx.Response(201, json={"status": "pending"})])
    await h.service.start()
    await h.bus.publish(MORE_TIME)
    await h.until(lambda: len(h.server.bodies) == 1)
    h.advance(2)
    await h.until(lambda: len(h.server.bodies) == 2)  # now waiting 4 s
    await h.settle()
    assert len(h.server.bodies) == 2
    await h.bus.publish(ServerContact(START))  # the sync client reached the server
    await h.until(lambda: len(h.server.bodies) == 3)  # sent at once, no waiting
    h.advance(2)  # the backoff started again from 2 s
    await h.until(lambda: len(h.server.bodies) == 4)
    await h.until(lambda: h.first_state() == "sent")


async def test_nt3_unauthorized_keeps_the_request_queued(make: Callable[..., Harness]) -> None:
    h = make([httpx.Response(401)])
    await h.service.start()
    await h.bus.publish(MORE_TIME)
    await h.until(lambda: len(h.server.bodies) >= 1)
    await h.settle()
    assert h.entries()[0].state == "queued"  # the sync client owns credentials; we just retry later
    assert [a.status for a in h.answers] == ["pending"]


@pytest.mark.parametrize("status", [404, 409, 422])
async def test_nt3_problem_body_refusal_is_final(make: Callable[..., Harness], status: int) -> None:
    h = make([httpx.Response(status, headers=PROBLEM, json={"type": "about:blank", "title": "refused"})])
    await h.service.start()
    await h.bus.publish(TrayConnected(SESSION))
    await h.bus.publish(MORE_TIME)
    await h.until(lambda: len(h.answers) == 2)
    assert (h.answers[1].status, h.answers[1].reason_code) == ("rejected", "refused")
    assert h.entries()[0].state == "decided"
    h.advance(120)
    await h.settle()
    assert len(h.server.bodies) == 1  # no retry


@pytest.mark.parametrize("status", [404, 405])
async def test_nt3_missing_route_is_not_final(make: Callable[..., Harness], status: int) -> None:
    h = make([httpx.Response(status, text="Not Found")])  # a server that does not have the route yet
    await h.service.start()
    await h.bus.publish(MORE_TIME)
    await h.until(lambda: len(h.server.bodies) == 1)
    await h.settle()
    assert h.entries()[0].state == "queued"
    assert [a.status for a in h.answers] == ["pending"]
    h.advance(20)
    await h.settle()
    assert len(h.server.bodies) == 1  # retried slowly: not after a short backoff
    h.advance(45)
    await h.until(lambda: len(h.server.bodies) == 2)


async def test_nt3_repeat_answer_can_carry_the_decision(make: Callable[..., Harness]) -> None:
    reply = {"status": "rejected", "reason_code": "declined"}
    h = make([httpx.ConnectError("lost"), httpx.Response(200, json=reply)])
    await h.service.start()
    await h.bus.publish(TrayConnected(SESSION))
    await h.bus.publish(MORE_TIME)
    await h.until(lambda: len(h.server.bodies) == 1)
    h.advance(2)
    await h.until(lambda: len(h.answers) == 2)
    assert (h.answers[1].status, h.answers[1].reason_code) == ("rejected", "declined")
    assert h.entries()[0].state == "decided"


async def test_nt3_repeat_answer_approving_more_time_waits_for_the_command(make: Callable[..., Harness]) -> None:
    # Minutes are shown only after the signed add_minutes was applied (spec 2.4), so a repeat
    # answer that says "approved" must not finish a more_time request or show minutes.
    h = make([httpx.Response(200, json={"status": "approved", "minutes": 15})])
    await h.service.start()
    await h.bus.publish(TrayConnected(SESSION))
    await h.bus.publish(MORE_TIME)
    await h.until(lambda: h.first_state() == "sent")
    await h.settle()
    assert [a.status for a in h.answers] == ["pending"]
    assert await h.service.decide(h.answers[0].request_id, "approved", minutes=15)  # the command path, later


async def test_nt3_repeat_answer_approving_wrong_block_is_final(make: Callable[..., Harness]) -> None:
    h = make([httpx.Response(200, json={"status": "approved"})])
    await h.bus.publish(blocked("games.test"))
    await h.service.start()
    await h.bus.publish(TrayConnected(SESSION))
    await h.bus.publish(wrong_block("games.test"))
    await h.until(lambda: len(h.answers) == 2)
    assert (h.answers[1].status, h.answers[1].kind) == ("approved", "wrong_block")


@pytest.mark.parametrize("minutes", [99999, -5])
async def test_nt3_out_of_range_reply_cannot_damage_the_file(make: Callable[..., Harness], minutes: int) -> None:
    h = make([httpx.Response(200, json={"status": "rejected", "minutes": minutes})])
    await h.service.start()
    await h.bus.publish(MORE_TIME)
    await h.until(lambda: h.first_state() == "sent")
    await h.service.stop()
    reloaded = RequestStore(h.path)
    assert [e.state for e in reloaded.load()] == ["sent"]  # the reply was not trusted; the file still loads
    assert reloaded.health_code == "ok"


async def test_nt3_a_decision_with_wild_minutes_is_clamped_before_it_is_stored(make: Callable[..., Harness]) -> None:
    h = make()
    await h.service.start()
    await h.bus.publish(MORE_TIME)
    await h.until(lambda: len(h.answers) == 1)
    assert await h.service.decide(h.answers[0].request_id, "approved", minutes=99999, reason_code="x" * 200)
    restarted = RequestStore(h.path)
    [entry] = restarted.load()
    # A code that is not 1..64 lower-case letters or underscores is replaced by a fixed one (P3).
    assert (entry.decision_minutes, entry.reason_code, restarted.health_code) == (1440, "decided", "ok")


async def test_nt3_failed_write_means_no_request_and_no_post(make: Callable[..., Harness]) -> None:
    class BrokenStore(RequestStore):
        def save(self, requests: list[StoredRequest]) -> None:
            raise OSError("disk full")

    h = make(store_class=BrokenStore)
    await h.service.start()
    await h.bus.publish(MORE_TIME)
    await h.until(lambda: len(h.answers) == 1)
    assert (h.answers[0].status, h.answers[0].reason_code) == ("rejected", "unavailable")
    await h.settle()
    assert h.server.bodies == []  # nothing was sent for a request that could not be kept


async def test_nt3_failed_write_of_a_decision_tells_nobody(make: Callable[..., Harness]) -> None:
    broken = threading.Event()

    class FlakyStore(RequestStore):
        def save(self, requests: list[StoredRequest]) -> None:
            if broken.is_set():
                raise OSError("disk full")
            super().save(requests)

    h = make(store_class=FlakyStore)
    await h.service.start()
    await h.bus.publish(TrayConnected(SESSION))
    await h.bus.publish(MORE_TIME)
    await h.until(lambda: h.first_state() == "sent")
    broken.set()
    with pytest.raises(OSError, match="requests_write_failed"):
        await h.service.decide(h.answers[0].request_id, "rejected", reason_code="declined")
    assert [a.status for a in h.answers] == ["pending"]  # the tray was not told something the disk does not hold
    broken.clear()
    assert await h.service.decide(h.answers[0].request_id, "rejected", reason_code="declined")  # a later try works


async def test_nt3_decision_before_the_post_answer_is_kept(make: Callable[..., Harness]) -> None:
    gate = asyncio.Event()

    entered = asyncio.Event()
    h = make()
    original = h.api.request

    async def slow_request(*args: Any, **kwargs: Any) -> tuple[int, bytes]:
        entered.set()
        await gate.wait()  # the answer to the POST is delayed
        return await original(*args, **kwargs)

    h.api.request = slow_request  # type: ignore[method-assign]
    await h.service.start()
    await h.bus.publish(MORE_TIME)
    await h.until(lambda: len(h.answers) == 1)
    await asyncio.wait_for(entered.wait(), 2)  # the POST is really in flight now
    assert await h.service.decide(h.answers[0].request_id, "rejected", reason_code="declined")  # arrives while queued
    gate.set()  # now the 201 comes back
    await h.settle()
    entry = h.entries()[0]
    assert (entry.state, entry.decision) == ("decided", "rejected")


async def test_nt3_unsent_request_is_dropped_after_30_minutes(make: Callable[..., Harness]) -> None:
    h = make([httpx.ConnectError("down")])
    await h.service.start()
    await h.bus.publish(TrayConnected(SESSION))
    await h.bus.publish(MORE_TIME)
    await h.until(lambda: len(h.answers) == 1)
    h.advance(29 * 60)
    await h.settle()
    assert len(h.answers) == 1
    h.advance(60)
    await h.until(lambda: len(h.answers) == 2)
    assert (h.answers[1].status, h.answers[1].reason_code) == ("rejected", "unsent")
    assert h.entries()[0].state == "decided"


async def test_nt3_unsent_age_ignores_the_wall_clock(make: Callable[..., Harness]) -> None:
    h = make([httpx.ConnectError("down")])
    await h.service.start()
    await h.bus.publish(TrayConnected(SESSION))
    await h.bus.publish(MORE_TIME)
    await h.until(lambda: len(h.answers) == 1)
    h.clock.w += timedelta(hours=5)  # the PC clock jumps forward; monotonic time does not move
    await h.settle()
    assert h.first_state() == "queued"
    h.clock.w -= timedelta(hours=10)  # and back again
    h.advance(29 * 60)
    await h.settle()
    assert h.first_state() == "queued"
    h.advance(60)
    await h.until(lambda: len(h.answers) == 2)
    assert h.answers[1].reason_code == "unsent"


async def test_nt3_request_made_before_trusted_time_starts_its_age_when_time_arrives(
    make: Callable[..., Harness],
) -> None:
    # The PC clock was 2 hours slow when the child asked. The first server time arrives one minute
    # later: the request must be 1 minute old, not 2 hours and 1 minute old (A3).
    h = make([httpx.ConnectError("down")], synced=False)
    await h.service.start()
    await h.bus.publish(TrayConnected(SESSION))
    await h.bus.publish(MORE_TIME)
    await h.until(lambda: len(h.answers) == 1)
    h.advance(31 * 60)
    await h.settle()
    assert h.first_state() == "queued"  # no trusted time yet, so nothing is dropped
    h.trusted.sync(START + timedelta(hours=2))  # the first server time: far from the local clock
    await h.bus.publish(ServerContact(START + timedelta(hours=2)))
    await h.settle()
    assert h.first_state() == "queued"  # its age starts now
    assert [a.status for a in h.answers] == ["pending"]
    h.advance(29 * 60)
    await h.settle()
    assert h.first_state() == "queued"
    h.advance(60)
    await h.until(lambda: len(h.answers) == 2)
    assert h.answers[1].reason_code == "unsent"


async def test_nt3_decided_request_waits_for_trusted_time_before_it_is_forgotten(make: Callable[..., Harness]) -> None:
    h = make(synced=False)
    await h.service.start()
    await h.bus.publish(TrayConnected(SESSION))
    await h.bus.publish(MORE_TIME)
    await h.until(lambda: len(h.answers) == 1)
    assert await h.service.decide(h.answers[0].request_id, "rejected", reason_code="declined")
    await h.until(lambda: len(h.answers) == 2)
    h.advance(3 * 3600)  # far past the replay window, but the clock is still not trusted
    await h.settle()
    assert len(h.entries()) == 1
    h.trusted.sync(START + timedelta(hours=3))
    await h.settle()
    assert len(h.entries()) == 1  # time arrived: the offer is stamped again from here
    h.advance(11 * 60)
    await h.until(lambda: h.entries() == [])


async def test_nt3_sent_request_expires_after_a_day(make: Callable[..., Harness]) -> None:
    h = make()
    await h.service.start()
    await h.bus.publish(TrayConnected(SESSION))
    await h.bus.publish(MORE_TIME)
    await h.until(lambda: h.first_state() == "sent")
    h.advance(23 * 3600)
    await h.settle()
    assert h.first_state() == "sent"
    h.advance(2 * 3600)
    await h.until(lambda: len(h.answers) == 2)
    assert (h.answers[1].status, h.answers[1].reason_code) == ("rejected", "expired")


async def test_nt3_sent_request_is_not_dropped_locally(make: Callable[..., Harness]) -> None:
    h = make()
    await h.service.start()
    await h.bus.publish(MORE_TIME)
    await h.until(lambda: h.first_state() == "sent")
    h.advance(3 * 3600)
    await h.settle()
    assert h.entries()[0].state == "sent"  # the server owns the expiry of what it has


# ---------------------------------------------------------------- unknown or repeated decisions


async def test_nt3_decide_ignores_unknown_and_already_decided_requests(make: Callable[..., Harness]) -> None:
    h = make()
    await h.service.start()
    await h.bus.publish(MORE_TIME)
    await h.until(lambda: len(h.answers) == 1)
    eid = h.answers[0].request_id
    assert not await h.service.decide(str(UUID(int=99)), "approved", minutes=5)
    assert await h.service.decide(eid, "approved", minutes=15)
    assert not await h.service.decide(eid, "rejected")  # a repeat never changes a decided request
    assert h.entries()[0].decision == "approved"


# ---------------------------------------------------------------- 2.6 logs


async def test_nt3_logs_contain_no_subject(make: Callable[..., Harness]) -> None:
    h = make([httpx.Response(503), httpx.Response(201, json={"status": "pending"})])
    await h.bus.publish(blocked("secret-game.test"))
    with capture_logs() as logs:
        await h.service.start()
        await h.bus.publish(wrong_block("secret-game.test"))
        await h.bus.publish(wrong_block("secret-game.test"))  # rate limited
        await h.bus.publish(wrong_block("https://secret-game.test/x"))  # malformed
        await h.bus.publish(MORE_TIME)  # carries the reason "homework"
        await h.until(lambda: len(h.server.bodies) >= 2)
        h.advance(2)
        await h.until(lambda: {e.state for e in h.entries()} == {"sent"} and len(h.entries()) == 2)
        await h.service.stop()
    assert logs
    for entry in logs:
        assert "secret-game" not in repr(entry)
        assert "homework" not in repr(entry)
    assert all(entry["log_level"] != "info" or "subject" not in entry for entry in logs)


# ---------------------------------------------------------------- review fixes (T-100)


def stored(number: int, **fields: object) -> StoredRequest:
    values: dict[str, object] = {
        "eid": str(UUID(int=1000 + number)),
        "child_id": CHILD,
        "kind": "wrong_block",
        "subject": f"s{number}.test",
        "state": "sent",
        "created_at": START,
    }
    values.update(fields)
    return StoredRequest.model_validate(values)


async def test_nt3_stored_subject_is_the_matched_rule_not_the_childs_text(make: Callable[..., Harness]) -> None:
    # P2: a subdomain would let free text such as "my-secret-text" into the stored and sent subject.
    h = make()
    rule = DomainRule("domain:rule.test", "games", RuleVerdict.BLOCK, "Parent", "rule.test")
    await h.activate_policy(rules=(rule,))
    await h.service.start()
    await h.bus.publish(wrong_block("my-secret-text.rule.test"))
    await h.until(lambda: len(h.server.bodies) == 1)
    assert h.server.bodies[0]["subject"] == "rule.test"
    assert h.entries()[0].subject == "rule.test"
    assert h.answers[0].subject == "rule.test"
    assert "my-secret-text" not in repr(h.entries()) + repr(h.server.bodies) + repr(h.answers)


async def test_nt3_subject_case_is_folded_before_the_checks(make: Callable[..., Harness]) -> None:
    # A5: "GAME.EXE" and "game.exe" are one subject; a capital letter is not a way round the limits.
    h = make()
    await h.bus.publish(AppBlocked("game.exe", "games", "app_blocked", "Parent"))
    await h.bus.publish(blocked("example.test"))
    await h.service.start()
    await h.bus.publish(wrong_block("GAME.EXE"))
    await h.until(lambda: len(h.answers) == 1)
    assert (h.answers[0].status, h.answers[0].subject) == ("pending", "game.exe")
    h.advance(30)
    await h.bus.publish(wrong_block("Game.Exe"))
    await h.until(lambda: len(h.answers) == 2)
    assert h.answers[1].reason_code == "rate_limited"  # the same subject is already pending
    h.advance(30)
    await h.bus.publish(wrong_block("Example.TEST"))
    await h.until(lambda: len(h.answers) == 3)
    assert (h.answers[2].status, h.answers[2].subject) == ("pending", "example.test")
    h.advance(30)
    await h.bus.publish(wrong_block("K.test"))  # the Kelvin sign lower-cases to a plain "k": still refused
    await h.settle()
    assert len(h.answers) == 3


async def test_nt3_server_reason_code_is_constrained(make: Callable[..., Harness]) -> None:
    # P3: the server's code is shown to the child and stored; only a short code may pass.
    h = make([httpx.Response(200, json={"status": "rejected", "reason_code": "Please Be Nice To Mom!"})])
    await h.service.start()
    await h.bus.publish(TrayConnected(SESSION))
    await h.bus.publish(MORE_TIME)
    await h.until(lambda: len(h.answers) == 2)
    assert h.answers[1].reason_code == "decided"
    assert h.entries()[0].reason_code == "decided"


async def test_nt3_full_queue_answers_a_valid_request_unavailable(make: Callable[..., Harness]) -> None:
    release = threading.Event()

    class BlockedStore(RequestStore):
        def save(self, requests: list[StoredRequest]) -> None:
            release.wait(timeout=3)
            super().save(requests)

    h = make(store_class=BlockedStore)
    await h.service.start()
    try:
        for _ in range(70):  # nobody dequeues while these are published, so the queue overflows
            await h.bus.publish(MORE_TIME)
        overflow = [a for a in h.answers if a.reason_code == "unavailable"]
        assert len(overflow) == 6 and all(a.status == "rejected" and a.session_id == SESSION for a in overflow)
        await h.bus.publish(replace(MORE_TIME, minutes=0))  # malformed stays silent, even on a full queue
        assert len([a for a in h.answers if a.reason_code == "unavailable"]) == 6
    finally:
        release.set()


async def test_nt3_tray_replay_survives_a_full_queue(make: Callable[..., Harness]) -> None:
    blocking = threading.Event()  # while set, a write waits for `release`
    entered = threading.Event()
    release = threading.Event()

    class GatedStore(RequestStore):
        def save(self, requests: list[StoredRequest]) -> None:
            if blocking.is_set():
                entered.set()
                release.wait(timeout=3)
            super().save(requests)

    h = make(store_class=GatedStore)
    await h.bus.publish(blocked("a.test"))
    await h.service.start()
    await h.bus.publish(MORE_TIME)
    await h.until(lambda: len(h.answers) == 1)  # stored, and the tray was told
    blocking.set()
    try:
        await h.bus.publish(wrong_block("a.test"))  # its write now blocks the intake task
        await h.until(entered.is_set)
        for _ in range(70):  # the queue fills up and overflows
            await h.bus.publish(MORE_TIME)
        await h.bus.publish(TrayConnected(3))  # the replay must not share that full queue
    finally:
        release.set()
    await h.until(lambda: any(a.session_id == 3 and a.kind == "more_time" and a.status == "pending" for a in h.answers))


async def test_nt3_failed_intake_job_answers_unavailable(make: Callable[..., Harness]) -> None:
    class BrokenStore(RequestStore):
        def save(self, requests: list[StoredRequest]) -> None:
            raise RuntimeError("unexpected")

    h = make(store_class=BrokenStore)
    await h.service.start()
    await h.bus.publish(MORE_TIME)
    await h.until(lambda: len(h.answers) == 1)
    assert (h.answers[0].status, h.answers[0].reason_code) == ("rejected", "unavailable")


async def test_nt3_offered_at_is_stamped_only_when_the_bridge_sent_it(make: Callable[..., Harness]) -> None:
    # A1: publishing the answer is not the same as a tray receiving it.
    h = make(offer_ok=False)
    await h.service.start()
    await h.bus.publish(TrayConnected(SESSION))
    await h.bus.publish(MORE_TIME)
    await h.until(lambda: len(h.answers) == 1)
    assert await h.service.decide(h.answers[0].request_id, "rejected", reason_code="declined")
    await h.until(lambda: len(h.answers) == 2)
    assert h.entries()[0].offered_at is None
    h.advance(11 * 60)
    await h.settle()
    assert len(h.entries()) == 1  # nobody saw it, so it is not forgotten
    h.offer_ok = True
    await h.bus.publish(TrayConnected(2))
    await h.until(lambda: len(h.answers) == 3)
    await h.until(lambda: h.entries()[0].offered_at is not None)


async def test_nt3_offer_for_another_session_is_not_counted(make: Callable[..., Harness]) -> None:
    h = make(offer_ok=False)
    await h.service.start()
    await h.bus.publish(TrayConnected(SESSION))
    await h.bus.publish(MORE_TIME)
    await h.until(lambda: len(h.answers) == 1)
    assert await h.service.decide(h.answers[0].request_id, "rejected", reason_code="declined")
    await h.bus.publish(RequestOffered(h.answers[0].request_id, 99))  # a tray that is not the current one
    await h.settle()
    assert h.entries()[0].offered_at is None


async def test_nt3_server_contact_keeps_retry_after_and_the_missing_route_wait(make: Callable[..., Harness]) -> None:
    # A2: reaching the server through the heartbeat says nothing about POST /requests.
    h = make([httpx.Response(429, headers={"Retry-After": "120"})])
    await h.service.start()
    await h.bus.publish(MORE_TIME)
    await h.until(lambda: len(h.server.bodies) == 1)
    await h.bus.publish(ServerContact(START))
    await h.settle()
    assert len(h.server.bodies) == 1
    h.advance(119)
    await h.bus.publish(ServerContact(START))
    await h.settle()
    assert len(h.server.bodies) == 1
    h.advance(1)
    await h.until(lambda: len(h.server.bodies) == 2)


async def test_nt3_server_contact_keeps_the_slow_wait_of_a_missing_route(make: Callable[..., Harness]) -> None:
    h = make([httpx.Response(404, text="Not Found")])
    await h.service.start()
    await h.bus.publish(MORE_TIME)
    await h.until(lambda: len(h.server.bodies) == 1)
    await h.bus.publish(ServerContact(START))
    await h.settle()
    assert len(h.server.bodies) == 1
    h.advance(60)
    await h.until(lambda: len(h.server.bodies) == 2)


async def test_nt3_huge_retry_after_is_capped_not_ignored(make: Callable[..., Harness]) -> None:
    # A8: "Retry-After: 99999999999" means "a long time", so wait the maximum (300 s), not zero.
    h = make([httpx.Response(429, headers={"Retry-After": "99999999999"})])
    await h.service.start()
    await h.bus.publish(MORE_TIME)
    await h.until(lambda: len(h.server.bodies) == 1)
    h.advance(299)
    await h.settle()
    assert len(h.server.bodies) == 1
    h.advance(1)
    await h.until(lambda: len(h.server.bodies) == 2)


def test_nt3_backoff_exponent_is_capped(tmp_path: Path) -> None:
    # A6: 2 ** 1024 does not fit a float; a request that fails for a very long time must keep backing off.
    clock = FakeClock(START)
    schedule = RetrySchedule(clock, lambda _low, high: high)
    for _ in range(2000):
        schedule.failed("e", DeliveryResult("retry"))
    assert not schedule.due("e")
    clock.advance(60)
    assert schedule.due("e")


class SaveCountingStore(RequestStore):
    """Allows the first write, then fails: the request is stored, every later change is refused."""

    def __init__(self, path: Path) -> None:
        super().__init__(path)
        self.saves = 0

    def save(self, requests: list[StoredRequest]) -> None:
        self.saves += 1
        if self.saves > 1:
            raise OSError("disk full")
        super().save(requests)


async def test_nt3_failed_write_of_a_refusal_does_not_repost_every_poll(make: Callable[..., Harness]) -> None:
    # A7: the final 422 could not be saved; the request must wait, not be sent again at every poll.
    h = make([httpx.Response(422, headers=PROBLEM, json={"title": "no"})], store_class=SaveCountingStore)
    await h.service.start()
    await h.bus.publish(MORE_TIME)
    await h.until(lambda: len(h.server.bodies) == 1)
    await h.settle()
    await h.settle()
    assert len(h.server.bodies) == 1


async def test_nt3_failed_write_of_an_unsent_drop_skips_the_delivery(make: Callable[..., Harness]) -> None:
    h = make([httpx.ConnectError("down")], store_class=SaveCountingStore)
    await h.service.start()
    await h.bus.publish(MORE_TIME)
    await h.until(lambda: len(h.server.bodies) == 1)
    h.advance(31 * 60)  # expired and also due again; the drop cannot be saved
    await h.settle()
    await h.settle()
    assert len(h.server.bodies) == 1


async def test_nt3_eviction_prefers_a_decided_request_a_tray_already_heard(make: Callable[..., Harness]) -> None:
    # P5b: a decision nobody has seen yet must outlive one the child already saw.
    h = make()
    unseen = stored(1, state="decided", decision="rejected", decided_at=START)
    seen = stored(2, state="decided", decision="rejected", decided_at=START, offered_at=START)
    fillers = [stored(number) for number in range(3, MAX_ENTRIES + 1)]
    h.store.save([unseen, seen, *fillers])
    await h.service.start()
    await h.bus.publish(MORE_TIME)
    await h.until(lambda: len(h.answers) == 1)
    eids = [entry.eid for entry in h.entries()]
    assert len(eids) == MAX_ENTRIES
    assert unseen.eid in eids and seen.eid not in eids
