"""Check the sync wire protocol and retry behavior. Owner: SV-Client · Task: T-014."""

from __future__ import annotations

import asyncio
import gzip
import json
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

import httpx
import pytest
from devkit.dev_server import DevServerState, create_app
from ogk_agent.modules.base import AgentContext
from ogk_agent.modules.sync_client import EventsRefused, HeartbeatStatus, SyncClient
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.platform.fake.secrets import FakeSecretStore
from ogk_agent.platform.ports import SecretErrorCode, SecretStoreError
from ogk_agent.service.bus_messages import PolicyReceived, PolicyRejected, ServerContact, StatusChanged
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.sync_api import InvalidResponse, SyncApi
from ogk_agent.service.sync_tls import PinMismatch
from ogk_agent.store.outbox import Outbox
from ogk_agent.store.tokens import RefreshUncertain, TokenStore
from ogk_core.domain.clock import TrustedTime
from ogk_core.domain.events import UsageEvent
from ogk_core.protocol.messages import EventBatch, Heartbeat, SignedEnvelope
from structlog.testing import capture_logs

DEVICE, CHILD, POLICY = (UUID(int=value) for value in (1, 2, 3))
TIME = datetime(2026, 10, 27, tzinfo=UTC)
ENVELOPE = SignedEnvelope(body={"version": 2}, kid="test", sig="signature")
COMMAND = SignedEnvelope(body={"kind": "lock"}, kid="test", sig="signature")


def answer(**fields: object) -> httpx.Response:
    return httpx.Response(200, json={"server_time": TIME.isoformat(), "latest_policy_version": 1, **fields})


@pytest.fixture
def outbox(tmp_path: Path) -> Iterator[Outbox]:
    # The fixture closes SQLite even if an assertion fails.
    box = Outbox(tmp_path / "outbox.db")
    try:
        yield box
    finally:
        box.close()


def api(client: httpx.AsyncClient) -> SyncApi:
    secrets = FakeSecretStore()
    secrets.save("refresh_token", b"initial")
    return SyncApi(client, TokenStore(secrets))


def http_client(handler: Callable[[httpx.Request], httpx.Response]) -> httpx.AsyncClient:
    def respond(request: httpx.Request) -> httpx.Response:
        assert request.headers["X-OGK-Agent"] == "1.0"
        if request.url.path == "/api/v1/token/refresh":
            return token_response()
        assert request.headers["Authorization"] == f"Bearer {jwt('first')}"
        return handler(request)

    return httpx.AsyncClient(
        base_url="https://server.example.test/api/v1/",
        transport=httpx.MockTransport(respond),
        headers={"X-OGK-Agent": "1.0"},
    )


def jwt(label: str) -> str:
    """A JWT-shaped access token (three base64url parts), which the shared TokenPair requires."""
    return f"{label}.claims.signature"


def rt(label: str) -> str:
    """A refresh token of the exact shape the server issues: 43 base64url characters."""
    return label.ljust(43, "x")


def token_response(access: str = "first", refresh: str = "next") -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "access_token": jwt(access),
            "refresh_token": rt(refresh),
            "access_expires_in": 60,
            "refresh_expires_in": 600,
        },
    )


async def ignore_command(envelope: SignedEnvelope) -> None:
    pass


def module(
    tmp_path: Path,
    api: SyncApi,
    outbox: Outbox,
    *,
    command_down: Callable[[], bool] = lambda: False,
    handle_command: Callable[[SignedEnvelope], Awaitable[None]] = ignore_command,
    status: Callable[[], HeartbeatStatus] = lambda: HeartbeatStatus("ACTIVE", 42, {"games": 20}, 1),
    sleep: Callable[[float], Awaitable[object]] = asyncio.sleep,
    uniform: Callable[[float, float], float] = lambda low, high: low,
) -> SyncClient:
    clock = FakeClock(TIME)
    ctx = AgentContext(clock, TrustedTime(clock), tmp_path)
    return SyncClient(
        EventBus(),
        ctx,
        api,
        outbox,
        device_id=DEVICE,
        agent_version="1.0",
        status=status,
        command_down=command_down,
        handle_command=handle_command,
        sleep=sleep,
        uniform=uniform,
    )


async def test_f4_6_heartbeat_bounded_flags_contact_and_policy(tmp_path: Path, outbox: Outbox) -> None:
    paths: list[str] = []
    commands: list[SignedEnvelope] = []
    events: list[object] = []

    def respond(request: httpx.Request) -> httpx.Response:
        paths.append(request.url.path)
        if request.url.path.endswith("/policy"):
            assert request.headers["If-None-Match"] == '"v1"'
            return httpx.Response(200, json=ENVELOPE.model_dump(mode="json"))
        body = Heartbeat.model_validate_json(request.content)
        assert len(request.content) <= 2048
        assert (body.device_id, body.state, body.used_today_sec, body.outbox_len) == (DEVICE, "ACTIVE", 42, 0)
        assert body.flags == ["clock_tamper", "tray_unavailable"]
        assert 0 < len(body.budget_used) <= 64
        return answer(
            latest_policy_version=2, pending_commands=[COMMAND.model_dump(mode="json")], next_heartbeat_sec=72
        )

    async def handle(command: SignedEnvelope) -> None:
        commands.append(command)

    async def collect(event: object) -> None:
        events.append(event)

    async with http_client(respond) as client:
        sync = module(
            tmp_path,
            api(client),
            outbox,
            handle_command=handle,
            status=lambda: HeartbeatStatus("ACTIVE", 42, {f"category_{i:03d}": i for i in range(400)}, 1),
        )
        sync.bus.subscribe(ServerContact, collect)
        sync.bus.subscribe(PolicyReceived, collect)
        await sync.bus.publish(StatusChanged(frozenset({"clock_tamper", "tray_unavailable", "other"}), None))
        assert await sync.sync_once() == 72
    assert paths == ["/api/v1/heartbeat", "/api/v1/policy"]
    assert events == [ServerContact(TIME), PolicyReceived(ENVELOPE, "server")]
    assert commands == [COMMAND]


async def test_f4_6_heartbeat_budget_entries_obey_both_limits(tmp_path: Path, outbox: Outbox) -> None:
    # In key order: 63 entries nearly fill the body, "b..." no longer fits, "c" is entry 64, "d" is one too many.
    filler = {f"a{i:022d}": 10_000 if i < 9 else 0 for i in range(63)}
    too_long = "b" * 32
    budgets = filler | {too_long: 86_400, "c": 0, "d": 0}
    inputs = iter((budgets, dict(reversed(budgets.items()))))
    bodies: list[bytes] = []

    def respond(request: httpx.Request) -> httpx.Response:
        bodies.append(request.content)
        return answer()

    async with http_client(respond) as client:
        sync = module(tmp_path, api(client), outbox, status=lambda: HeartbeatStatus("ACTIVE", 42, next(inputs), 1))
        await sync.sync_once()
        await sync.sync_once()
    assert bodies[0] == bodies[1]
    sent = Heartbeat.model_validate_json(bodies[0]).budget_used
    assert list(sent) == [*filler, "c"]
    # Show that each limit decided something: "d" had room, and "b..." in place of "c" did not.
    assert len(bodies[0]) + len(',"d":0') <= 2048
    assert len(bodies[0]) - len(',"c":0') + len(f',"{too_long}":86400') > 2048


@pytest.mark.parametrize(
    ("hint", "down", "delay"), [(None, False, 50), (15, True, 10), (1, False, 10), (500, False, 300)]
)
async def test_f4_6_heartbeat_interval_jitter(
    tmp_path: Path, outbox: Outbox, hint: int | None, down: bool, delay: int
) -> None:
    def respond(request: httpx.Request) -> httpx.Response:
        assert request.url.path.endswith("/heartbeat")
        return answer() if hint is None else answer(next_heartbeat_sec=hint)

    async with http_client(respond) as client:
        sync = module(tmp_path, api(client), outbox, command_down=lambda: down)
        assert await sync.sync_once() == delay


async def test_f4_6_304_no_policy_event(tmp_path: Path, outbox: Outbox) -> None:
    def respond(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/v1/policy"
        assert request.headers["If-None-Match"] == '"v1"'
        return httpx.Response(304)

    async with http_client(respond) as client:
        sync = module(tmp_path, api(client), outbox)

        async def unexpected(event: object) -> None:
            pytest.fail("304 must not publish a policy")

        sync.bus.subscribe(PolicyReceived, unexpected)
        await sync.fetch_policy()


def event(value: int) -> UsageEvent:
    return UsageEvent(
        eid=UUID(int=value),
        ts=TIME,
        device_id=DEVICE,
        child_id=CHILD,
        type="locked",
        subject="quota",
        duration_sec=0,
        policy_id=POLICY,
    )


async def test_f4_6_offline_sync_no_duplicates(tmp_path: Path, outbox: Outbox) -> None:
    for value in range(501):
        outbox.add(event(value))
    seen: set[str] = set()
    batches: list[list[str]] = []

    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/heartbeat"):
            return answer()
        assert request.url.path == "/api/v1/events:batch"
        ids = _sent_event_ids(request)
        batches.append(ids)
        accepted, duplicate = [eid for eid in ids if eid not in seen], [eid for eid in ids if eid in seen]
        seen.update(ids)
        if len(batches) == 1:
            # The server saved the rows but the connection died before the agent saw its answer.
            raise httpx.ReadError("connection_lost")
        return httpx.Response(200, json={"accepted": accepted, "duplicate": duplicate})

    async with http_client(respond) as client:
        sync = module(tmp_path, api(client), outbox)
        with pytest.raises(httpx.ReadError):
            await sync.sync_once()
        assert outbox.count() == 501
        await sync.sync_once()
    assert list(map(len, batches)) == [500, 500, 1]
    assert batches[0] == batches[1]
    assert len(seen) == 501
    assert outbox.count() == 0


async def test_f4_6_only_acknowledged_ids_in_the_sent_batch_are_deleted(tmp_path: Path, outbox: Outbox) -> None:
    for value in range(501):
        outbox.add(event(value))

    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/heartbeat"):
            return answer()
        return httpx.Response(200, json={"accepted": [str(UUID(int=0)), str(UUID(int=500))], "duplicate": []})

    async with http_client(respond) as client:
        await module(tmp_path, api(client), outbox).sync_once()
    assert outbox.count() == 500
    assert outbox.batch()[-1].eid == UUID(int=500)


def unauthorized_client(secrets: FakeSecretStore, requests: list[str]) -> httpx.AsyncClient:
    def respond(request: httpx.Request) -> httpx.Response:
        assert request.headers["X-OGK-Agent"] == "1.0"
        if request.url.path.endswith("/token/refresh"):
            presented = json.loads(request.content)["refresh_token"]
            requests.append(presented)
            return (
                token_response("first_access_secret", "rotated_refresh_secret")
                if presented == "first_refresh_secret"
                else token_response("second_access_secret", "saved_refresh_secret")
            )
        access = request.headers["Authorization"]
        requests.append(access)
        assert secrets.load("refresh_token") == (
            rt("rotated_refresh_secret").encode()
            if access == f"Bearer {jwt('first_access_secret')}"
            else rt("saved_refresh_secret").encode()
        )
        return httpx.Response(401, content=b"third_secret")

    return httpx.AsyncClient(
        base_url="https://server.example.test/api/v1/",
        transport=httpx.MockTransport(respond),
        headers={"X-OGK-Agent": "1.0"},
    )


async def test_f5_refresh_token_never_logged_or_retried_after_second_401(tmp_path: Path, outbox: Outbox) -> None:
    secrets = FakeSecretStore()
    secrets.save("refresh_token", b"first_refresh_secret")  # pragma: allowlist secret
    requests: list[str] = []

    parked: asyncio.Queue[float] = asyncio.Queue()

    async def sleep(delay: float) -> None:
        parked.put_nowait(delay)
        await asyncio.Future[None]()

    # Capture structlog entries directly; pytest caplog does not see structlog output.
    with capture_logs() as logs:
        async with unauthorized_client(secrets, requests) as client:
            sync = module(tmp_path, SyncApi(client, TokenStore(secrets)), outbox, sleep=sleep)
            await sync.start()
            try:
                await asyncio.wait_for(parked.get(), 2)
                assert (await sync.health()).code == "sync_unauthorized"
            finally:
                await sync.stop()

    assert requests == [
        "first_refresh_secret",  # pragma: allowlist secret
        f"Bearer {jwt('first_access_secret')}",  # pragma: allowlist secret
        rt("rotated_refresh_secret"),  # pragma: allowlist secret
        f"Bearer {jwt('second_access_secret')}",  # pragma: allowlist secret
    ]
    assert any(entry.get("event") == "sync_failed" and entry.get("code") == "sync_unauthorized" for entry in logs)
    assert all("secret" not in repr(entry) for entry in logs)


async def test_f5_pin_failure_backs_off_and_reports_flag_on_recovery(tmp_path: Path, outbox: Outbox) -> None:
    calls = 0
    delays: list[float] = []
    advanced: asyncio.Queue[None] = asyncio.Queue()
    waiting: asyncio.Queue[None] = asyncio.Queue()

    def respond(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise PinMismatch("tls_pin_mismatch")
        assert Heartbeat.model_validate_json(request.content).flags == ["tls_pin_mismatch"]
        return answer()

    async def sleep(delay: float) -> None:
        delays.append(delay)
        waiting.put_nowait(None)
        await advanced.get()

    async with http_client(respond) as client:
        sync = module(tmp_path, api(client), outbox, sleep=sleep)
        await sync.start()
        try:
            await asyncio.wait_for(waiting.get(), 2)
            assert (await sync.health()).code == "tls_pin_mismatch"
            advanced.put_nowait(None)
            await asyncio.wait_for(waiting.get(), 2)
            assert (await sync.health()).code == "ok"
        finally:
            await sync.stop()
    assert delays == [1, 10]


class OversizeBody(httpx.AsyncByteStream):
    async def __aiter__(self) -> AsyncIterator[bytes]:
        yield b"x" * (1024 * 1024)
        pytest.fail("reading continued after the heartbeat size limit")


async def test_f4_6_oversize_response_backs_off_without_contact(tmp_path: Path, outbox: Outbox) -> None:
    def respond(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=OversizeBody())

    parked: asyncio.Queue[float] = asyncio.Queue()

    async def sleep(delay: float) -> None:
        parked.put_nowait(delay)
        await asyncio.Future[None]()

    async with http_client(respond) as client:
        sync = module(tmp_path, api(client), outbox, sleep=sleep)

        async def unexpected(event: object) -> None:
            pytest.fail("an oversized response must not publish contact")

        sync.bus.subscribe(ServerContact, unexpected)
        await sync.start()
        try:
            assert await asyncio.wait_for(parked.get(), 2) == 1
            assert (await sync.health()).code == "sync_offline"
        finally:
            await sync.stop()


async def test_f4_6_channel_loss_interrupts_a_long_heartbeat_wait(tmp_path: Path, outbox: Outbox) -> None:
    down = False
    heartbeats = 0
    delays: asyncio.Queue[float] = asyncio.Queue()
    proceed: asyncio.Queue[None] = asyncio.Queue()

    async def sleep(delay: float) -> None:
        delays.put_nowait(delay)
        await proceed.get()

    def respond(request: httpx.Request) -> httpx.Response:
        nonlocal heartbeats
        heartbeats += 1
        return answer(next_heartbeat_sec=300)

    async with http_client(respond) as client:
        sync = module(tmp_path, api(client), outbox, command_down=lambda: down, sleep=sleep)
        await sync.start()
        try:
            assert await asyncio.wait_for(delays.get(), 2) == 10
            assert heartbeats == 1
            down = True
            proceed.put_nowait(None)
            assert await asyncio.wait_for(delays.get(), 2) == 10
            assert heartbeats == 2
        finally:
            await sync.stop()


async def test_f5_refresh_response_lost_does_not_replay_rotated_secret() -> None:
    secrets = FakeSecretStore()
    secrets.save("refresh_token", b"first")
    presented: list[str] = []

    def respond(request: httpx.Request) -> httpx.Response:
        secret = json.loads(request.content)["refresh_token"]
        presented.append(secret)
        if secret == "first":  # pragma: allowlist secret
            raise httpx.ReadError("refresh_response_lost")
        return token_response()

    async with httpx.AsyncClient(
        base_url="https://server.example.test/api/v1/", transport=httpx.MockTransport(respond)
    ) as client:
        sync_api = SyncApi(client, TokenStore(secrets))
        for _ in range(2):
            with pytest.raises(RefreshUncertain, match=r"^refresh_outcome_unknown$"):
                await sync_api.access()
        secrets.save("refresh_token", b"replacement")
        assert (await sync_api.access()).value == jwt("first")
    assert presented == ["first", "replacement"]


async def test_f5_connect_error_before_refresh_can_be_retried() -> None:
    presented: list[str] = []

    def respond(request: httpx.Request) -> httpx.Response:
        presented.append(json.loads(request.content)["refresh_token"])
        if len(presented) == 1:
            raise httpx.ConnectError("no_connection")
        return token_response()

    async with httpx.AsyncClient(
        base_url="https://server.example.test/api/v1/", transport=httpx.MockTransport(respond)
    ) as client:
        sync_api = api(client)
        with pytest.raises(httpx.ConnectError):
            await sync_api.access()
        assert (await sync_api.access()).value == jwt("first")
    assert presented == ["initial", "initial"]


async def test_f4_6_sync_matches_dev_server_wire_contract(tmp_path: Path, outbox: Outbox) -> None:
    state = DevServerState()
    _, refresh = state.register_device(DEVICE, CHILD)
    policy = state.publish_policy({"version": 2})
    command = state.issue_command(DEVICE, "lock")
    secrets = FakeSecretStore()
    secrets.save("refresh_token", refresh.encode("utf-8"))
    outbox.add(event(9))
    received: list[PolicyReceived] = []
    commands: list[SignedEnvelope] = []

    async def record_policy(policy: PolicyReceived) -> None:
        received.append(policy)

    async def record_command(envelope: SignedEnvelope) -> None:
        commands.append(envelope)

    async with httpx.AsyncClient(
        base_url="https://server.example.test/api/v1/",
        transport=httpx.ASGITransport(app=create_app(state)),
        headers={"X-OGK-Agent": "1.0"},
    ) as client:
        sync = module(tmp_path, SyncApi(client, TokenStore(secrets)), outbox, handle_command=record_command)
        sync.bus.subscribe(PolicyReceived, record_policy)
        assert await sync.sync_once() == 55

    assert list(state.seen_events) == [UUID(int=9)]
    assert outbox.count() == 0
    assert commands == [command]
    assert received == [PolicyReceived(policy, "server")]
    assert secrets.load("refresh_token") != refresh.encode("utf-8")


@pytest.mark.parametrize("status", [400, 403, 404, 429, 503])
async def test_f5_transient_refresh_status_is_retried_without_stopping_sync(status: int) -> None:
    """4xx (other than 401) and 503 mean no rotation happened, so the same token can be retried."""
    secrets = FakeSecretStore()
    secrets.save("refresh_token", b"initial")
    presented: list[str] = []

    def respond(request: httpx.Request) -> httpx.Response:
        presented.append(json.loads(request.content)["refresh_token"])
        if len(presented) == 1:
            return httpx.Response(status)
        return token_response()

    async with httpx.AsyncClient(
        base_url="https://server.example.test/api/v1/", transport=httpx.MockTransport(respond)
    ) as client:
        sync_api = SyncApi(client, TokenStore(secrets))
        with pytest.raises(httpx.HTTPStatusError):
            await sync_api.access()
        assert secrets.load("refresh_uncertain") is None
        assert (await sync_api.access()).value == jwt("first")
    assert presented == ["initial", "initial"]


@pytest.mark.parametrize(("status", "body"), [(500, b""), (502, b""), (504, b""), (200, b"{not-json")])
async def test_f5_uncertain_refresh_status_or_malformed_body_blocks_replay(status: int, body: bytes) -> None:
    """500/502/504 and malformed token bodies leave rotation uncertain and must not replay."""
    secrets = FakeSecretStore()
    secrets.save("refresh_token", b"initial")
    presented: list[str] = []

    def respond(request: httpx.Request) -> httpx.Response:
        presented.append(json.loads(request.content)["refresh_token"])
        return httpx.Response(status, content=body)

    async with httpx.AsyncClient(
        base_url="https://server.example.test/api/v1/", transport=httpx.MockTransport(respond)
    ) as client:
        sync_api = SyncApi(client, TokenStore(secrets))
        for _ in range(2):
            with pytest.raises(RefreshUncertain, match=r"^refresh_outcome_unknown$"):
                await sync_api.access()
    assert presented == ["initial"]
    assert secrets.load("refresh_uncertain") is not None


async def test_f5_refresh_answer_with_a_bad_token_shape_is_refused_and_stores_nothing() -> None:
    """The shared TokenPair rejects a refresh token that is not 43 base64url characters."""
    secrets = FakeSecretStore()
    secrets.save("refresh_token", b"initial")

    def respond(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "access_token": jwt("first"),
                "refresh_token": "too-short",  # pragma: allowlist secret
                "access_expires_in": 60,
                "refresh_expires_in": 600,
            },
        )

    async with httpx.AsyncClient(
        base_url="https://server.example.test/api/v1/",
        transport=httpx.MockTransport(respond),
        headers={"X-OGK-Agent": "1.0"},
    ) as client:
        sync_api = SyncApi(client, TokenStore(secrets))
        with pytest.raises(RefreshUncertain, match=r"^refresh_outcome_unknown$"):
            await sync_api.access()
    assert secrets.load("refresh_token") == b"initial"  # the old secret is kept, nothing new is stored


async def test_f5_uncertain_refresh_reports_sync_token_uncertain_health_code(tmp_path: Path, outbox: Outbox) -> None:
    """An uncertain refresh sets a dedicated health code so operators can tell it apart from offline."""
    parked: asyncio.Queue[float] = asyncio.Queue()

    async def sleep(delay: float) -> None:
        parked.put_nowait(delay)
        await asyncio.Future[None]()

    def respond(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500)

    with capture_logs() as logs:
        async with httpx.AsyncClient(
            base_url="https://server.example.test/api/v1/", transport=httpx.MockTransport(respond)
        ) as client:
            sync = module(tmp_path, api(client), outbox, sleep=sleep)
            await sync.start()
            try:
                await asyncio.wait_for(parked.get(), 2)
                assert (await sync.health()).code == "sync_token_uncertain"
            finally:
                await sync.stop()
    assert any(entry.get("event") == "sync_failed" and entry.get("code") == "sync_token_uncertain" for entry in logs)


async def test_f4_6_failing_policy_fetch_still_runs_commands_and_flushes_events(tmp_path: Path, outbox: Outbox) -> None:
    """A broken policy fetch must not block pending commands or queued event delivery."""
    outbox.add(event(1))
    order: list[str] = []
    commands: list[SignedEnvelope] = []

    def respond(request: httpx.Request) -> httpx.Response:
        order.append(request.url.path)
        if request.url.path.endswith("/heartbeat"):
            return answer(latest_policy_version=2, pending_commands=[COMMAND.model_dump(mode="json")])
        if request.url.path.endswith("/policy"):
            return httpx.Response(500)
        return httpx.Response(200, json={"accepted": [str(UUID(int=1))], "duplicate": []})

    async def handle(command: SignedEnvelope) -> None:
        order.append("command")
        commands.append(command)

    async with http_client(respond) as client:
        sync = module(tmp_path, api(client), outbox, handle_command=handle)
        with pytest.raises(httpx.HTTPStatusError):
            await sync.sync_once()

    assert order == ["/api/v1/heartbeat", "command", "/api/v1/policy", "/api/v1/events:batch"]
    assert commands == [COMMAND]
    assert outbox.count() == 0


async def test_f4_6_refused_policy_version_is_not_fetched_again_until_a_newer_one(
    tmp_path: Path, outbox: Outbox
) -> None:
    """The engine refused version 2 (bad signature), so refetching it every minute only wastes bandwidth."""
    latest = 2
    fetched: list[str] = []

    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/policy"):
            fetched.append(request.headers["If-None-Match"])
            return httpx.Response(200, json=ENVELOPE.model_dump(mode="json"))
        return answer(latest_policy_version=latest)

    async def refuse(_event: PolicyReceived) -> None:
        # Stands in for the policy engine: it answers a bad policy with PolicyRejected.
        await sync.bus.publish(PolicyRejected("bad_signature", None))

    async with http_client(respond) as client:
        sync = module(tmp_path, api(client), outbox)
        sync.bus.subscribe(PolicyReceived, refuse)
        await sync.sync_once()
        await sync.sync_once()  # same refused version: no second fetch
        assert fetched == ['"v1"']
        latest = 3
        await sync.sync_once()  # a newer version is fetched again
        assert fetched == ['"v1"', '"v1"']


async def test_f4_6_rejection_outside_a_fetch_does_not_block_the_next_fetch(tmp_path: Path, outbox: Outbox) -> None:
    """A rejection published outside our own fetch (for example from the cache at start) must not block a fetch."""
    fetched: list[str] = []

    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/policy"):
            fetched.append(request.url.path)
            return httpx.Response(200, json=ENVELOPE.model_dump(mode="json"))
        return answer(latest_policy_version=2)

    async with http_client(respond) as client:
        sync = module(tmp_path, api(client), outbox)
        await sync.bus.publish(PolicyRejected("expired_cache", 2))
        await sync.sync_once()
    assert len(fetched) == 1


async def test_f4_6_rejection_while_the_policy_get_is_pending_does_not_block_the_next_fetch(
    tmp_path: Path, outbox: Outbox
) -> None:
    """A cache rejection that lands while the GET is still in flight must not be blamed on the new version."""
    entered, release = asyncio.Event(), asyncio.Event()
    fetched: list[str] = []

    async def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/token/refresh"):
            return token_response()
        if request.url.path.endswith("/policy"):
            fetched.append(request.url.path)
            entered.set()
            await release.wait()
            return httpx.Response(200, json=ENVELOPE.model_dump(mode="json"))
        return answer(latest_policy_version=2)

    async with httpx.AsyncClient(
        base_url="https://server.example.test/api/v1/",
        transport=httpx.MockTransport(respond),
        headers={"X-OGK-Agent": "1.0"},
    ) as client:
        sync = module(tmp_path, api(client), outbox)
        first_round = asyncio.create_task(sync.sync_once())
        await entered.wait()
        await sync.bus.publish(PolicyRejected("expired_cache", 2))  # e.g. the engine restarted meanwhile
        release.set()
        await first_round
        await sync.sync_once()  # version 2 was never refused by a server policy, so it is fetched again
    assert len(fetched) == 2


async def test_f4_6_refusal_uses_the_rejected_version_not_the_advertised_one(tmp_path: Path, outbox: Outbox) -> None:
    """The heartbeat said v2 but the answer was v3 and was refused: v3 must not be refetched."""
    latest = 2
    fetched: list[int] = []

    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/policy"):
            fetched.append(latest)
            return httpx.Response(200, json=ENVELOPE.model_dump(mode="json"))
        return answer(latest_policy_version=latest)

    async def refuse(_event: PolicyReceived) -> None:
        await sync.bus.publish(PolicyRejected("bad_signature", 3))

    async with http_client(respond) as client:
        sync = module(tmp_path, api(client), outbox)
        sync.bus.subscribe(PolicyReceived, refuse)
        await sync.sync_once()
        latest = 3
        await sync.sync_once()  # v3 was refused already
        assert fetched == [2]
        latest = 4
        await sync.sync_once()
        assert fetched == [2, 4]


async def test_f5_stop_waits_for_in_flight_refresh_to_save_new_token(tmp_path: Path, outbox: Outbox) -> None:
    """Stopping SyncClient waits for an active token refresh so the new secret is not lost."""
    secrets = FakeSecretStore()
    secrets.save("refresh_token", b"initial")
    entered, release = asyncio.Event(), asyncio.Event()

    async def respond(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/v1/token/refresh"
        entered.set()
        await release.wait()
        return token_response("next_access", "next_refresh")  # pragma: allowlist secret

    async with httpx.AsyncClient(
        base_url="https://server.example.test/api/v1/",
        transport=httpx.MockTransport(respond),
        headers={"X-OGK-Agent": "1.0"},
    ) as client:
        sync = module(tmp_path, SyncApi(client, TokenStore(secrets)), outbox)
        await sync.start()
        await asyncio.wait_for(entered.wait(), 2)
        stop_task = asyncio.create_task(sync.stop())
        await asyncio.sleep(0)
        assert not stop_task.done()
        release.set()
        await asyncio.wait_for(stop_task, 2)

    assert secrets.load("refresh_token") == rt("next_refresh").encode()
    assert secrets.load("refresh_uncertain") is None


async def test_refresh_during_a_fetch_requests_another_fetch(
    tmp_path: Path, outbox: Outbox, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: asyncio.Queue[None] = asyncio.Queue()
    release = asyncio.Event()

    async def fetch() -> None:
        calls.put_nowait(None)
        await release.wait()

    async with http_client(lambda _request: answer()) as client:
        sync = module(tmp_path, api(client), outbox)
        monkeypatch.setattr(sync, "fetch_policy", fetch)
        await sync.start()
        try:
            sync.request_policy_refresh()
            await asyncio.wait_for(calls.get(), 1)
            sync.request_policy_refresh()
            release.set()
            await asyncio.wait_for(calls.get(), 1)
        finally:
            await sync.stop()
        sync.request_policy_refresh()
        await asyncio.sleep(0)
        assert calls.empty()


class _FailingSecretStore(FakeSecretStore):
    """A secret store that fails like DPAPI does, for one operation and optionally a limited number of times.

    `attempts` counts the calls that matched, so a test can prove the sync loop tried again.
    """

    def __init__(
        self, code: SecretErrorCode, *, operation: str, name: str | None = None, failures: int | None = None
    ) -> None:
        super().__init__()
        self._code, self._operation, self._name, self._failures = code, operation, name, failures
        self.attempts = 0

    def _check(self, operation: str, name: str) -> None:
        if operation != self._operation or (self._name is not None and name != self._name):
            return
        self.attempts += 1
        if self._failures is None or self.attempts <= self._failures:
            raise SecretStoreError(self._code)

    def load(self, name: str) -> bytes | None:
        self._check("load", name)
        return super().load(name)

    def save(self, name: str, value: bytes) -> None:
        self._check("save", name)
        super().save(name, value)


def _backoff_sleep() -> tuple[list[float], asyncio.Event, Callable[[float], Awaitable[None]]]:
    """A `sleep` that lets the first wait pass at once and parks on the second, so a test sees two attempts."""
    delays: list[float] = []
    second = asyncio.Event()

    async def sleep(delay: float) -> None:
        delays.append(delay)
        if len(delays) == 1:
            return
        second.set()
        await asyncio.Future[None]()

    return delays, second, sleep


@pytest.mark.parametrize("code", ["secret_decrypt_failed", "secret_read_failed"])
async def test_f4_6_unreadable_secret_store_backs_off_instead_of_ending_the_sync_loop(
    tmp_path: Path, outbox: Outbox, code: SecretErrorCode
) -> None:
    """A secret store that cannot be read is a local fault. The loop keeps its backoff and tries again.

    Before the fix a SecretStoreError escaped `_run`, so the task died, the backoff was skipped and the
    Supervisor restarted the module every 30 s with a misleading `sync_offline` code.
    """
    store = _FailingSecretStore(code, operation="load")
    delays, second_wait, sleep = _backoff_sleep()
    with capture_logs() as logs:
        async with http_client(lambda _request: answer()) as client:
            sync = module(tmp_path, SyncApi(client, TokenStore(store)), outbox, sleep=sleep)
            await sync.start()
            try:
                await asyncio.wait_for(second_wait.wait(), 2)
                report = await sync.health()
                assert (report.ok, report.code) == (True, "sync_secret_unavailable")
            finally:
                await sync.stop()
    assert delays == [1, 2]  # the backoff grows, so the loop really went round a second time
    assert store.attempts == 2
    failed = [entry for entry in logs if entry.get("event") == "sync_failed"]
    assert [entry["code"] for entry in failed] == ["sync_secret_unavailable"] * 2


async def test_f4_6_failed_save_of_a_rotated_token_is_retried_without_a_second_refresh(
    tmp_path: Path, outbox: Outbox
) -> None:
    """The server already rotated the token, so only the save is retried. A second refresh could revoke the device."""
    store = _FailingSecretStore("secret_write_failed", operation="save", name="refresh_token", failures=1)
    FakeSecretStore.save(store, "refresh_token", b"initial")  # seeding must not use up the injected failure
    refreshes: list[str] = []

    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/token/refresh"):
            refreshes.append("refresh")
            return token_response()
        return answer()

    delays, second_wait, sleep = _backoff_sleep()
    async with httpx.AsyncClient(
        base_url="https://server.example.test/api/v1/",
        transport=httpx.MockTransport(respond),
        headers={"X-OGK-Agent": "1.0"},
    ) as client:
        sync = module(tmp_path, SyncApi(client, TokenStore(store)), outbox, sleep=sleep)
        await sync.start()
        try:
            await asyncio.wait_for(second_wait.wait(), 2)
            assert (await sync.health()).code == "ok"  # the retry saved the token and the heartbeat went through
        finally:
            await sync.stop()
    assert delays[0] == 1
    assert refreshes == ["refresh"]
    assert store.load("refresh_token") == rt("next").encode()
    assert store.load("refresh_uncertain") is None


async def test_f4_6_policy_refresh_survives_an_unreadable_secret_store(tmp_path: Path, outbox: Outbox) -> None:
    """The policy refresh task logs the fault and still serves the next request, so it does not end."""
    store = _FailingSecretStore("secret_decrypt_failed", operation="load")

    async def failures_logged(logs: list[dict[str, object]], count: int) -> None:
        for _ in range(200):
            if sum(entry.get("event") == "policy_refresh_failed" for entry in logs) >= count:
                return
            await asyncio.sleep(0)
        raise AssertionError("policy_refresh_failed was not logged")

    async with http_client(lambda _request: answer()) as client:
        sync = module(tmp_path, SyncApi(client, TokenStore(store)), outbox, sleep=lambda _delay: asyncio.Future())
        with capture_logs() as logs:
            await sync.start()
            try:
                sync.request_policy_refresh()
                await failures_logged(logs, 1)
                sync.request_policy_refresh()  # the same task must wake up again
                await failures_logged(logs, 2)
                report = await sync.health()
                assert (report.ok, report.code) == (True, "sync_secret_unavailable")
            finally:
                await sync.stop()
    refused = [entry for entry in logs if entry.get("event") == "policy_refresh_failed"]
    assert [entry["code"] for entry in refused] == ["sync_secret_unavailable"] * 2


def _sent_event_ids(request: httpx.Request) -> list[str]:
    raw = request.content
    if request.headers.get("Content-Encoding") == "gzip":
        raw = gzip.decompress(raw)
    return [str(entry.eid) for entry in EventBatch.model_validate_json(raw).events]


async def test_t102_rejected_rows_are_deleted_and_the_queue_moves_on(tmp_path: Path, outbox: Outbox) -> None:
    """A full batch of refused rows must leave room for the next rows."""
    for value in range(502):
        outbox.add(event(value))
    batches: list[list[str]] = []

    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/heartbeat"):
            return answer()
        ids = _sent_event_ids(request)
        batches.append(ids)
        if len(batches) == 1:
            return httpx.Response(200, json={"accepted": [], "duplicate": [], "rejected": ids})
        return httpx.Response(200, json={"accepted": ids[:1], "duplicate": ids[1:]})

    with capture_logs() as logs:
        async with http_client(respond) as client:
            await module(tmp_path, api(client), outbox).sync_once()
    assert batches == [[str(UUID(int=i)) for i in range(500)], [str(UUID(int=i)) for i in (500, 501)]]
    assert outbox.count() == 0
    assert logs == [{"event": "sync_events_rejected", "log_level": "info", "count": 500}]


async def test_t102_receipt_eids_that_were_not_sent_are_ignored(tmp_path: Path, outbox: Outbox) -> None:
    """A receipt may only remove IDs that this request carried."""
    for value in range(501):
        outbox.add(event(value))

    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/heartbeat"):
            return answer()
        return httpx.Response(
            200,
            json={"accepted": [], "duplicate": [], "rejected": [str(UUID(int=i)) for i in (0, 500)]},
        )

    with capture_logs() as logs:
        async with http_client(respond) as client:
            await module(tmp_path, api(client), outbox).sync_once()
    assert [entry.eid.int for entry in outbox.batch()] == list(range(1, 501))
    assert logs == [{"event": "sync_events_rejected", "log_level": "info", "count": 1}]


async def test_t102_receipt_without_rejected_still_works(tmp_path: Path, outbox: Outbox) -> None:
    """Older servers can still finish a batch with only accepted and duplicate IDs."""
    outbox.add(event(1))
    outbox.add(event(2))

    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/heartbeat"):
            return answer()
        ids = _sent_event_ids(request)
        return httpx.Response(200, json={"accepted": ids[:1], "duplicate": ids[1:]})

    with capture_logs() as logs:
        async with http_client(respond) as client:
            await module(tmp_path, api(client), outbox).sync_once()
    assert outbox.count() == 0
    assert logs == []


async def _assert_events_backoff(
    tmp_path: Path,
    outbox: Outbox,
    reply: Callable[[], httpx.Response],
    code: str,
) -> None:
    delays, second_wait, sleep = _backoff_sleep()

    def respond(request: httpx.Request) -> httpx.Response:
        return answer() if request.url.path.endswith("/heartbeat") else reply()

    async with http_client(respond) as client:
        sync = module(tmp_path, api(client), outbox, sleep=sleep)
        await sync.start()
        try:
            await asyncio.wait_for(second_wait.wait(), 2)
            assert (await sync.health()).code == code
        finally:
            await sync.stop()
    assert delays == [1, 2]
    assert [entry.eid for entry in outbox.batch()] == [event(1).eid]


@pytest.mark.parametrize("status", [400, 403, 415])
async def test_t102_other_4xx_drops_nothing_and_reports_sync_events_refused(
    tmp_path: Path, outbox: Outbox, status: int
) -> None:
    """A plain batch can be refused without deleting rows or reporting an outage."""
    outbox.add(event(1))
    await _assert_events_backoff(tmp_path, outbox, lambda: httpx.Response(status), "sync_events_refused")


@pytest.mark.parametrize("status", [204, 302, 304])
async def test_t102_unexpected_2xx_is_an_invalid_response(tmp_path: Path, outbox: Outbox, status: int) -> None:
    """An event upload needs a 200 receipt, even when another status normally means success."""
    outbox.add(event(1))

    def respond(request: httpx.Request) -> httpx.Response:
        return answer() if request.url.path.endswith("/heartbeat") else httpx.Response(status)

    async with http_client(respond) as client:
        with pytest.raises(InvalidResponse, match=r"^events_status$"):
            await module(tmp_path, api(client), outbox).sync_once()
    await _assert_events_backoff(tmp_path, outbox, lambda: httpx.Response(status), "sync_offline")


@pytest.mark.parametrize("failure", ["server", "network"])
async def test_t102_server_and_network_errors_still_report_sync_offline(
    tmp_path: Path, outbox: Outbox, failure: str
) -> None:
    """Server and connection failures keep the queued event for the next round."""
    outbox.add(event(1))

    def reply() -> httpx.Response:
        if failure == "network":
            raise httpx.ReadError("connection_lost")
        return httpx.Response(503)

    await _assert_events_backoff(tmp_path, outbox, reply, "sync_offline")


def _accept_events(ids: list[str]) -> httpx.Response:
    return httpx.Response(200, json={"accepted": ids, "duplicate": []})


async def test_t102_413_halves_and_keeps_the_size_until_the_outbox_empties(tmp_path: Path, outbox: Outbox) -> None:
    """Keep using the working size until the backlog drains, then start at 500 again."""
    for value in range(750):
        outbox.add(event(value))
    sizes: list[int] = []

    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/heartbeat"):
            return answer()
        ids = _sent_event_ids(request)
        sizes.append(len(ids))
        if len(sizes) == 1:
            return httpx.Response(413)
        return _accept_events(ids)

    async with http_client(respond) as client:
        sync = module(tmp_path, api(client), outbox)
        await sync.sync_once()
        assert outbox.count() == 0
        for value in range(750, 1250):
            outbox.add(event(value))
        await sync.sync_once()
    assert sizes == [500, 250, 250, 250, 500]
    assert outbox.count() == 0


async def test_t102_413_with_a_non_json_body_still_halves(tmp_path: Path, outbox: Outbox) -> None:
    """A proxy can send HTML, so the status alone must be enough to reduce the batch."""
    for value in range(3):
        outbox.add(event(value))
    sizes: list[int] = []

    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/heartbeat"):
            return answer()
        ids = _sent_event_ids(request)
        sizes.append(len(ids))
        if len(ids) > 1:
            return httpx.Response(413, text="<html>Too large</html>")
        return _accept_events(ids)

    async with http_client(respond) as client:
        await module(tmp_path, api(client), outbox).sync_once()
    assert sizes == [3, 1, 1, 1]
    assert outbox.count() == 0


async def test_t102_413_on_one_row_drops_nothing_and_reports_sync_events_refused(
    tmp_path: Path, outbox: Outbox
) -> None:
    """A size refusal never discards the last row and still uses normal backoff."""
    outbox.add(event(1))
    with pytest.raises(EventsRefused, match=r"^batch_too_large$"):
        async with http_client(
            lambda request: answer() if request.url.path.endswith("/heartbeat") else httpx.Response(413)
        ) as client:
            await module(tmp_path, api(client), outbox).sync_once()
    await _assert_events_backoff(tmp_path, outbox, lambda: httpx.Response(413), "sync_events_refused")


async def test_t102_422_with_row_indexes_drops_exactly_those_rows(tmp_path: Path, outbox: Outbox) -> None:
    """Duplicate indexes still remove only the specific rows the server named."""
    for value in range(4):
        outbox.add(event(value))
    batches: list[list[str]] = []

    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/heartbeat"):
            return answer()
        ids = _sent_event_ids(request)
        batches.append(ids)
        if str(event(1).eid) in ids:
            return _invalid_events(*(["body", "events", i, "type"] for i in (1, 1, 3)))
        return _accept_events(ids)

    async with http_client(respond) as client:
        await module(tmp_path, api(client), outbox).sync_once()
    original = [str(UUID(int=i)) for i in range(4)]
    assert batches == [original, original, [str(UUID(int=i)) for i in (0, 2)]]
    assert outbox.count() == 0


def _invalid_events(*locations: list[object]) -> httpx.Response:
    return httpx.Response(422, json={"errors": [{"loc": loc} for loc in locations]})


@pytest.mark.parametrize(
    "body",
    [
        b'{"errors":[{"loc":["body","events",2]}]}',
        b'{"errors":[{"loc":["body","events",-1]}]}',
        b'{"errors":[{"loc":["body","events",true]}]}',
        b'{"errors":[{"loc":["query","events",1]}]}',
        b'{"errors":[{"loc":["body","events",1.0]}]}',
        b'{"errors":[{"loc":["body","events","1"]}]}',
        b'["unexpected"]',
        b'{"errors":[null,{"loc":3}]}',
        b"<html>Invalid batch</html>",
    ],
)
async def test_t102_422_bad_indexes_fall_back_to_halving(tmp_path: Path, outbox: Outbox, body: bytes) -> None:
    """Only valid integer positions may bypass the search."""
    outbox.add(event(0))
    outbox.add(event(1))
    batches: list[list[str]] = []
    broken = str(event(1).eid)

    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/heartbeat"):
            return answer()
        ids = _sent_event_ids(request)
        batches.append(ids)
        return httpx.Response(422, content=body) if broken in ids else _accept_events(ids)

    async with http_client(respond) as client:
        await module(tmp_path, api(client), outbox).sync_once()
    good = str(event(0).eid)
    assert batches == [[good, broken], [good], [broken]]
    assert outbox.count() == 0


async def test_t102_422_without_index_isolates_the_row_by_halving(tmp_path: Path, outbox: Outbox) -> None:
    """Good rows are acknowledged as the search narrows to the broken row."""
    for value in range(8):
        outbox.add(event(value))
    batches: list[list[int]] = []
    stored: list[int] = []

    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/heartbeat"):
            return answer()
        ids = _sent_event_ids(request)
        values = [UUID(eid).int for eid in ids]
        batches.append(values)
        if 6 in values:
            return _invalid_events(["body", "events"])
        stored.extend(values)
        return _accept_events(ids)

    async with http_client(respond) as client:
        await module(tmp_path, api(client), outbox).sync_once()
    assert batches == [list(range(8))] * 2 + [[0, 1, 2, 3], [4, 5, 6, 7], [4, 5], [6, 7], [6], [7]]
    assert stored == [0, 1, 2, 3, 4, 5, 7]
    assert outbox.count() == 0


async def test_t102_422_search_ends_when_the_broken_row_is_evicted(tmp_path: Path, outbox: Outbox) -> None:
    """Once all original rows leave the queue, there is no old batch left to search."""
    for value in range(2):
        outbox.add(event(value))
    sizes: list[int] = []
    search_ends: list[str | None] = []

    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/heartbeat"):
            return answer()
        ids = _sent_event_ids(request)
        sizes.append(len(ids))
        search_ends.append(sync._flush.search_end)
        if len(sizes) == 1:
            # Mimic the oldest rows leaving the queue while the request is in flight.
            outbox.delete(ids)
            outbox.add(event(2))
            outbox.add(event(3))
            return _invalid_events(["body", "events"])
        return _accept_events(ids)

    async with http_client(respond) as client:
        sync = module(tmp_path, api(client), outbox)
        await sync.sync_once()
    # The search ended without isolating a row, so the halved limit must not throttle the rows behind it.
    assert sizes == [2, 2]
    assert search_ends == [None, None]
    assert sync._flush.limit == 500


async def test_t102_rows_added_during_a_search_wait_until_it_ends(tmp_path: Path, outbox: Outbox) -> None:
    """A newer row sorts after the failing batch, so it cannot enter the search window or move the broken row."""
    for value in range(4):
        outbox.add(event(value))
    batches: list[list[int]] = []

    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/heartbeat"):
            return answer()
        ids = _sent_event_ids(request)
        values = [UUID(eid).int for eid in ids]
        batches.append(values)
        if len(batches) == 1:
            outbox.add(event(9))  # recorded while the first request is in flight
        if 3 in values:
            return _invalid_events(["body", "events"])
        return _accept_events(ids)

    async with http_client(respond) as client:
        await module(tmp_path, api(client), outbox).sync_once()
    # The first request is gzipped and retried plain once (gzip not yet confirmed); then the search narrows.
    assert batches == [[0, 1, 2, 3], [0, 1, 2, 3], [0, 1], [2, 3], [2], [3], [9]]
    assert outbox.count() == 0


async def test_t102_413_during_a_search_keeps_the_search_and_the_smaller_size(tmp_path: Path, outbox: Outbox) -> None:
    """A 413 lowers the size limit but must not end the search for the broken row."""
    for value in range(8):
        outbox.add(event(value))
    batches: list[list[int]] = []
    stored: list[int] = []

    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/heartbeat"):
            return answer()
        ids = _sent_event_ids(request)
        values = [UUID(eid).int for eid in ids]
        batches.append(values)
        if len(values) == 4:
            return httpx.Response(413, text="<html>too large</html>")
        if 6 in values:
            return _invalid_events(["body", "events"])
        stored.extend(values)
        return _accept_events(ids)

    async with http_client(respond) as client:
        sync = module(tmp_path, api(client), outbox)
        await sync.sync_once()
    assert batches == [list(range(8))] * 2 + [[0, 1, 2, 3], [0, 1], [2, 3], [4, 5], [6, 7], [6], [7]]
    assert stored == [0, 1, 2, 3, 4, 5, 7]
    assert sync._flush.limit == 500  # the outbox is empty again, so the limits reset


async def test_t102_plain_422_before_any_gzip_drops_the_broken_row(tmp_path: Path, outbox: Outbox) -> None:
    """A one-row plain request can establish that the row itself is invalid."""
    outbox.add(event(1))
    posts: list[str | None] = []

    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/heartbeat"):
            return answer()
        posts.append(request.headers.get("Content-Encoding"))
        return _invalid_events(["body", "events"])

    async with http_client(respond) as client:
        sync = module(tmp_path, api(client), outbox)
        await sync.sync_once()
    assert posts == [None]
    assert outbox.count() == 0
    assert sync._flush.gzip_enabled


async def test_t102_at_most_ten_batches_per_round(tmp_path: Path, outbox: Outbox) -> None:
    """Size retries count against the same round limit as successful uploads."""
    for value in range(20):
        outbox.add(event(value))
    sizes: list[int] = []

    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/heartbeat"):
            return answer()
        ids = _sent_event_ids(request)
        sizes.append(len(ids))
        return _accept_events(ids) if len(ids) == 1 else httpx.Response(413)

    async with http_client(respond) as client:
        sync = module(tmp_path, api(client), outbox)
        await sync.sync_once()
        assert sizes == [20, 10, 5, 2, *([1] * 6)]
        assert outbox.count() == 14
        await sync.sync_once()
    assert sizes[10:] == [1] * 10
    assert outbox.count() == 4


async def test_t102_drop_and_reject_logs_carry_counts_only(tmp_path: Path, outbox: Outbox) -> None:
    """Support logs identify the outcome and count without exposing any event fields."""
    for value in range(2):
        outbox.add(event(value))

    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/heartbeat"):
            return answer()
        ids = _sent_event_ids(request)
        if len(ids) == 2:
            return _invalid_events(["body", "events", 0])
        return httpx.Response(200, json={"accepted": [], "duplicate": [], "rejected": ids})

    with capture_logs() as logs:
        async with http_client(respond) as client:
            await module(tmp_path, api(client), outbox).sync_once()
    assert logs == [
        {"event": "sync_event_dropped", "log_level": "warning", "code": "invalid_request", "count": 1},
        {"event": "sync_events_rejected", "log_level": "info", "count": 1},
    ]


async def test_t102_event_auth_retry_also_counts_toward_the_round_budget(tmp_path: Path, outbox: Outbox) -> None:
    """A 401 on the tenth upload leaves the row queued for the next round."""
    for value in range(20):
        outbox.add(event(value))
    statuses: list[int] = []
    refreshes: list[str] = []

    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/token/refresh"):
            refreshes.append(request.url.path)
            return token_response(f"access{len(refreshes)}")
        if request.url.path.endswith("/heartbeat"):
            return answer()
        ids = _sent_event_ids(request)
        status = 401 if len(statuses) == 9 else 413 if len(ids) > 1 else 200
        statuses.append(status)
        if status == 200:
            return _accept_events(ids)
        return httpx.Response(status)

    async with httpx.AsyncClient(
        base_url="https://server.example.test/api/v1/", transport=httpx.MockTransport(respond)
    ) as client:
        sync = module(tmp_path, api(client), outbox)
        await sync.sync_once()
        assert statuses == [413] * 4 + [200] * 5 + [401]
        assert outbox.count() == 15
        await sync.sync_once()
    assert statuses[10:] == [200] * 10
    assert len(refreshes) == 2
    assert outbox.count() == 5


@pytest.mark.parametrize("code", ["rate_limited", "event_quota_exceeded"])
async def test_t102_429_defers_events_but_not_the_heartbeat(tmp_path: Path, outbox: Outbox, code: str) -> None:
    """Commands and policy still run during the event-only wait."""
    outbox.add(event(1))
    paths: list[str] = []
    commands: list[SignedEnvelope] = []

    def respond(request: httpx.Request) -> httpx.Response:
        path = request.url.path.rsplit("/", 1)[-1]
        paths.append(path)
        if path == "heartbeat":
            return answer(latest_policy_version=2, pending_commands=[COMMAND.model_dump(mode="json")])
        if path == "policy":
            return httpx.Response(304)
        if paths.count("events:batch") == 1:
            return httpx.Response(429, json={"code": code}, headers={"Retry-After": "30"})
        return _accept_events(_sent_event_ids(request))

    async def handle(command: SignedEnvelope) -> None:
        commands.append(command)

    async with http_client(respond) as client:
        sync = module(tmp_path, api(client), outbox, handle_command=handle, uniform=lambda low, high: high)
        clock = sync.ctx.clock
        assert isinstance(clock, FakeClock)
        await sync.sync_once()
        clock.advance(35)
        await sync.sync_once()
        assert paths == ["heartbeat", "policy", "events:batch", "heartbeat", "policy"]
        assert outbox.count() == 1
        clock.advance(1)
        await sync.sync_once()
    assert paths[-3:] == ["heartbeat", "policy", "events:batch"]
    assert commands == [COMMAND] * 3
    assert outbox.count() == 0


@pytest.mark.parametrize(
    ("header", "delay"),
    [
        ("86399", 86_400),
        ("9" * 5000, 86_400),
        ("0", 1),
        ("0060", 72),
        (None, 72),
        ("60.0", 72),
        ("+60", 72),
        (" 60 ", 72),
        ("Wed, 21 Oct 2015 07:28:00 GMT", 72),
    ],
    ids=["near-cap", "huge", "floor", "leading-zeroes", "missing", "decimal", "signed", "spaces", "date"],
)
async def test_t102_retry_after_is_clamped_after_jitter(
    tmp_path: Path, outbox: Outbox, header: str | None, delay: int
) -> None:
    """Only integer seconds are accepted, and jitter must fit inside the final cap."""
    outbox.add(event(1))
    posts: list[float] = []

    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/heartbeat"):
            return answer()
        posts.append(clock.monotonic())
        if len(posts) == 1:
            headers = {} if header is None else {"Retry-After": header}
            return httpx.Response(429, headers=headers)
        return _accept_events(_sent_event_ids(request))

    async with http_client(respond) as client:
        sync = module(tmp_path, api(client), outbox, uniform=lambda low, high: high)
        clock = sync.ctx.clock
        assert isinstance(clock, FakeClock)
        started = clock.monotonic()
        await sync.sync_once()
        clock.advance(delay - 0.25)
        clock.w = TIME  # Reset wall time to show that it cannot control the wait.
        await sync.sync_once()
        assert posts == [started]
        clock.advance(0.25)
        await sync.sync_once()
    assert posts == [started, started + delay]
    assert outbox.count() == 0


async def test_t102_429_is_not_sync_offline(tmp_path: Path, outbox: Outbox) -> None:
    """Rate limiting keeps the normal heartbeat schedule and a healthy status."""
    outbox.add(event(1))
    delays, second_wait, sleep = _backoff_sleep()
    posts: list[str] = []

    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/heartbeat"):
            return answer(next_heartbeat_sec=10)
        posts.append(request.url.path)
        return httpx.Response(429)

    with capture_logs() as logs:
        async with http_client(respond) as client:
            sync = module(tmp_path, api(client), outbox, sleep=sleep)
            await sync.start()
            try:
                await asyncio.wait_for(second_wait.wait(), 2)
                assert (await sync.health()).code == "ok"
            finally:
                await sync.stop()
    assert delays == [10, 10]
    assert len(posts) == 1
    assert outbox.count() == 1
    assert logs == []


async def test_t102_large_batch_is_gzipped_small_one_is_plain(tmp_path: Path, outbox: Outbox) -> None:
    """The upload encoding follows the serialized size, with deterministic gzip bytes."""
    outbox.add(event(0))
    requests: list[httpx.Request] = []

    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/heartbeat"):
            return answer()
        requests.append(request)
        return _accept_events(_sent_event_ids(request))

    async with http_client(respond) as client:
        sync = module(tmp_path, api(client), outbox)
        await sync.sync_once()
        for value in range(1, 9):
            outbox.add(event(value))
        await sync.sync_once()
    small, large = requests
    assert small.headers.get("Content-Encoding") is None
    assert small.content == EventBatch(events=[event(0)]).model_dump_json().encode()
    assert all(request.headers["Accept-Encoding"] == "identity" for request in requests)
    assert all(request.headers["Content-Type"] == "application/json" for request in requests)
    raw = EventBatch(events=[event(value) for value in range(1, 9)]).model_dump_json().encode()
    assert len(small.content) <= 1024 < len(raw)
    assert large.headers["Content-Encoding"] == "gzip"
    assert large.content == gzip.compress(raw, compresslevel=6, mtime=0)


def _add_events(outbox: Outbox, start: int, count: int = 8) -> None:
    for value in range(start, start + count):
        outbox.add(event(value))


async def _assert_gzip_fallback(tmp_path: Path, outbox: Outbox, status: int, *, plain_first: bool = False) -> None:
    encodings: list[str | None] = []
    batches: list[list[str]] = []
    first_large = 1 if plain_first else 0

    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/heartbeat"):
            return answer()
        ids = _sent_event_ids(request)
        encodings.append(request.headers.get("Content-Encoding"))
        batches.append(ids)
        if len(batches) == first_large + 1:
            # The retry must contain exactly the original rows even if a new row arrived.
            outbox.add(event(9))
            if status == 422:
                return _invalid_events(["body", "events", 0])
            return httpx.Response(status)
        return _accept_events(ids)

    with capture_logs() as logs:
        async with http_client(respond) as client:
            sync = module(tmp_path, api(client), outbox)
            if plain_first:
                outbox.add(event(0))
                await sync.sync_once()
            _add_events(outbox, 1)
            await sync.sync_once()
            _add_events(outbox, 10)
            await sync.sync_once()
    assert encodings == [None] * first_large + ["gzip", None, None, None]
    expected = [str(event(i).eid) for i in range(1, 9)]
    assert batches[first_large : first_large + 2] == [expected, expected]
    assert batches[first_large + 2] == [str(event(9).eid)]
    assert logs == []
    assert outbox.count() == 0


async def test_t102_422_to_gzip_before_confirmation_retries_plain_and_drops_nothing(
    tmp_path: Path, outbox: Outbox
) -> None:
    """An indexed 422 still triggers fallback before gzip has succeeded."""
    await _assert_gzip_fallback(tmp_path, outbox, 422)


async def test_t102_415_to_gzip_before_confirmation_turns_gzip_off(tmp_path: Path, outbox: Outbox) -> None:
    """An older server can continue using plain JSON for the rest of the session."""
    await _assert_gzip_fallback(tmp_path, outbox, 415)


async def test_t102_plain_200_does_not_confirm_gzip(tmp_path: Path, outbox: Outbox) -> None:
    """A plain success gives no evidence that the server accepts gzip."""
    await _assert_gzip_fallback(tmp_path, outbox, 400, plain_first=True)


async def test_t102_400_after_gzip_confirmed_reports_sync_events_refused(tmp_path: Path, outbox: Outbox) -> None:
    """Once gzip works, a later 400 keeps the queued events and uses normal backoff."""
    _add_events(outbox, 1)
    encodings: list[str | None] = []
    delays, second_wait, sleep = _backoff_sleep()

    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/heartbeat"):
            return answer()
        encodings.append(request.headers.get("Content-Encoding"))
        if len(encodings) == 1:
            return _accept_events(_sent_event_ids(request))
        return httpx.Response(400)

    async with http_client(respond) as client:
        sync = module(tmp_path, api(client), outbox, sleep=sleep)
        await sync.sync_once()
        _add_events(outbox, 9)
        await sync.start()
        try:
            await asyncio.wait_for(second_wait.wait(), 2)
            assert (await sync.health()).code == "sync_events_refused"
        finally:
            await sync.stop()
    assert encodings == ["gzip"] * 3
    assert delays == [1, 2]
    assert [entry.eid.int for entry in outbox.batch()] == list(range(9, 17))


async def test_t102_401_retry_resends_the_same_gzip_bytes(tmp_path: Path, outbox: Outbox) -> None:
    """Refresh carries its own plain body and the event retry uses the original bytes."""
    _add_events(outbox, 1)
    posts: list[httpx.Request] = []
    refresh_ids: list[str] = []

    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/token/refresh"):
            assert request.headers.get("Content-Encoding") is None
            refresh_ids.append(json.loads(request.content)["refresh_token"])
            return token_response(f"access{len(refresh_ids)}")
        if request.url.path.endswith("/heartbeat"):
            return answer()
        posts.append(request)
        return httpx.Response(401) if len(posts) == 1 else _accept_events(_sent_event_ids(request))

    async with httpx.AsyncClient(
        base_url="https://server.example.test/api/v1/", transport=httpx.MockTransport(respond)
    ) as client:
        await module(tmp_path, api(client), outbox).sync_once()
    assert refresh_ids == ["initial", rt("next")]
    assert [request.headers["Authorization"] for request in posts] == [f"Bearer {jwt(f'access{i}')}" for i in (1, 2)]
    assert [request.headers.get("Content-Encoding") for request in posts] == ["gzip", "gzip"]
    assert posts[0].content == posts[1].content
    assert outbox.count() == 0


@pytest.mark.parametrize("answer_status", [415, 401])
async def test_t106_a_purge_during_a_request_stops_the_second_attempt(
    tmp_path: Path, outbox: Outbox, answer_status: int
) -> None:
    """The plain retry (after 415) and the retry after a token refresh (after 401) send bytes held in memory.

    If the parent's purge command ran while the first request was in flight, those bytes are deleted history and
    must not leave the PC again.
    """
    _add_events(outbox, 1)
    posts: list[httpx.Request] = []

    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/token/refresh"):
            return token_response("access2")
        if request.url.path.endswith("/heartbeat"):
            return answer()
        posts.append(request)
        if len(posts) > 1:
            return _accept_events(_sent_event_ids(request))  # the deleted rows left the PC a second time
        outbox.clear()  # the purge command runs while this request is in flight
        return httpx.Response(answer_status)

    async with httpx.AsyncClient(
        base_url="https://server.example.test/api/v1/", transport=httpx.MockTransport(respond)
    ) as client:
        await module(tmp_path, api(client), outbox).sync_once()
    assert len(posts) == 1
    assert outbox.count() == 0


async def test_t106_rows_still_queued_are_sent_as_before(tmp_path: Path, outbox: Outbox) -> None:
    """The new check must not stop an ordinary retry: no purge, so the plain retry still goes out."""
    await _assert_gzip_fallback(tmp_path, outbox, 415)


@pytest.mark.parametrize(
    ("headers", "error"),
    [({"Content-Encoding": "gzip"}, "response_encoding"), ({"Content-Length": "65537"}, "response_size")],
)
async def test_t102_event_replies_keep_the_existing_encoding_and_size_limits(
    tmp_path: Path, outbox: Outbox, headers: dict[str, str], error: str
) -> None:
    """Even event-specific error responses go through the same bounded reader."""
    outbox.add(event(1))

    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/heartbeat"):
            return answer()
        return httpx.Response(422, headers=headers)

    async with http_client(respond) as client:
        with pytest.raises(InvalidResponse, match=error):
            await module(tmp_path, api(client), outbox).sync_once()
    assert outbox.count() == 1


async def test_t102_gzip_fallback_keeps_its_batch_at_the_round_limit(
    tmp_path: Path, outbox: Outbox, monkeypatch: pytest.MonkeyPatch
) -> None:
    """New rows wait when the same batch has to be retried plain in the next round."""
    monkeypatch.setattr("ogk_agent.modules.sync_client._EVENT_POSTS_PER_ROUND", 1)
    _add_events(outbox, 1)
    sent: list[tuple[str | None, list[str]]] = []

    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/heartbeat"):
            return answer()
        ids = _sent_event_ids(request)
        sent.append((request.headers.get("Content-Encoding"), ids))
        if len(sent) == 1:
            outbox.add(event(9))
            return httpx.Response(415)
        return _accept_events(ids)

    async with http_client(respond) as client:
        sync = module(tmp_path, api(client), outbox)
        await sync.sync_once()
        assert len(sent) == 1
        assert outbox.count() == 9
        await sync.sync_once()
        assert sent[1] == (None, sent[0][1])
        assert outbox.count() == 1
        await sync.sync_once()
    assert sent == [("gzip", sent[0][1]), (None, sent[0][1]), (None, [str(event(9).eid)])]
    assert outbox.count() == 0


@pytest.mark.parametrize("status", [413, 429])
async def test_t102_large_proxy_page_on_413_or_429_is_not_read(tmp_path: Path, outbox: Outbox, status: int) -> None:
    """Only the status and `Retry-After` matter here; a 70 KB HTML page must not turn into `sync_offline`."""
    for value in range(3):
        outbox.add(event(value))
    sizes: list[int] = []

    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/heartbeat"):
            return answer()
        ids = _sent_event_ids(request)
        sizes.append(len(ids))
        if len(sizes) == 1:
            return httpx.Response(status, headers={"Retry-After": "6"}, text="<html>" + "x" * 70_000 + "</html>")
        return _accept_events(ids)

    async with http_client(respond) as client:
        sync = module(tmp_path, api(client), outbox)
        await sync.sync_once()
    if status == 413:
        assert sizes == [3, 1, 1, 1]  # halved, then drained
    else:
        assert sizes == [3]  # deferred by Retry-After, not treated as offline
        assert sync._flush.not_before == pytest.approx(sync.ctx.clock.monotonic() + 6)
    # sync_once returned normally: before the fix the oversized page raised InvalidResponse ("sync_offline").


class _SlowEventsApi:
    """Answers every batch after a delay, like a slow but healthy server."""

    def __init__(self, delay: float) -> None:
        self.delay = delay
        self.posts = 0

    async def post_events(self, content: bytes, *, gzip: bool, before_post: Callable[[], None] | None = None) -> object:
        from ogk_agent.service.sync_api import EventsAnswer

        if before_post is not None:
            before_post()
        self.posts += 1
        await asyncio.sleep(self.delay)
        raw = __import__("gzip").decompress(content) if gzip else content
        ids = [item["eid"] for item in json.loads(raw)["events"]]
        return EventsAnswer(200, json.dumps({"accepted": ids, "duplicate": []}).encode(), None)


async def test_t102_slow_uploads_stop_at_the_round_time_budget(
    tmp_path: Path, outbox: Outbox, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ten slow requests in a row must not hold back the next heartbeat (F4.2); unsent rows simply stay queued."""
    from ogk_agent.modules import sync_client as sync_module

    monkeypatch.setattr(sync_module, "_FLUSH_BUDGET_SEC", 0.25)
    for value in range(5):
        outbox.add(event(value))
    slow = _SlowEventsApi(delay=0.1)
    sync = module(tmp_path, slow, outbox)  # type: ignore[arg-type]
    sync._flush.limit = 1
    loop = asyncio.get_running_loop()
    started = loop.time()
    await sync._flush_events()
    assert loop.time() - started < 0.4
    assert slow.posts < 5
    assert outbox.count() >= 5 - slow.posts  # an interrupted request leaves its row queued for a resend


async def test_f4_1_a_slow_token_refresh_gets_more_time_than_other_requests() -> None:
    """Seen on the Windows PC: a busy server answered late, the PC gave up and had to be paired again."""
    read_limit: dict[str, float] = {}

    def respond(request: httpx.Request) -> httpx.Response:
        read_limit[request.url.path] = request.extensions["timeout"]["read"]
        return token_response() if request.url.path.endswith("/token/refresh") else httpx.Response(200, content=b"{}")

    async with httpx.AsyncClient(
        base_url="https://server.example.test/api/v1/",
        transport=httpx.MockTransport(respond),
        timeout=httpx.Timeout(10),
    ) as client:
        await api(client).request("GET", "/policy", limit=100)
    assert read_limit == {"/api/v1/token/refresh": 60, "/api/v1/policy": 10}
