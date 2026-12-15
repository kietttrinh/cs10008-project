"""Check the sync wire protocol and retry behavior. Owner: SV-Client · Task: T-014."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

import httpx
import pytest
from devkit.dev_server import DevServerState, create_app
from ogk_agent.modules.base import AgentContext
from ogk_agent.modules.sync_client import HeartbeatStatus, SyncClient
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.platform.fake.secrets import FakeSecretStore
from ogk_agent.platform.ports import SecretErrorCode, SecretStoreError
from ogk_agent.service.bus_messages import PolicyReceived, PolicyRejected, ServerContact, StatusChanged
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.sync_api import SyncApi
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
        uniform=lambda low, high: low,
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
        ids = [str(entry.eid) for entry in EventBatch.model_validate_json(request.content).events]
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
