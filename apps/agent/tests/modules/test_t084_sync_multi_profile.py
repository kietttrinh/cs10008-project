"""TDD tests for T-084 multi-profile sync, heartbeat, policy, 422 fallback, and 401 tracking.

Owner: SV-Client · Task: T-084
"""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid4

import httpx
import pytest
from ogk_agent.modules.base import AgentContext
from ogk_agent.modules.sync_client import HeartbeatStatus, SyncClient
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.platform.fake.secrets import FakeSecretStore
from ogk_agent.service.bus_messages import PolicyReceived, PolicyRejected
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.status import StatusWriter, format_status, read_status
from ogk_agent.service.sync_api import SyncApi
from ogk_agent.store.outbox import Outbox
from ogk_agent.store.sync_state import SyncStateStore
from ogk_agent.store.tokens import TokenStore, Unauthorized
from ogk_core.domain.clock import TrustedTime
from ogk_core.domain.events import UsageEvent
from ogk_core.protocol.messages import SignedEnvelope

DEVICE = UUID("00000000-0000-4000-8000-000000000001")
CHILD_A = UUID("00000000-0000-4000-8000-00000000000a")
CHILD_B = UUID("00000000-0000-4000-8000-00000000000b")
POLICY_A = UUID("00000000-0000-4000-8000-0000000000a1")
POLICY_B = UUID("00000000-0000-4000-8000-0000000000b1")
TIME = datetime(2026, 12, 15, 10, 0, tzinfo=UTC)


def _jwt(label: str) -> str:
    return f"{label}.claims.signature"


def _rt(label: str) -> str:
    return label.ljust(43, "x")


def _token_response() -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "access_token": _jwt("tok"),
            "refresh_token": _rt("ref"),
            "access_expires_in": 60,
            "refresh_expires_in": 600,
        },
    )


def _http_client(handler: Callable[[httpx.Request], httpx.Response]) -> httpx.AsyncClient:
    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/token/refresh":
            return _token_response()
        return handler(request)

    return httpx.AsyncClient(
        base_url="https://server.example.test/api/v1/",
        transport=httpx.MockTransport(respond),
        headers={"X-OGK-Agent": "1.0"},
    )


def _api(client: httpx.AsyncClient) -> SyncApi:
    secrets = FakeSecretStore()
    secrets.save("refresh_token", b"initial")
    return SyncApi(client, TokenStore(secrets))


def _event(child_id: UUID, subject: str = "app.exe", eid: UUID | None = None) -> UsageEvent:
    return UsageEvent(
        eid=eid or uuid4(),
        ts=TIME,
        device_id=DEVICE,
        child_id=child_id,
        type="blocked_app",
        subject=subject,
        duration_sec=0,
        policy_id=POLICY_A if child_id == CHILD_A else POLICY_B,
    )


def _envelope(child_id: UUID, version: int) -> SignedEnvelope:
    return SignedEnvelope(body={"child_id": str(child_id), "version": version}, kid="k1", sig="sig")


@pytest.fixture
def outbox(tmp_path: Path) -> Iterator[Outbox]:
    box = Outbox(tmp_path / "outbox.db")
    try:
        yield box
    finally:
        box.close()


def _make_sync(
    tmp_path: Path,
    client: httpx.AsyncClient,
    outbox: Outbox,
    *,
    status: Callable[[], HeartbeatStatus],
    handle_command: Callable[[SignedEnvelope], Awaitable[None]] | None = None,
    clock: FakeClock | None = None,
    bus: EventBus | None = None,
) -> tuple[SyncClient, EventBus, FakeClock]:
    clk = clock or FakeClock(TIME)
    ev_bus = bus or EventBus()
    ctx = AgentContext(clk, TrustedTime(clk), tmp_path)

    async def noop_cmd(_env: SignedEnvelope) -> None:
        return None

    sync = SyncClient(
        ev_bus,
        ctx,
        _api(client),
        outbox,
        device_id=DEVICE,
        agent_version="1.0",
        status=status,
        command_down=lambda: False,
        handle_command=handle_command or noop_cmd,
        uniform=lambda low, _high: low,
    )
    return sync, ev_bus, clk


def test_outbox_batch_excludes_paused_children(outbox: Outbox) -> None:
    ev_a = _event(CHILD_A, "a.exe")
    ev_b = _event(CHILD_B, "b.exe")
    outbox.add_many([ev_a, ev_b])

    batch = outbox.batch(limit=10, exclude_children={str(CHILD_A)})
    assert [e.eid for e in batch] == [ev_b.eid]
    assert outbox.count() == 2  # paused child's row stays queued


async def test_single_profile_never_sends_map_even_with_contract_v2(tmp_path: Path, outbox: Outbox) -> None:
    sent_bodies: list[dict[str, object]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent_bodies.append(json.loads(request.content))
        return httpx.Response(200, json={"server_time": TIME.isoformat(), "latest_policy_version": 1, "contract": 2})

    def status():
        return HeartbeatStatus("ACTIVE", 10, {}, 1, active_child_id=str(CHILD_A), policy_versions={str(CHILD_A): 1})

    async with _http_client(handler) as client:
        sync, _, _ = _make_sync(tmp_path, client, outbox, status=status)
        await sync.sync_once()
        await sync.sync_once()

    assert len(sent_bodies) == 2
    assert "policy_versions" not in sent_bodies[0]
    assert "active_child_id" not in sent_bodies[0]
    assert "policy_versions" not in sent_bodies[1]
    assert "active_child_id" not in sent_bodies[1]


async def test_multi_profile_sends_map_after_contract_v2_and_stays_sticky(tmp_path: Path, outbox: Outbox) -> None:
    sent_bodies: list[dict[str, object]] = []
    versions: dict[str, int] = {str(CHILD_A): 1, str(CHILD_B): 2}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/heartbeat":
            sent_bodies.append(json.loads(request.content))
            return httpx.Response(
                200,
                json={
                    "server_time": TIME.isoformat(),
                    "latest_policy_version": 1,
                    "latest_policy_versions": versions,
                    "contract": 2,
                },
            )
        raise AssertionError(f"unexpected {request.url}")

    def status():
        return HeartbeatStatus("ACTIVE", 10, {}, 1, active_child_id=str(CHILD_A), policy_versions=dict(versions))

    async with _http_client(handler) as client:
        sync, _, _ = _make_sync(tmp_path, client, outbox, status=status)
        # First beat has not seen contract >= 2 yet -> scalar
        await sync.sync_once()
        # Second beat has seen contract >= 2 and >1 profiles -> map
        await sync.sync_once()

    assert "policy_versions" not in sent_bodies[0]
    assert sent_bodies[1]["active_child_id"] == str(CHILD_A)
    assert sent_bodies[1]["policy_versions"] == {str(CHILD_A): 1, str(CHILD_B): 2}

    # Even after restart with only 1 profile left, had_multiple_profiles is stored -> still sends map
    versions.pop(str(CHILD_B))
    async with _http_client(handler) as client:
        sync2, _, _ = _make_sync(tmp_path, client, outbox, status=status)
        await sync2.sync_once()

    assert sent_bodies[2]["policy_versions"] == {str(CHILD_A): 1}


async def test_map_heartbeat_422_falls_back_without_erasing(tmp_path: Path, outbox: Outbox) -> None:
    store = SyncStateStore(tmp_path / "sync_state.json")
    store.save(had_multiple_profiles=True, contract_v2_seen=True, first_unauthorized_at=None)
    sent_bodies: list[dict[str, object]] = []
    server_contract = 1

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/events:batch":
            batch = json.loads(request.content)
            return httpx.Response(
                200, json={"accepted": [e["eid"] for e in batch["events"]], "duplicate": [], "rejected": []}
            )
        body = json.loads(request.content)
        sent_bodies.append(body)
        if "policy_versions" in body and server_contract < 2:
            return httpx.Response(422, json={"detail": "extra_forbidden"})
        return httpx.Response(
            200,
            json={"server_time": TIME.isoformat(), "latest_policy_version": 1, "contract": server_contract},
        )

    outbox.add(_event(CHILD_A))

    def status():
        return HeartbeatStatus(
            "ACTIVE", 10, {}, 1, active_child_id=str(CHILD_A), policy_versions={str(CHILD_A): 1, str(CHILD_B): 1}
        )

    async with _http_client(handler) as client:
        sync, _, _ = _make_sync(tmp_path, client, outbox, status=status)
        await sync.sync_once()
        assert sync.sync_block_code() == "sync_blocked"
        # Next round stays scalar (does not send policy_versions)
        await sync.sync_once()
        assert "policy_versions" not in sent_bodies[-1]
        # Once server upgrades to contract >= 2, map resumes and sync_blocked clears
        server_contract = 2
        await sync.sync_once()
        assert sync.sync_block_code() is None
        await sync.sync_once()
        assert "policy_versions" in sent_bodies[-1]


async def test_equal_sibling_versions_and_per_child_etag(tmp_path: Path, outbox: Outbox) -> None:
    store = SyncStateStore(tmp_path / "sync_state.json")
    store.save(had_multiple_profiles=True, contract_v2_seen=True, first_unauthorized_at=None)
    policy_requests: list[tuple[str, str]] = []
    received: list[PolicyReceived] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/heartbeat":
            return httpx.Response(
                200,
                json={
                    "server_time": TIME.isoformat(),
                    "latest_policy_version": 3,
                    "latest_policy_versions": {str(CHILD_A): 3, str(CHILD_B): 3},
                    "contract": 2,
                },
            )
        if request.url.path == "/api/v1/policy":
            cid = request.url.params["child_id"]
            policy_requests.append((cid, request.headers.get("If-None-Match", "")))
            env = _envelope(UUID(cid), 3)
            return httpx.Response(200, json=env.model_dump(mode="json"), headers={"ETag": f'"{cid}:v3"'})
        raise AssertionError(f"unexpected {request.url}")

    def status():
        return HeartbeatStatus(
            "ACTIVE", 0, {}, 1, active_child_id=str(CHILD_A), policy_versions={str(CHILD_A): 1, str(CHILD_B): 1}
        )

    async with _http_client(handler) as client:
        sync, bus, _ = _make_sync(tmp_path, client, outbox, status=status)
        bus.subscribe(PolicyReceived, lambda ev: _append(received, ev))
        await sync.sync_once()

    assert dict(policy_requests) == {
        str(CHILD_A): f'"{CHILD_A}:v1"',
        str(CHILD_B): f'"{CHILD_B}:v1"',
    }
    assert len(received) == 2


async def test_refusal_is_per_child(tmp_path: Path, outbox: Outbox) -> None:
    store = SyncStateStore(tmp_path / "sync_state.json")
    store.save(had_multiple_profiles=True, contract_v2_seen=True, first_unauthorized_at=None)
    fetched: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/heartbeat":
            return httpx.Response(
                200,
                json={
                    "server_time": TIME.isoformat(),
                    "latest_policy_version": 2,
                    "latest_policy_versions": {str(CHILD_A): 2, str(CHILD_B): 2},
                    "contract": 2,
                },
            )
        if request.url.path == "/api/v1/policy":
            cid = request.url.params["child_id"]
            fetched.append(cid)
            return httpx.Response(200, json=_envelope(UUID(cid), 2).model_dump(mode="json"))
        raise AssertionError(f"unexpected {request.url}")

    def status():
        return HeartbeatStatus(
            "ACTIVE", 0, {}, 1, active_child_id=str(CHILD_A), policy_versions={str(CHILD_A): 1, str(CHILD_B): 1}
        )

    async with _http_client(handler) as client:
        sync, bus, _ = _make_sync(tmp_path, client, outbox, status=status)

        async def reject_a(ev: PolicyReceived) -> None:
            if ev.envelope.body["child_id"] == str(CHILD_A):
                await bus.publish(PolicyRejected("bad_signature", 2))

        bus.subscribe(PolicyReceived, reject_a)
        await sync.sync_once()
        fetched.clear()
        # Next round: CHILD_A v2 is refused (skipped), CHILD_B v2 is still fetched
        await sync.sync_once()

    assert fetched == [str(CHILD_B)]


async def test_round_order_and_paused_child_sync(tmp_path: Path, outbox: Outbox) -> None:
    store = SyncStateStore(tmp_path / "sync_state.json")
    store.save(had_multiple_profiles=True, contract_v2_seen=True, first_unauthorized_at=None)
    order: list[str] = []
    ev_a = _event(CHILD_A, "a.exe")
    ev_b = _event(CHILD_B, "b.exe")
    outbox.add_many([ev_a, ev_b])

    cmd_env = SignedEnvelope(body={"kind": "refresh_policy"}, kid="k1", sig="sig")

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/heartbeat":
            order.append("heartbeat")
            # Server omits CHILD_B from latest_policy_versions -> CHILD_B sync is paused, not erased
            return httpx.Response(
                200,
                json={
                    "server_time": TIME.isoformat(),
                    "latest_policy_version": 2,
                    "latest_policy_versions": {str(CHILD_A): 2},
                    "pending_commands": [cmd_env.model_dump(mode="json")],
                    "contract": 2,
                },
            )
        if request.url.path == "/api/v1/policy":
            order.append(f"policy:{request.url.params['child_id']}")
            return httpx.Response(200, json=_envelope(CHILD_A, 2).model_dump(mode="json"))
        if request.url.path == "/api/v1/events:batch":
            body = json.loads(request.content)
            order.append("upload")
            uploaded_eids = [e["eid"] for e in body["events"]]
            assert uploaded_eids == [str(ev_a.eid)]
            return httpx.Response(200, json={"accepted": uploaded_eids, "duplicate": [], "rejected": []})
        raise AssertionError(f"unexpected {request.url}")

    async def on_cmd(_env: SignedEnvelope) -> None:
        order.append("command")

    def status():
        return HeartbeatStatus(
            "ACTIVE", 0, {}, 1, active_child_id=str(CHILD_A), policy_versions={str(CHILD_A): 1, str(CHILD_B): 1}
        )

    async with _http_client(handler) as client:
        sync, _, _ = _make_sync(tmp_path, client, outbox, status=status, handle_command=on_cmd)
        await sync.sync_once()

    assert order == ["heartbeat", "command", f"policy:{CHILD_A}", "upload"]
    # CHILD_B's row was paused, NOT erased
    assert outbox.count() == 1


async def test_unsigned_empty_map_does_not_erase(tmp_path: Path, outbox: Outbox) -> None:
    store = SyncStateStore(tmp_path / "sync_state.json")
    store.save(had_multiple_profiles=True, contract_v2_seen=True, first_unauthorized_at=None)
    ev_a = _event(CHILD_A, "a.exe")
    outbox.add(ev_a)
    uploaded = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal uploaded
        if request.url.path == "/api/v1/heartbeat":
            return httpx.Response(
                200,
                json={
                    "server_time": TIME.isoformat(),
                    "latest_policy_version": 0,
                    "latest_policy_versions": {},
                    "contract": 2,
                },
            )
        if request.url.path == "/api/v1/events:batch":
            uploaded = True
        raise AssertionError(f"unexpected {request.url}")

    def status():
        return HeartbeatStatus("ACTIVE", 0, {}, 1, active_child_id=str(CHILD_A), policy_versions={str(CHILD_A): 1})

    async with _http_client(handler) as client:
        sync, _, _ = _make_sync(tmp_path, client, outbox, status=status)
        await sync.sync_once()

    assert not uploaded
    assert outbox.count() == 1


async def test_sync_blocked_long_after_7_days(tmp_path: Path, outbox: Outbox) -> None:
    clock = FakeClock(TIME)
    authorized = True

    def handler(request: httpx.Request) -> httpx.Response:
        if not authorized:
            return httpx.Response(401)
        return httpx.Response(200, json={"server_time": clock.wall().isoformat(), "latest_policy_version": 1})

    def status():
        return HeartbeatStatus("ACTIVE", 0, {}, 1)

    async with _http_client(handler) as client:
        sync, _, _ = _make_sync(tmp_path, client, outbox, status=status, clock=clock)
        # First establish trusted server time
        await sync.sync_once()
        assert sync.sync_block_code() is None
        assert sync.sync_blocked_since() is None

        # Now server returns 401
        authorized = False
        with pytest.raises(Unauthorized):
            await sync.sync_once()
        assert sync.sync_block_code() == "sync_blocked"
        first_401 = sync.sync_blocked_since()
        assert first_401 is not None

        # Advance 6 days -> still sync_blocked
        clock.advance(timedelta(days=6).total_seconds())
        with pytest.raises(Unauthorized):
            await sync.sync_once()
        assert sync.sync_block_code() == "sync_blocked"

        # Advance 1 more day (7 days total) -> sync_blocked_long
        clock.advance(timedelta(days=1).total_seconds())
        with pytest.raises(Unauthorized):
            await sync.sync_once()
        assert sync.sync_block_code() == "sync_blocked_long"

        # Recovery clears it
        authorized = True
        await sync.sync_once()
        assert sync.sync_block_code() is None
        assert sync.sync_blocked_since() is None


def test_status_supports_sync_blocked_codes_and_since(tmp_path: Path) -> None:
    path = tmp_path / "status.json"
    writer = StatusWriter(path)
    payload = {
        "phase": "ACTIVE",
        "used_sec": 60,
        "remaining_sec": 3540,
        "quota_sec": 3600,
        "flags": ["sync_blocked_long"],
        "policy_version": 2,
        "last_policy_error": None,
        "offline_mode": "normal",
        "gate_open": True,
        "budgets_left": {},
        "sync_blocked_since": TIME.isoformat(),
    }
    writer.write(payload, updated_at=TIME)
    loaded = read_status(path)
    assert loaded["flags"] == ["sync_blocked_long"]
    assert loaded["sync_blocked_since"] == TIME.isoformat()
    assert "sync_blocked_long" in format_status(loaded)


async def test_no_account_identifier_leaves_the_pc(tmp_path: Path, outbox: Outbox) -> None:
    store = SyncStateStore(tmp_path / "sync_state.json")
    store.save(had_multiple_profiles=True, contract_v2_seen=True, first_unauthorized_at=None)
    captured_payloads: list[bytes] = []
    outbox.add(_event(CHILD_A, "app.exe"))

    def handler(request: httpx.Request) -> httpx.Response:
        captured_payloads.append(request.content)
        if request.url.path == "/api/v1/heartbeat":
            return httpx.Response(
                200,
                json={
                    "server_time": TIME.isoformat(),
                    "latest_policy_version": 1,
                    "latest_policy_versions": {str(CHILD_A): 1, str(CHILD_B): 1},
                    "contract": 2,
                },
            )
        if request.url.path == "/api/v1/events:batch":
            body = json.loads(request.content)
            return httpx.Response(
                200, json={"accepted": [e["eid"] for e in body["events"]], "duplicate": [], "rejected": []}
            )
        raise AssertionError(f"unexpected {request.url}")

    def status():
        return HeartbeatStatus(
            "ACTIVE", 0, {}, 1, active_child_id=str(CHILD_A), policy_versions={str(CHILD_A): 1, str(CHILD_B): 1}
        )

    async with _http_client(handler) as client:
        sync, _, _ = _make_sync(tmp_path, client, outbox, status=status)
        await sync.sync_once()

    combined = b"".join(captured_payloads).decode("utf-8", errors="replace")
    assert "S-1-5-" not in combined
    assert "Administrator" not in combined


async def _append(target: list[PolicyReceived], event: PolicyReceived) -> None:
    target.append(event)


async def test_the_undo_keeps_the_map_once_the_server_showed_two_children(tmp_path: Path, outbox: Outbox) -> None:
    """A refused "add a child" must not hide a second child the server already has (T-109)."""
    sent_maps: list[bool] = []
    undo: list[Callable[[], None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        sent_maps.append("policy_versions" in body)
        answer: dict[str, object] = {"server_time": TIME.isoformat(), "latest_policy_version": 1, "contract": 2}
        if "policy_versions" in body:
            answer["latest_policy_versions"] = {str(CHILD_A): 1, str(CHILD_B): 1}
            undo.pop()()  # the refusal arrives while this heartbeat is still in flight
        return httpx.Response(200, json=answer)

    def status() -> HeartbeatStatus:
        return HeartbeatStatus("ACTIVE", 10, {}, 1, active_child_id=str(CHILD_A), policy_versions={str(CHILD_A): 1})

    async with _http_client(handler) as client:
        sync, _, _ = _make_sync(tmp_path, client, outbox, status=status)
        await sync.sync_once()  # learns contract 2
        undo.append(sync.expect_more_children())
        await sync.sync_once()
        undo.append(lambda: None)
        await sync.sync_once()
    assert sent_maps == [False, True, True]
    assert SyncStateStore(tmp_path / "sync_state.json").load().had_multiple_profiles
