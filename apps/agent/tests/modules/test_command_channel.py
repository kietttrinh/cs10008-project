"""CommandChannel: bounded messages, backoff with jitter, honest health and a quiet, strict socket.

Owner: SV-Client · Task: T-045
"""

from __future__ import annotations

import asyncio
import json
import logging
import random
import ssl
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from contextlib import asynccontextmanager
from datetime import timedelta
from http import HTTPStatus
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ogk_agent.modules import command_channel
from ogk_agent.modules.base import AgentContext, HealthReport
from ogk_agent.modules.command_channel import (
    ChannelEndpoint,
    CommandChannel,
    backoff_delay,
    websocket_connect,
)
from ogk_agent.modules.command_intake import MAX_COMMAND_BYTES, CommandIntake
from ogk_agent.modules.command_registry import bus_registry
from ogk_agent.modules.command_verifier import CommandVerifier
from ogk_agent.modules.sync_client import HeartbeatStatus, SyncClient
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.platform.fake.secrets import FakeSecretStore
from ogk_agent.service.bus_messages import CommandReceived
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.sync_api import SyncApi
from ogk_agent.store.outbox import Outbox
from ogk_agent.store.seen_commands import SeenCommands
from ogk_agent.store.tokens import TokenStore
from ogk_core.crypto.signing import sign
from ogk_core.domain.clock import TrustedTime
from ogk_core.protocol.messages import SignedEnvelope
from structlog.testing import capture_logs
from websockets.asyncio.server import ServerConnection, serve
from websockets.exceptions import ConnectionClosed, InvalidStatus
from websockets.http11 import Request, Response

SK = Ed25519PrivateKey.generate()
KID = "srv-test"
DEVICE = "0192f0c4-7a1e-4c3b-9a55-1f2e3d4c5b6a"
CHILD = "0192f0c4-7a1e-4c3b-9a55-0000000000c1"
TOKEN = "token-for-tests-only"
URL = "wss://server.test/api/v1/ws/agent"


class FakeSocket:
    """Messages come from a queue; None closes the connection."""

    def __init__(self) -> None:
        self.queue: asyncio.Queue[str | bytes | None] = asyncio.Queue()
        self.drained = asyncio.Event()

    async def __aiter__(self) -> AsyncIterator[str | bytes]:
        while True:
            if self.queue.empty():
                self.drained.set()
            message = await self.queue.get()
            if message is None:
                return
            yield message


class FakeServer:
    """The injected connect function. Each call takes the next scripted outcome."""

    def __init__(self) -> None:
        self.outcomes: list[FakeSocket | Exception] = []
        self.calls: list[tuple[str, ssl.SSLContext | None, dict[str, str]]] = []
        self.opened = asyncio.Event()
        self.closed = 0

    @asynccontextmanager
    async def __call__(
        self, url: str, *, ssl_context: ssl.SSLContext | None, headers: Mapping[str, str]
    ) -> AsyncIterator[FakeSocket]:
        self.calls.append((url, ssl_context, dict(headers)))
        outcome = self.outcomes.pop(0) if self.outcomes else ConnectionRefusedError()
        if isinstance(outcome, Exception):
            raise outcome
        self.opened.set()
        try:
            yield outcome
        finally:
            self.closed += 1


class Sleeper:
    """Records every wait. After `limit` waits it blocks, so the loop stops where we want it."""

    def __init__(self, limit: int = 0) -> None:
        self.limit = limit
        self.delays: list[float] = []
        self.reached = asyncio.Event()

    async def __call__(self, delay: float) -> None:
        self.delays.append(delay)
        if len(self.delays) > self.limit:
            self.reached.set()
            await asyncio.Event().wait()
        await asyncio.sleep(0)


class Rig:
    """A channel over a real intake, with a fake server, clock and sleep."""

    def __init__(
        self, folder: Path, *, limit: int = 0, url: str = URL, refusal: Callable[[str], str | None] | None = None
    ) -> None:
        self.refusal = refusal
        self.clock = FakeClock()
        self.ctx = AgentContext(self.clock, TrustedTime(self.clock), folder)
        self.ctx.trusted_time.sync(self.clock.wall())
        self.bus = EventBus()
        self.published: list[CommandReceived] = []
        self.acks: list[tuple[str, str, str]] = []
        self.acked = asyncio.Event()
        self.bus.subscribe(CommandReceived, self._collect)
        self.server = FakeServer()
        self.sleeper = Sleeper(limit)
        self.tokens: list[str] = []
        self.tls = ssl.create_default_context()
        self.intake = self._intake(folder)
        self.channel = CommandChannel(
            self.bus,
            self.ctx,
            intake=self.intake,
            endpoint=ChannelEndpoint(url, self.tls, self._token, "0.1.0"),
            connect=self.server,
            sleep=self.sleeper,
            rng=random.Random(7),
        )

    def _intake(self, folder: Path) -> CommandIntake:
        seen = SeenCommands(folder / "seen_commands.json", self.ctx.trusted_time.now)
        registry = bus_registry(self.bus, clear_outbox=lambda: None)
        verifier = CommandVerifier(
            {KID: SK.public_key()},
            device_id=DEVICE,
            trusted_time=self.ctx.trusted_time,
            seen=seen,
            knows_kind=registry.knows,
        )
        kwargs: dict[str, Any] = {} if self.refusal is None else {"refusal": self.refusal}
        return CommandIntake(verifier=verifier, seen=seen, registry=registry, acknowledge=self._ack, **kwargs)

    async def _token(self) -> str:
        self.tokens.append(f"{TOKEN}-{len(self.tokens)}")
        return self.tokens[-1]

    async def _ack(self, cmd_id: str, result: str, code: str) -> None:
        self.acks.append((cmd_id, result, code))
        self.acked.set()

    async def _collect(self, event: CommandReceived) -> None:
        self.published.append(event)

    def command(self, kind: str = "lock") -> SignedEnvelope:
        now = self.ctx.trusted_time.now()
        body = {
            "cmd_id": str(uuid4()),
            "device_id": DEVICE,
            "child_id": CHILD,  # required for lock/unlock/add_minutes (review #123)
            "kind": kind,
            "args": {},
            "issued_at": now.isoformat(),
            "not_after": (now + timedelta(minutes=5)).isoformat(),
        }
        return sign(SK, body, KID)


@pytest.fixture
async def rig(tmp_path: Path) -> AsyncIterator[Rig]:
    built = Rig(tmp_path)
    yield built
    await built.channel.stop()


async def _wait(event: asyncio.Event) -> None:
    """Order by events; the timeout only turns a hang into a failure."""
    async with asyncio.timeout(5):
        await event.wait()


@pytest.mark.parametrize(
    "message",
    [
        "not json",
        "",
        b"\xff\xfe\x00",
        "[" * 5000,
        "null",
        "x" * (MAX_COMMAND_BYTES + 1),
        "ế" * (MAX_COMMAND_BYTES // 2),
        "7",
        '"text"',
        "[]",
        "{}",
        '{"body": {}}',
        '{"body": [], "kid": "srv-test", "sig": "x"}',
        '{"body": {}, "alg": "none", "kid": "srv-test", "sig": "x"}',
        '{"body": {"x": "\\ud800"}, "kid": "srv-test", "sig": "x"}',
        b'{"body": {"x": "\xff"}, "kid": "srv-test", "sig": "x"}',
    ],
)
async def test_f4_2_bad_message_ignored_and_next_still_runs(rig: Rig, message: str | bytes) -> None:
    socket = FakeSocket()
    socket.queue.put_nowait(message)
    socket.queue.put_nowait(rig.command().model_dump_json())
    rig.server.outcomes.append(socket)
    with capture_logs() as logs:
        await rig.channel.start()
        await _wait(socket.drained)
    assert len(rig.published) == 1
    assert [entry["code"] for entry in logs if entry["event"] == "command_rejected"] == ["malformed"]
    assert len(rig.server.calls) == 1


async def test_f4_2_padded_signed_message_over_8_kb_refused(rig: Rig) -> None:
    socket = FakeSocket()
    socket.queue.put_nowait(rig.command().model_dump_json() + " " * MAX_COMMAND_BYTES)
    rig.server.outcomes.append(socket)
    await rig.channel.start()
    await _wait(socket.drained)
    assert rig.published == []


async def test_f4_2_signed_message_with_an_extra_field_refused(rig: Rig) -> None:
    socket = FakeSocket()
    socket.queue.put_nowait(json.dumps({**rig.command().model_dump(mode="json"), "extra": 1}))
    socket.queue.put_nowait(rig.command("unlock").model_dump_json())
    rig.server.outcomes.append(socket)
    with capture_logs() as logs:
        await rig.channel.start()
        await _wait(socket.drained)
    assert [event.kind for event in rig.published] == ["unlock"]
    assert [entry["code"] for entry in logs if entry["event"] == "command_rejected"] == ["malformed"]


async def test_f4_2_pushed_command_runs_and_is_acknowledged(rig: Rig) -> None:
    socket = FakeSocket()
    command = rig.command()
    socket.queue.put_nowait(command.model_dump_json().encode())
    rig.server.outcomes.append(socket)
    await rig.channel.start()
    await _wait(socket.drained)
    await _wait(rig.acked)
    assert [event.kind for event in rig.published] == ["lock"]
    assert rig.acks == [(command.body["cmd_id"], "done", "")]
    url, context, headers = rig.server.calls[0]
    assert (url, context) == (URL, rig.tls)
    assert headers == {"Authorization": f"Bearer {TOKEN}-0", "X-OGK-Agent": "0.1.0"}


async def test_f4_2_stop_cancels_and_awaits_pending_acks(tmp_path: Path) -> None:
    """Stopping the channel must cancel and await every background acknowledgement task."""
    rig = Rig(tmp_path)
    entered = asyncio.Event()
    cancelled = False

    async def hanging_ack(_cmd_id: str, _result: str, _code: str) -> None:
        nonlocal cancelled
        entered.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            cancelled = True
            raise

    rig.intake._acknowledge = hanging_ack
    socket = FakeSocket()
    socket.queue.put_nowait(rig.command().model_dump_json())
    rig.server.outcomes.append(socket)
    await rig.channel.start()
    await _wait(entered)
    await rig.channel.stop()
    assert cancelled
    assert rig.intake._pending_acks == set()


async def test_f4_2_heartbeat_command_passes_the_same_checks(rig: Rig) -> None:
    """No connection is needed: a heartbeat answer hands its commands to the same entry point."""
    command = rig.command()
    forged = rig.command("unlock").model_copy(update={"sig": "AAAA"})
    for envelope in (forged, command, command):
        await rig.channel.handle_envelope(envelope)
    assert [event.kind for event in rig.published] == ["lock"]


class Heartbeats:
    """A real SyncClient wired to the channel; only the server is scripted."""

    def __init__(self, rig: Rig, folder: Path, *, sleep: Callable[[float], Awaitable[object]] = asyncio.sleep) -> None:
        self.rig = rig
        self.replies: list[list[SignedEnvelope]] = []
        secrets = FakeSecretStore()
        secrets.save("refresh_token", b"initial")
        self.http = httpx.AsyncClient(
            base_url="https://server.example.test/api/v1/", transport=httpx.MockTransport(self._respond)
        )
        self.outbox = Outbox(folder / "outbox.db")
        self.sync = SyncClient(
            rig.bus,
            rig.ctx,
            SyncApi(self.http, TokenStore(secrets)),
            self.outbox,
            device_id=UUID(DEVICE),
            agent_version="1.0",
            status=lambda: HeartbeatStatus("ACTIVE", 0, {}, 1),
            command_down=lambda: False,
            handle_command=rig.channel.handle_envelope,
            sleep=sleep,
        )

    def _respond(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/token/refresh":
            # Shapes the shared TokenPair accepts: a JWT-like access token, a 43-char refresh token.
            lifetimes = {"access_expires_in": 60, "refresh_expires_in": 600}
            return httpx.Response(
                200,
                json={"access_token": "first.claims.signature", "refresh_token": "next".ljust(43, "x"), **lifetimes},
            )
        pending = self.replies.pop(0) if self.replies else []
        reply = {
            "server_time": self.rig.clock.wall().isoformat(),
            "latest_policy_version": 1,
            # Only what was set: `alg` is optional on the wire, and `sign` leaves it unset.
            "pending_commands": [envelope.model_dump(mode="json", exclude_unset=True) for envelope in pending],
            "next_heartbeat_sec": 10,
        }
        return httpx.Response(200, json=reply)

    async def close(self) -> None:
        await self.sync.stop()
        await self.http.aclose()
        self.outbox.close()


@pytest.fixture
async def heartbeats(rig: Rig, tmp_path: Path) -> AsyncIterator[Heartbeats]:
    built = Heartbeats(rig, tmp_path)
    yield built
    await built.close()


async def _flush_acks(intake: CommandIntake) -> None:
    while intake._pending_acks:
        await asyncio.wait(set(intake._pending_acks))


async def test_f4_2_command_in_a_heartbeat_reply_runs_and_is_acknowledged(heartbeats: Heartbeats) -> None:
    rig = heartbeats.rig
    command = rig.command()
    heartbeats.replies.append([command])
    await heartbeats.sync.sync_once()
    await _flush_acks(rig.intake)
    assert [event.kind for event in rig.published] == ["lock"]
    assert rig.acks == [(command.body["cmd_id"], "done", "")]


async def test_f4_2_heartbeat_refuses_forged_and_oversized_commands(heartbeats: Heartbeats) -> None:
    rig = heartbeats.rig
    forged = rig.command("unlock").model_copy(update={"sig": "AAAA"})
    padded = rig.command("unlock")
    padded.sig += " " * MAX_COMMAND_BYTES
    good = rig.command()
    heartbeats.replies.append([forged, padded, good])
    with capture_logs() as logs:
        await heartbeats.sync.sync_once()
        await _flush_acks(rig.intake)
    codes = [entry["code"] for entry in logs if entry["event"] == "command_rejected"]
    assert codes == ["bad_signature", "malformed"]
    assert [event.kind for event in rig.published] == ["lock"]
    assert rig.acks == [(good.body["cmd_id"], "done", "")]  # a forged command is never acknowledged


@pytest.mark.parametrize(("size", "kinds"), [(MAX_COMMAND_BYTES, ["lock"]), (MAX_COMMAND_BYTES + 1, [])])
async def test_f4_2_heartbeat_size_limit_counts_only_what_was_sent(
    heartbeats: Heartbeats, size: int, kinds: list[str]
) -> None:
    """Filling in the default of an omitted `alg` must not push a command over 8 KB."""
    rig = heartbeats.rig
    command = rig.command()
    # Base64 decoding skips spaces, so the padded signature is still valid.
    command.sig += " " * (size - len(command.model_dump_json(exclude_unset=True).encode()))
    assert "alg" not in command.model_fields_set
    heartbeats.replies.append([command])
    await heartbeats.sync.sync_once()
    await _flush_acks(rig.intake)
    assert [event.kind for event in rig.published] == kinds
    assert len(rig.acks) == len(kinds)


async def test_f4_2_same_command_over_both_transports_runs_once(heartbeats: Heartbeats) -> None:
    rig = heartbeats.rig
    command = rig.command()
    socket = FakeSocket()
    socket.queue.put_nowait(command.model_dump_json())
    rig.server.outcomes.append(socket)
    await rig.channel.start()
    await _wait(socket.drained)
    heartbeats.replies.append([command])
    with capture_logs() as logs:
        await heartbeats.sync.sync_once()
        await _flush_acks(rig.intake)
    assert [entry["code"] for entry in logs if entry["event"] == "command_rejected"] == ["replay"]
    assert [event.cmd_id for event in rig.published] == [command.body["cmd_id"]]
    assert rig.acks == [(command.body["cmd_id"], "done", "")]


async def test_f4_2_failing_refusal_hook_is_reported_and_sync_keeps_running(tmp_path: Path) -> None:
    """The id is already used when the hook runs, so the server still needs an answer."""

    def refusal(kind: str) -> str | None:
        if kind == "lock":
            raise RuntimeError("private detail")
        return None

    rig = Rig(tmp_path, refusal=refusal)
    rounds = Sleeper(limit=1)
    beats = Heartbeats(rig, tmp_path, sleep=rounds)
    broken, good = rig.command("lock"), rig.command("unlock")
    beats.replies = [[broken], [broken, good]]
    try:
        with capture_logs() as logs:
            await beats.sync.start()
            await _wait(rounds.reached)
            await _flush_acks(rig.intake)
        assert await beats.sync.health() == HealthReport(True, "ok")
    finally:
        await beats.close()
    assert [event.kind for event in rig.published] == ["unlock"]
    assert rig.acks == [
        (broken.body["cmd_id"], "rejected", "execution_failed"),
        (good.body["cmd_id"], "done", ""),
    ]
    failures = [entry for entry in logs if entry["event"] == "command_failed"]
    assert failures == [{"event": "command_failed", "code": "execution_failed", "log_level": "error"}]
    assert "private detail" not in repr(logs)


async def test_f4_2_reconnect_backoff_stays_between_1_and_30_s(tmp_path: Path) -> None:
    rig = Rig(tmp_path, limit=11)
    await rig.channel.start()
    await _wait(rig.sleeper.reached)
    await rig.channel.stop()
    delays = rig.sleeper.delays
    assert len(delays) == 12
    assert all(1.0 <= delay <= 30.0 for delay in delays)
    assert delays[0] <= 2.0
    assert delays[:5] == sorted(delays[:5])
    assert all(delay >= 15.0 for delay in delays[4:])
    assert len(set(delays[4:])) > 1  # jitter, also at the cap: PCs must not reconnect in step


@pytest.mark.parametrize(("attempt", "low", "high"), [(0, 1, 2), (1, 2, 4), (3, 8, 16), (4, 15, 30), (10_000, 15, 30)])
def test_f4_2_backoff_bounds(attempt: int, low: float, high: float) -> None:
    class Fixed(random.Random):
        value = 0.0

        def random(self) -> float:
            return self.value

    rng = Fixed()
    assert backoff_delay(attempt, rng) == low
    rng.value = 1.0
    assert backoff_delay(attempt, rng) == high


@pytest.mark.parametrize(("lived_s", "resets"), [(31.0, True), (1.0, False)])
async def test_f4_2_backoff_resets_only_after_a_stable_connection(tmp_path: Path, lived_s: float, resets: bool) -> None:
    rig = Rig(tmp_path, limit=5)
    socket = FakeSocket()
    rig.server.outcomes = [ConnectionRefusedError() for _ in range(5)] + [socket]
    await rig.channel.start()
    await _wait(socket.drained)
    rig.clock.advance(lived_s)
    socket.queue.put_nowait(None)
    await _wait(rig.sleeper.reached)
    await rig.channel.stop()
    assert (rig.sleeper.delays[-1] <= 2.0) is resets


async def test_f4_2_each_connection_uses_a_fresh_token(tmp_path: Path) -> None:
    rig = Rig(tmp_path, limit=1)
    await rig.channel.start()
    await _wait(rig.sleeper.reached)
    await rig.channel.stop()
    sent = [headers["Authorization"] for _, _, headers in rig.server.calls]
    assert sent == [f"Bearer {TOKEN}-0", f"Bearer {TOKEN}-1"]


async def test_f4_2_token_failure_is_retried_without_connecting(tmp_path: Path) -> None:
    rig = Rig(tmp_path, limit=1)

    async def broken() -> str:
        raise RuntimeError(f"refresh failed for {TOKEN}")

    rig.channel = CommandChannel(
        rig.bus,
        rig.ctx,
        intake=rig.intake,
        endpoint=ChannelEndpoint(URL, rig.tls, broken, "0.1.0"),
        connect=rig.server,
        sleep=rig.sleeper,
    )
    with capture_logs() as logs:
        await rig.channel.start()
        await _wait(rig.sleeper.reached)
        assert await rig.channel.health() == HealthReport(True, "offline")
        await rig.channel.stop()
    assert rig.server.calls == []
    assert TOKEN not in repr(logs)


async def test_f4_2_health_codes(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    assert await rig.channel.health() == HealthReport(False, "not_started")
    socket = FakeSocket()
    rig.server.outcomes.append(socket)
    await rig.channel.start()
    await _wait(socket.drained)
    assert await rig.channel.health() == HealthReport(True)
    socket.queue.put_nowait(None)
    await _wait(rig.sleeper.reached)
    assert await rig.channel.health() == HealthReport(True, "offline")
    await rig.channel.stop()
    assert await rig.channel.health() == HealthReport(False, "not_started")


async def test_f4_2_dead_channel_is_unhealthy_and_restartable(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    died = asyncio.Event()

    async def broken_sleep(_delay: float) -> None:
        died.set()
        raise RuntimeError("timer broke")

    rig.channel = CommandChannel(
        rig.bus,
        rig.ctx,
        intake=rig.intake,
        endpoint=ChannelEndpoint(URL, rig.tls, rig._token, "0.1.0"),
        connect=rig.server,
        sleep=broken_sleep,
    )
    await rig.channel.start()
    await _wait(died)
    await asyncio.sleep(0)
    assert await rig.channel.health() == HealthReport(False, "channel_stopped")
    await rig.channel.stop()
    died.clear()
    await rig.channel.start()
    await _wait(died)
    assert len(rig.server.calls) == 2
    await rig.channel.stop()


async def test_f4_2_start_and_stop_are_idempotent_and_close_the_socket(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    socket = FakeSocket()
    rig.server.outcomes.append(socket)
    await rig.channel.stop()
    await rig.channel.start()
    await rig.channel.start()
    await _wait(socket.drained)
    await rig.channel.stop()
    await rig.channel.stop()
    assert (len(rig.server.calls), rig.server.closed) == (1, 1)


async def test_f4_2_start_notices_a_damaged_seen_file(tmp_path: Path) -> None:
    (tmp_path / "seen_commands.json").write_bytes(b"junk")
    rig = Rig(tmp_path)
    old = rig.command()
    await rig.channel.start()
    rig.clock.advance(1)
    new = rig.command()
    await rig.channel.handle_envelope(old)
    await rig.channel.handle_envelope(new)
    await rig.channel.stop()
    assert [event.cmd_id for event in rig.published] == [new.body["cmd_id"]]


async def test_f4_2_logs_carry_no_token_url_or_body(tmp_path: Path) -> None:
    rig = Rig(tmp_path, limit=1)
    socket = FakeSocket()
    command = rig.command()
    for message in (command.model_dump_json(), None):
        socket.queue.put_nowait(message)
    rig.server.outcomes = [socket, OSError(f"{URL} refused {TOKEN}")]
    with capture_logs() as logs:
        await rig.channel.start()
        await _wait(rig.sleeper.reached)
        await rig.channel.stop()
    text = repr(logs)
    for private in (TOKEN, "server.test", DEVICE, command.sig, command.body["cmd_id"]):
        assert private not in text
    assert "OSError" in text


@pytest.mark.parametrize(
    ("url", "with_context"),
    [
        ("ws://server.test/api/v1/ws/agent", False),
        ("ws://192.168.1.10/api/v1/ws/agent", False),
        ("ws://127.0.0.1/api/v1/ws/agent", True),
        ("wss://server.test/api/v1/ws/agent", False),  # the system trust store is not the OGK CA
        ("https://server.test/api/v1/ws/agent", True),
        ("server.test", True),
    ],
)
def test_f4_2_insecure_endpoint_refused(url: str, with_context: bool) -> None:
    context = ssl.create_default_context() if with_context else None
    with pytest.raises(ValueError, match="command_url_insecure"):
        ChannelEndpoint(url, context, _no_token, "0.1.0")


def test_f4_2_context_that_does_not_require_a_certificate_refused() -> None:
    context = ssl.create_default_context()
    context.verify_mode = ssl.CERT_OPTIONAL
    with pytest.raises(ValueError, match="command_url_insecure"):
        ChannelEndpoint(URL, context, _no_token, "0.1.0")


def test_f4_2_endpoint_repr_hides_the_address() -> None:
    endpoint = ChannelEndpoint(URL, ssl.create_default_context(), _no_token, "0.1.0")
    assert "server.test" not in repr(endpoint)


async def _no_token() -> str:
    return TOKEN


def test_f4_2_socket_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    given: dict[str, Any] = {}

    def record(url: str, **options: Any) -> str:
        given.update(options, url=url)
        return "connection"

    monkeypatch.setattr(command_channel, "_NoRedirectConnect", record)
    context = ssl.create_default_context()
    websocket_connect(URL, ssl_context=context, headers={"Authorization": "Bearer x"})
    logger = given.pop("logger")
    assert logger.disabled and not logger.isEnabledFor(logging.CRITICAL)
    assert given == {
        "url": URL,
        "ssl": context,
        "additional_headers": {"Authorization": "Bearer x"},
        "ping_interval": 25,
        "ping_timeout": 20,
        "open_timeout": 10,
        "close_timeout": 2,
        "max_size": MAX_COMMAND_BYTES,
        "max_queue": 4,
        "compression": None,
        "proxy": None,
    }


Handler = Callable[[ServerConnection], Awaitable[None]]


@asynccontextmanager
async def _local_server(handler: Handler, **options: Any) -> AsyncIterator[str]:
    """A real WebSocket server on the loopback interface, on a free port."""
    async with serve(handler, "127.0.0.1", 0, **options) as server:
        port = next(iter(server.sockets)).getsockname()[1]
        yield f"ws://127.0.0.1:{port}/api/v1/ws/agent"


async def test_f4_2_real_socket_sends_headers_and_never_logs_them(caplog: pytest.LogCaptureFixture) -> None:
    seen: list[str] = []

    async def handler(connection: ServerConnection) -> None:
        assert connection.request is not None
        seen.append(connection.request.headers["Authorization"])
        await connection.send("hello")

    caplog.set_level(logging.DEBUG)
    quiet = logging.getLogger("websockets.server")
    quiet.disabled, before = True, quiet.disabled  # the test server itself logs what it receives
    try:
        async with _local_server(handler) as url:
            headers = {"Authorization": f"Bearer {TOKEN}"}
            async with websocket_connect(url, ssl_context=None, headers=headers) as socket:
                assert [message async for message in socket] == ["hello"]
    finally:
        quiet.disabled = before
    assert seen == [f"Bearer {TOKEN}"]
    assert TOKEN not in caplog.text


async def test_f4_2_real_socket_refuses_a_message_over_8_kb() -> None:
    async def handler(connection: ServerConnection) -> None:
        await connection.send("x" * (MAX_COMMAND_BYTES + 1))
        await connection.wait_closed()

    async with _local_server(handler) as url:
        with pytest.raises(ConnectionClosed):
            async with websocket_connect(url, ssl_context=None, headers={}) as socket:
                await socket.recv()


async def test_f4_2_real_socket_follows_no_redirect() -> None:
    reached: list[str] = []

    async def target(_connection: ServerConnection) -> None:
        reached.append("followed")

    async with _local_server(target) as elsewhere:

        def redirect(connection: ServerConnection, _request: Request) -> Response:
            response = connection.respond(HTTPStatus.FOUND, "")
            response.headers["Location"] = elsewhere
            return response

        async with _local_server(target, process_request=redirect) as url:
            with pytest.raises(InvalidStatus):
                async with websocket_connect(url, ssl_context=None, headers={"Authorization": "Bearer x"}):
                    pass
    assert reached == []
