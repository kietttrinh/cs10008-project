"""CommandChannel: the WebSocket over which the server pushes urgent commands (F4.2, G6).

The agent opens the connection (a child PC is behind a home router and cannot be called from
outside) and keeps it open. A ping every 25 s keeps the router's NAT entry alive and notices
a dead peer. After a loss the channel waits 1 to 30 s, doubling each time, with random jitter
so that many PCs do not return in the same instant after a server restart. Commands that were
missed meanwhile arrive in the next heartbeat answer and take the same path (`handle_envelope`).

Verification and execution live in `CommandIntake`; this module only moves bytes.

Owner: SV-Client · Task: T-045
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import random
import ssl
from collections.abc import AsyncIterable, Awaitable, Callable, Mapping
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass, field
from typing import ClassVar, Protocol
from urllib.parse import urlsplit

import structlog
from ogk_core.protocol.messages import SignedEnvelope
from websockets.asyncio.client import connect

from ogk_agent.modules.base import AgentContext, HealthReport, Module
from ogk_agent.modules.command_intake import MAX_COMMAND_BYTES, CommandIntake
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.sync_tls import PinMismatch

log = structlog.get_logger()

PING_INTERVAL_S = 25
_PING_TIMEOUT_S = 20
_OPEN_TIMEOUT_S = 10
# Close and drain together must fit the Supervisor's 3 s stop timeout.
_CLOSE_TIMEOUT_S = 2
_DRAIN_TIMEOUT_S = 0.5
_BACKOFF_MIN_S = 1.0
_BACKOFF_MAX_S = 30.0
# A connection must live this long before the backoff starts again from the bottom.
_STABLE_AFTER_S = 30.0
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


class Connector(Protocol):
    """Opens one connection; iterating over it yields messages until the connection ends.

    Owner: SV-Client · Task: T-045
    """

    def __call__(
        self, url: str, *, ssl_context: ssl.SSLContext | None, headers: Mapping[str, str]
    ) -> AbstractAsyncContextManager[AsyncIterable[str | bytes]]: ...


class _NoRedirectConnect(connect):
    """The library follows redirects by default. The command channel talks to one server only."""

    def process_redirect(self, exc: Exception) -> Exception:
        return exc


def websocket_connect(url: str, *, ssl_context: ssl.SSLContext | None, headers: Mapping[str, str]) -> connect:
    """The real connector (library `websockets`)."""
    # At DEBUG the library logs every request header, including Authorization. Switch it off.
    silent = logging.getLogger("ogk_agent.command_socket")
    silent.disabled = True
    return _NoRedirectConnect(
        url,
        ssl=ssl_context,
        additional_headers=dict(headers),
        ping_interval=PING_INTERVAL_S,
        ping_timeout=_PING_TIMEOUT_S,
        open_timeout=_OPEN_TIMEOUT_S,
        close_timeout=_CLOSE_TIMEOUT_S,
        max_size=MAX_COMMAND_BYTES,  # a bigger message closes the connection before it is buffered
        max_queue=4,
        compression=None,  # nothing to gain on 1 KB messages, and no decompression to attack
        proxy=None,  # a proxy set by the child must not sit between agent and server
        logger=silent,
    )


@dataclass(frozen=True, slots=True)
class ChannelEndpoint:
    """Where to connect and how to prove who we are. All of it is injected.

    Only `wss` with a context that requires a certificate is accepted (the context holds the
    pinned OGK CA). Plain `ws` is allowed on the loopback interface for local development.

    Owner: SV-Client · Task: T-045
    """

    url: str = field(repr=False)
    ssl_context: ssl.SSLContext | None
    access_token: Callable[[], Awaitable[str]]
    agent_version: str

    def __post_init__(self) -> None:
        parts = urlsplit(self.url)
        context = self.ssl_context
        secure = parts.scheme == "wss" and context is not None and context.verify_mode == ssl.CERT_REQUIRED
        local = parts.scheme == "ws" and context is None and parts.hostname in _LOOPBACK_HOSTS
        if not (secure or local):
            raise ValueError("command_url_insecure")


def backoff_delay(attempt: int, rng: random.Random) -> float:
    """Seconds before reconnect number `attempt` (0 first): a random point in a doubling window.

    The window is 1-2 s, then 2-4 s, and so on up to 15-30 s, so the wait never leaves 1-30 s
    and stays spread out even at the top.
    """
    high = min(_BACKOFF_MAX_S, _BACKOFF_MIN_S * 2.0 ** (min(attempt, 8) + 1))
    low = max(_BACKOFF_MIN_S, high / 2)
    return low + (high - low) * rng.random()


class CommandChannel(Module):
    """Keep one connection open and feed every message to the intake.

    Health is "ok" while merely offline: the channel reconnects by itself, and a Supervisor
    restart would only reset its backoff. It is unhealthy when its task is gone.

    Owner: SV-Client · Task: T-045
    """

    name: ClassVar[str] = "command_channel"

    def __init__(
        self,
        bus: EventBus,
        ctx: AgentContext,
        *,
        intake: CommandIntake,
        endpoint: ChannelEndpoint,
        connect: Connector = websocket_connect,
        sleep: Callable[[float], Awaitable[object]] = asyncio.sleep,
        rng: random.Random | None = None,
    ) -> None:
        super().__init__(bus, ctx)
        self._intake = intake
        self._endpoint = endpoint
        self._connect = connect
        self._sleep = sleep
        self._rng = rng if rng is not None else random.Random()  # noqa: S311 - jitter, not a secret
        self._task: asyncio.Task[None] | None = None
        self._connected = False

    async def start(self) -> None:
        if self._task is not None and not self._task.done():
            return
        self._intake.load()
        self._task = asyncio.create_task(self._run())

    async def stop(self) -> None:
        task, self._task = self._task, None
        if task is not None:
            task.cancel()
            # `wait` does not raise the task's outcome, and still lets our own caller cancel us.
            await asyncio.wait([task])
            if not task.cancelled():
                with contextlib.suppress(Exception):  # already reported by health()
                    task.result()
        await self._intake.drain(_DRAIN_TIMEOUT_S)

    async def health(self) -> HealthReport:
        if self._task is None:
            return HealthReport(False, "not_started")
        if self._task.done():
            return HealthReport(False, "channel_stopped")
        return HealthReport(True) if self._connected else HealthReport(True, "offline")

    @property
    def is_connected(self) -> bool:
        """Tell sync when it needs to poll for commands more often."""
        return self._connected

    async def handle_envelope(self, envelope: SignedEnvelope) -> None:
        """The one entry point for a command, also for those inside a heartbeat answer."""
        await self._intake.handle(envelope)

    async def _run(self) -> None:
        attempt = 0
        while True:
            if await self._serve_once() >= _STABLE_AFTER_S:
                attempt = 0
            await self._sleep(backoff_delay(attempt, self._rng))
            attempt += 1

    async def _serve_once(self) -> float:
        """One connection from opening to loss. Returns how many seconds it was up."""
        opened: float | None = None
        try:
            token = await self._endpoint.access_token()  # fresh each time: access tokens are short-lived
            headers = {"Authorization": f"Bearer {token}", "X-OGK-Agent": self._endpoint.agent_version}
            context = self._endpoint.ssl_context
            async with self._connect(self._endpoint.url, ssl_context=context, headers=headers) as socket:
                opened, self._connected = self.ctx.clock.monotonic(), True
                log.info("command_channel_connected")
                async for message in socket:
                    await self._receive(message)
        except PinMismatch:
            log.info("command_channel_lost", code="tls_pin_mismatch")
        except Exception as exc:  # network, TLS or token failure: the type only, never the text
            log.info("command_channel_lost", error_type=type(exc).__name__)
        finally:
            self._connected = False
        return 0.0 if opened is None else self.ctx.clock.monotonic() - opened

    async def _receive(self, message: str | bytes) -> None:
        try:
            raw = message.encode("utf-8") if isinstance(message, str) else message
            if len(raw) > MAX_COMMAND_BYTES:  # before parsing: the parser never sees a big message
                raise ValueError("too_big")
            envelope = SignedEnvelope.model_validate_json(raw)
        except (ValueError, RecursionError):
            log.warning("command_rejected", code="malformed")
            return
        await self.handle_envelope(envelope)
