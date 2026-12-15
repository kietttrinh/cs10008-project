"""Report device status, receive policies and commands, and deliver queued events.

Owner: SV-Client · Task: T-014
"""

from __future__ import annotations

import asyncio
import random
import sqlite3
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from uuid import UUID

import httpx
import structlog
from ogk_core.protocol.messages import EventBatch, Heartbeat, HeartbeatResponse, SignedEnvelope
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from ogk_agent.modules.base import AgentContext, HealthReport, Module
from ogk_agent.platform.ports import SecretStoreError
from ogk_agent.service.bus_messages import PolicyReceived, PolicyRejected, ServerContact, StatusChanged
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.sync_api import InvalidResponse, SyncApi
from ogk_agent.service.sync_tls import PinMismatch
from ogk_agent.service.sync_tls import make_client as make_client
from ogk_agent.store.outbox import Outbox
from ogk_agent.store.policy_cache import MAX_CACHE_BYTES
from ogk_agent.store.tokens import RefreshUncertain, Unauthorized

log = structlog.get_logger()

_HEARTBEAT_BYTES = 2048
_MAX_BUDGET_ENTRIES = 64  # the server rejects a heartbeat with more budget entries
_HEARTBEAT_REPLY_BYTES = 256 * 1024
_BATCH_REPLY_BYTES = 64 * 1024
_WIRE_FLAGS = ("clock_tamper", "policy_expired", "tls_pin_mismatch", "tray_unavailable")


@dataclass(frozen=True, slots=True)
class HeartbeatStatus:
    """Read usage and policy state together so one heartbeat describes one snapshot.

    Owner: SV-Client · Task: T-014
    """

    state: str
    used_today_sec: int
    budget_used: Mapping[str, int]
    policy_version: int
    flags: frozenset[str] = frozenset()


class _BatchReceipt(BaseModel):
    model_config = ConfigDict(extra="ignore", strict=True)
    accepted: list[str] = Field(max_length=500)
    duplicate: list[str] = Field(max_length=500)


class SyncClient(Module):
    """Keep connected state current without interrupting local enforcement.

    Owner: SV-Client · Task: T-014
    """

    name = "sync_client"

    def __init__(
        self,
        bus: EventBus,
        ctx: AgentContext,
        api: SyncApi,
        outbox: Outbox,
        *,
        device_id: UUID,
        agent_version: str,
        status: Callable[[], HeartbeatStatus],
        command_down: Callable[[], bool],
        handle_command: Callable[[SignedEnvelope], Awaitable[None]],
        uniform: Callable[[float, float], float] = random.uniform,
        sleep: Callable[[float], Awaitable[object]] = asyncio.sleep,
    ) -> None:
        super().__init__(bus, ctx)
        self._api, self._outbox = api, outbox
        self._device_id, self._agent_version = device_id, agent_version
        self._status = status
        self._command_down = command_down
        self._handle_command = handle_command
        self._uniform, self._sleep, self._started_at = uniform, sleep, ctx.clock.monotonic()
        self._task: asyncio.Task[None] | None = None
        self._policy_task: asyncio.Task[None] | None = None
        self._policy_requested = asyncio.Event()
        self._policy_lock = asyncio.Lock()
        self._code = "sync_offline"
        self._pin_mismatch = False
        self._flags: frozenset[str] = frozenset()
        # The newest server policy version the engine refused. Memory only: after a restart the
        # agent simply tries once more (no extra file to protect).
        self._last_refused = 0
        # True only while a server policy is being handed to the engine (see fetch_policy).
        self._handing_over = False
        self._advertised = 0
        bus.subscribe(StatusChanged, self._on_status)
        bus.subscribe(PolicyRejected, self._on_policy_rejected)

    async def _on_status(self, event: StatusChanged) -> None:
        self._flags = event.flags

    async def _on_policy_rejected(self, event: PolicyRejected) -> None:
        # Only blame a rejection that happens while we hand a server policy to the engine. The
        # engine may also reject its cache at any other time, and that says nothing about the server's version.
        if self._handing_over:
            version = self._advertised if event.version is None else event.version
            self._last_refused = max(self._last_refused, version)

    async def start(self) -> None:
        """Start a background loop; the agent can run while the server is offline."""
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._run(), name=self.name)
        if self._policy_task is None or self._policy_task.done():
            self._policy_task = asyncio.create_task(self._refresh_policy(), name="policy_refresh")

    async def stop(self) -> None:
        """Stop syncing and let any in-flight token rotation finish saving."""
        tasks = [task for task in (self._task, self._policy_task) if task is not None]
        self._task = self._policy_task = None
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        # Wait for any shielded refresh so closing the HTTP client cannot lose a new token.
        await self._api.wait_for_refresh()
        self._code = "sync_offline"

    async def health(self) -> HealthReport:
        # A live loop handles its own retries. Restarting it would bypass its backoff.
        if self._task is None or self._task.done():
            return HealthReport(ok=False, code="sync_offline")
        if self._policy_task is None or self._policy_task.done():
            return HealthReport(ok=False, code="policy_refresh_stopped")
        return HealthReport(ok=True, code=self._code)

    async def _run(self) -> None:
        failures = 0
        while True:
            started = self.ctx.clock.monotonic()
            try:
                delay = await self.sync_once()
            except PinMismatch:
                self._pin_mismatch = True
                self._code = "tls_pin_mismatch"
            except Unauthorized:
                self._code = "sync_unauthorized"
            except RefreshUncertain:
                self._code = "sync_token_uncertain"
            except SecretStoreError:
                # The stored token cannot be decrypted, read or saved (a file copied from another PC, a locked or
                # read-only folder). That is a local fault, not a network one, so it gets its own code and the
                # normal backoff. (A missing token file is different: the store reports "no token", which is
                # `sync_unauthorized`.)
                self._code = "sync_secret_unavailable"
            except (httpx.HTTPError, InvalidResponse, ValidationError, OSError, sqlite3.Error):
                self._code = "sync_offline"
            else:
                failures = 0
                self._code = "ok"
                await self._wait_for_heartbeat(max(0, delay - (self.ctx.clock.monotonic() - started)))
                continue
            failures += 1
            log.warning("sync_failed", code=self._code)
            ceiling = min(50, 2 ** min(failures - 1, 6))
            await self._sleep(self._uniform(ceiling, ceiling * 1.2))

    async def _wait_for_heartbeat(self, delay: float) -> None:
        # Check the command channel at least every ten seconds, even after a long server hint.
        while delay > 10:
            await self._sleep(10)
            delay -= 10
            if self._command_down():
                return
        await self._sleep(delay)

    async def sync_once(self) -> float:
        """Run one sync round and return the suggested delay until the next heartbeat."""
        status = self._status()
        code, raw = await self._api.request(
            "POST", "/heartbeat", limit=_HEARTBEAT_REPLY_BYTES, content=self._heartbeat(status)
        )
        if code != 200:
            raise InvalidResponse("heartbeat_status")
        heartbeat = HeartbeatResponse.model_validate_json(raw)
        if heartbeat.server_time.utcoffset() is None:
            raise InvalidResponse("heartbeat_time")
        self._pin_mismatch = False
        await self.bus.publish(ServerContact(heartbeat.server_time))

        # Handle commands first so a policy fetch error cannot block urgent actions or event delivery.
        await self._handle_commands(heartbeat.pending_commands)
        policy_error: Exception | None = None
        latest = heartbeat.latest_policy_version
        # Skip a version the engine already refused: refetching it every minute fixes nothing.
        if latest > status.policy_version and latest > self._last_refused:
            try:
                await self.fetch_policy(latest)
            except Exception as exc:
                policy_error = exc
        await self._flush_events()
        if policy_error is not None:
            raise policy_error

        if self._command_down():
            return 10
        if "next_heartbeat_sec" in heartbeat.model_fields_set:
            return min(300, max(10, heartbeat.next_heartbeat_sec))
        return self._uniform(50, 60)

    async def _handle_commands(self, pending: Sequence[Mapping[str, object]]) -> None:
        for command in pending:
            try:
                envelope = SignedEnvelope.model_validate(command)
            except ValidationError:
                log.warning("sync_command_malformed")
                continue
            await self._handle_command(envelope)

    def _heartbeat(self, status: HeartbeatStatus) -> bytes:
        flags = self._flags | status.flags
        if self._pin_mismatch:
            flags |= {"tls_pin_mismatch"}
        heartbeat = Heartbeat.model_validate(
            {
                "device_id": self._device_id,
                "agent_version": self._agent_version,
                "policy_version": status.policy_version,
                "state": status.state,
                "used_today_sec": status.used_today_sec,
                "outbox_len": self._outbox.count(),
                "mono_uptime_sec": max(0, int(self.ctx.clock.monotonic() - self._started_at)),
                "wall_clock_skew_sec": int(self.ctx.trusted_time.skew_seconds()),
                "flags": [flag for flag in _WIRE_FLAGS if flag in flags],
            }
        )
        return _encode_heartbeat(heartbeat, status.budget_used)

    def request_policy_refresh(self) -> None:
        """Ask the sync worker to fetch without holding up the next command."""
        self._policy_requested.set()

    async def _refresh_policy(self) -> None:
        while True:
            await self._policy_requested.wait()
            # A command during this fetch requests a second check for a newer policy.
            self._policy_requested.clear()
            try:
                await self.fetch_policy()
            except PinMismatch:
                self._pin_mismatch = True
                log.warning("policy_refresh_failed", code="tls_pin_mismatch")
            except SecretStoreError:
                log.warning("policy_refresh_failed", code="sync_secret_unavailable")
            except (httpx.HTTPError, InvalidResponse, ValidationError, OSError, Unauthorized, RefreshUncertain):
                log.warning("policy_refresh_failed", code="sync_offline")

    async def fetch_policy(self, advertised: int = 0) -> None:
        """Check for a newer policy using the latest version after any other fetch.

        `advertised` is the version the heartbeat announced (0 when a command asked for a refresh).
        """
        async with self._policy_lock:
            await self._fetch_policy(advertised)

    async def _fetch_policy(self, advertised: int) -> None:
        """Ask for a policy newer than the one in force."""
        version = self._status().policy_version
        code, body = await self._api.request(
            "GET", "/policy", limit=MAX_CACHE_BYTES, headers={"If-None-Match": f'"v{version}"'}
        )
        if code == 304:
            return
        if code != 200:
            raise InvalidResponse("policy_status")
        envelope = SignedEnvelope.model_validate_json(body)
        # publish() awaits the engine, so a refusal arrives inside this window and nowhere else.
        self._advertised, self._handing_over = advertised, True
        try:
            await self.bus.publish(PolicyReceived(envelope, "server"))
        finally:
            self._handing_over = False

    async def _flush_events(self) -> None:
        # Count once so newly recorded events cannot keep the heartbeat loop here forever.
        remaining = self._outbox.count()
        while remaining > 0:
            batch = self._outbox.batch(remaining)
            if not batch:
                return
            content = EventBatch(events=batch).model_dump_json().encode("utf-8")
            code, body = await self._api.request("POST", "/events:batch", limit=_BATCH_REPLY_BYTES, content=content)
            if code != 200:
                raise InvalidResponse("events_status")
            receipt = _BatchReceipt.model_validate_json(body)
            confirmed = {str(event.eid) for event in batch}.intersection((*receipt.accepted, *receipt.duplicate))
            self._outbox.delete(confirmed)
            if len(confirmed) < len(batch):
                # Unconfirmed rows stay at the front of the queue. Retry next round.
                return
            remaining -= len(batch)


def _encode_heartbeat(heartbeat: Heartbeat, budgets: Mapping[str, int]) -> bytes:
    # Keep the required fields intact. Add budget entries in key order until either limit stops them.
    encoded = heartbeat.model_dump_json().encode("utf-8")
    if len(encoded) > _HEARTBEAT_BYTES:
        raise InvalidResponse("heartbeat_size")
    for category in sorted(budgets):
        if len(heartbeat.budget_used) == _MAX_BUDGET_ENTRIES:
            break
        heartbeat.budget_used[category] = budgets[category]
        candidate = heartbeat.model_dump_json().encode("utf-8")
        if len(candidate) > _HEARTBEAT_BYTES:
            del heartbeat.budget_used[category]
            continue
        encoded = candidate
    return encoded
