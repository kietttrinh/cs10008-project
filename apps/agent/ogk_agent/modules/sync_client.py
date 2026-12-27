"""Report device status, receive policies and commands, and deliver queued events.

Owner: SV-Client · Task: T-014
"""

from __future__ import annotations

import asyncio
import gzip
import json
import random
import sqlite3
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from uuid import UUID

import httpx
import structlog
from ogk_core.domain.events import UsageEvent
from ogk_core.protocol.messages import EventBatch, EventBatchReceipt, Heartbeat, HeartbeatResponse, SignedEnvelope
from pydantic import ValidationError

from ogk_agent.modules.base import AgentContext, HealthReport, Module
from ogk_agent.platform.ports import SecretStoreError
from ogk_agent.service.bus_messages import PolicyReceived, PolicyRejected, ServerContact, StatusChanged
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.sync_api import EventsAnswer, InvalidResponse, SyncApi
from ogk_agent.service.sync_tls import PinMismatch
from ogk_agent.service.sync_tls import make_client as make_client
from ogk_agent.store.outbox import Outbox
from ogk_agent.store.policy_cache import MAX_CACHE_BYTES
from ogk_agent.store.tokens import RefreshUncertain, Unauthorized

log = structlog.get_logger()

_HEARTBEAT_BYTES = 2048
_MAX_BUDGET_ENTRIES = 64  # the server rejects a heartbeat with more budget entries
_HEARTBEAT_REPLY_BYTES = 256 * 1024
_DEFAULT_BATCH_LIMIT = 500
_EVENT_POSTS_PER_ROUND = 10
_GZIP_THRESHOLD = 1024
# Event uploads share the heartbeat round. A slow server must not delay the next heartbeat, and with it
# urgent commands and policy delivery within 60 s (F4.2), so the uploads of one round stop after this long.
_FLUSH_BUDGET_SEC = 20.0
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


@dataclass(slots=True)
class _FlushState:
    """What the event upload remembers between rounds (spec T-102 §3.3).

    `limit` is the next batch size; `size_limit` is the largest size the server accepted after a 413.
    `search_end` is the last eid of a batch that got a 422 while its broken row is being searched for;
    `plain_retry_end` the same for a gzip batch waiting for its plain retry. `not_before` is the
    monotonic time before which a 429 forbids uploads.

    Owner: SV-Client · Task: T-102
    """

    limit: int = _DEFAULT_BATCH_LIMIT
    size_limit: int = _DEFAULT_BATCH_LIMIT
    search_end: str | None = None
    not_before: float = 0
    gzip_enabled: bool = True
    gzip_confirmed: bool = False
    plain_retry_end: str | None = None


class EventsRefused(Exception):
    """The server refused a batch and the queued rows need to wait for a retry.

    Owner: SV-Client · Task: T-102
    """


class _BatchGone(Exception):
    """The rows of the batch left the outbox (a purge) while a request was in flight; send nothing more.

    Owner: SV-Client · Task: T-106
    """


class _EventBudgetExhausted(Exception):
    """The next event request belongs to the next heartbeat round (ten requests a round, spec T-102 AC6).

    Owner: SV-Client · Task: T-102
    """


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
        finish_commands: Callable[[], Awaitable[None]] | None = None,
        uniform: Callable[[float, float], float] = random.uniform,
        sleep: Callable[[float], Awaitable[object]] = asyncio.sleep,
    ) -> None:
        super().__init__(bus, ctx)
        self._api, self._outbox = api, outbox
        self._device_id, self._agent_version = device_id, agent_version
        self._status = status
        self._command_down = command_down
        self._handle_command = handle_command
        self._finish_commands = finish_commands
        self._uniform, self._sleep, self._started_at = uniform, sleep, ctx.clock.monotonic()
        self._task: asyncio.Task[None] | None = None
        self._policy_task: asyncio.Task[None] | None = None
        self._policy_requested = asyncio.Event()
        self._policy_lock = asyncio.Lock()
        self._code = "sync_offline"
        self._flush = _FlushState()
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
        if self._finish_commands is not None:
            # A heartbeat can bring a command after the channel drained its own; it must still finish.
            await self._finish_commands()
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
            except EventsRefused:
                self._code = "sync_events_refused"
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
        if self.ctx.clock.monotonic() < self._flush.not_before:
            return
        remaining = _EVENT_POSTS_PER_ROUND

        def spend_post() -> None:
            nonlocal remaining
            # An event retry after token refresh also uses a server burst slot.
            if remaining == 0:
                raise _EventBudgetExhausted
            remaining -= 1

        deadline = asyncio.get_running_loop().time() + _FLUSH_BUDGET_SEC
        while remaining:
            batch = self._next_event_batch()
            if not batch:
                self._reset_batch_limits()
                return
            budget = asyncio.timeout_at(deadline)
            try:
                async with budget:
                    answer = await self._post_event_batch(batch, spend_post)
            except _EventBudgetExhausted:
                break
            except _BatchGone:
                continue  # the next batch is read from the outbox, which no longer holds those rows
            except TimeoutError:
                if not budget.expired():
                    raise  # the request's own timeout: a network fault, as before
                # Out of time for this round. The rows of an interrupted request stay queued and are sent again;
                # the server stores each eid once, so a resend never duplicates an event.
                log.info("sync_events_paused", code="flush_budget")
                return
            if not self._apply_event_answer(batch, answer):
                return
        if self._outbox.count() == 0:
            self._reset_batch_limits()

    async def _post_event_batch(self, batch: list[UsageEvent], spend_post: Callable[[], None]) -> EventsAnswer:
        raw = EventBatch(events=batch).model_dump_json().encode("utf-8")
        use_gzip = self._flush.gzip_enabled and len(raw) > _GZIP_THRESHOLD
        content = gzip.compress(raw, compresslevel=6, mtime=0) if use_gzip else raw
        eids = [event.eid for event in batch]

        def before_post() -> None:
            # Runs before every request of this batch: the first, the retry after a token refresh and the plain
            # retry. The bytes above sit in memory, so a purge that ran meanwhile must stop them here.
            if not self._outbox.holds_all(eids):
                raise _BatchGone
            spend_post()

        answer = await self._api.post_events(content, gzip=use_gzip, before_post=before_post)
        if use_gzip and answer.status == 200:
            self._flush.gzip_confirmed = True
        elif use_gzip and not self._flush.gzip_confirmed and answer.status in {400, 415, 422}:
            # Save the boundary in case the plain retry has to wait for another round.
            self._flush.gzip_enabled = False
            self._flush.plain_retry_end = str(batch[-1].eid)
            answer = await self._api.post_events(raw, gzip=False, before_post=before_post)
        self._flush.plain_retry_end = None
        return answer

    def _next_event_batch(self) -> list[UsageEvent]:
        batch = self._outbox.batch(self._flush.limit)
        if not batch:
            return batch
        head = str(batch[0].eid)
        search_end, plain_end = self._flush.search_end, self._flush.plain_retry_end
        if search_end is not None and head > search_end:
            # The failing batch has left the queue without a row being isolated (evicted, rejected, or the 422
            # did not repeat). Its halved size must not throttle the rows behind it, so go back to the size
            # limit and read the batch again at that size.
            self._flush.search_end = None
            if self._flush.limit < self._flush.size_limit:
                self._flush.limit = self._flush.size_limit
                batch = self._outbox.batch(self._flush.limit)
                head = str(batch[0].eid)
        if plain_end is not None and head > plain_end:
            self._flush.plain_retry_end = None
        ends = [end for end in (self._flush.search_end, self._flush.plain_retry_end) if end is not None]
        if not ends:
            return batch
        # Newer rows were not in the failing batch and wait until the retry or search ends.
        end = min(ends)
        return [event for event in batch if str(event.eid) <= end]

    def _reset_batch_limits(self) -> None:
        self._flush.limit = self._flush.size_limit = _DEFAULT_BATCH_LIMIT
        self._flush.search_end = None
        self._flush.plain_retry_end = None

    def _apply_event_answer(self, batch: list[UsageEvent], answer: EventsAnswer) -> bool:
        status = answer.status
        if status == 200:
            # Keep any unconfirmed rows at the head and try again next round.
            return self._apply_receipt(batch, answer.body)
        if status == 413:
            self._reduce_batch_size(len(batch))
            return True
        if status == 422:
            self._handle_invalid_events(batch, answer.body)
            return True
        if status == 429:
            self._defer_event_uploads(answer.retry_after)
            return False
        if 400 <= status < 500:
            raise EventsRefused(f"events_{status}")
        raise InvalidResponse("events_status")

    def _defer_event_uploads(self, retry_after: str | None) -> None:
        seconds = 60.0
        if retry_after and retry_after.isascii() and retry_after.isdigit():
            # Very large values become infinity and are still capped after jitter.
            seconds = float(retry_after)
        delay = min(86_400, max(1, seconds * (1 + self._uniform(0, 0.2))))
        self._flush.not_before = self.ctx.clock.monotonic() + delay

    def _reduce_batch_size(self, size: int) -> None:
        if size == 1:
            raise EventsRefused("batch_too_large")
        self._flush.limit = self._flush.size_limit = size // 2

    def _handle_invalid_events(self, batch: list[UsageEvent], body: bytes) -> None:
        indexes = _valid_event_indexes(body, len(batch))
        if indexes:
            self._drop_events(batch[i].eid for i in indexes)
        elif len(batch) == 1:
            self._drop_events((batch[0].eid,))
            self._flush.search_end = None
            # A previous 413 still limits how large a request the server will accept.
            self._flush.limit = self._flush.size_limit
        else:
            self._flush.search_end = max(self._flush.search_end or "", str(batch[-1].eid))
            self._flush.limit = len(batch) // 2

    def _drop_events(self, eids: Iterable[UUID]) -> None:
        dropped = set(eids)
        self._outbox.delete(dropped)
        log.warning("sync_event_dropped", code="invalid_request", count=len(dropped))

    def _apply_receipt(self, batch: list[UsageEvent], body: bytes) -> bool:
        receipt = EventBatchReceipt.model_validate_json(body)
        sent = {event.eid for event in batch}
        rejected = sent.intersection(receipt.rejected)
        confirmed = sent.intersection(receipt.accepted + receipt.duplicate) | rejected
        self._outbox.delete(confirmed)
        if rejected:
            log.info("sync_events_rejected", count=len(rejected))
        return confirmed == sent


def _valid_event_indexes(body: bytes, size: int) -> set[int]:
    """Read the row numbers a 422 names, keeping only safe ones (spec T-102 §3.3).

    A body that is not JSON, a `loc` outside `["body", "events", i]`, a JSON boolean or an index outside the
    batch is ignored, so the caller falls back to halving instead of dropping a row on a guess.

    Owner: SV-Client · Task: T-102
    """
    try:
        data = json.loads(body)
    except (ValueError, RecursionError):
        return set()
    errors = data.get("errors") if isinstance(data, dict) else None
    if not isinstance(errors, list):
        return set()
    indexes: set[int] = set()
    for error in errors:
        loc = error.get("loc") if isinstance(error, dict) else None
        if not isinstance(loc, list) or len(loc) < 3 or loc[:2] != ["body", "events"]:
            continue
        index = loc[2]
        # A JSON boolean is not a row number, even though Python treats it as an integer.
        if type(index) is int and 0 <= index < size:
            indexes.add(index)
    return indexes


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
