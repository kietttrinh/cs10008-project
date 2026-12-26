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
from datetime import datetime, timedelta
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
from ogk_agent.store.sync_state import SyncStateStore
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
_SYNC_BLOCKED_LONG_AFTER = timedelta(days=7)


@dataclass(frozen=True, slots=True)
class HeartbeatStatus:
    """Read usage and policy state together so one heartbeat describes one snapshot.

    Owner: SV-Client · Task: T-014, T-084
    """

    state: str
    used_today_sec: int
    budget_used: Mapping[str, int]
    policy_version: int
    flags: frozenset[str] = frozenset()
    active_child_id: str | None = None
    policy_versions: Mapping[str, int] | None = None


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
        self._last_refused = 0
        self._last_refused_by_child: dict[str, int] = {}
        self._etags: dict[str, str] = {}
        self._paused_children: set[str] = set()
        self._unmapped = 0
        self._several_seen = False  # the server's map has named more than one child
        self._handing_over = False
        self._handing_over_child: str | None = None
        self._advertised = 0
        self._init_sync_state(ctx)
        bus.subscribe(StatusChanged, self._on_status)
        bus.subscribe(PolicyRejected, self._on_policy_rejected)

    def _init_sync_state(self, ctx: AgentContext) -> None:
        self._state_store = SyncStateStore(ctx.data_dir / "sync_state.json")
        saved = self._state_store.load()
        self._had_multiple_profiles = saved.had_multiple_profiles
        self._contract_v2_seen = saved.contract_v2_seen
        self._first_unauthorized_at = saved.first_unauthorized_at
        self._contract_fallback = False
        # A PC that had several children waits for the server to say who is still bound.
        self._awaiting_binding = saved.had_multiple_profiles
        self._sent_map = False

    async def _on_status(self, event: StatusChanged) -> None:
        self._flags = event.flags

    async def _on_policy_rejected(self, event: PolicyRejected) -> None:
        # Only blame a rejection that happens while we hand a server policy to the engine. The
        # engine may also reject its cache at any other time, and that says nothing about the server's version.
        if self._handing_over:
            version = self._advertised if event.version is None else event.version
            if self._handing_over_child is not None:
                prev = self._last_refused_by_child.get(self._handing_over_child, 0)
                self._last_refused_by_child[self._handing_over_child] = max(prev, version)
            else:
                self._last_refused = max(self._last_refused, version)

    def sync_block_code(self) -> str | None:
        """Return `sync_blocked` or `sync_blocked_long` when sync is blocked by 401 or 422 fallback.

        Owner: SV-Client · Task: T-084
        """
        if self._first_unauthorized_at is not None:
            elapsed = self.ctx.trusted_time.now() - self._first_unauthorized_at
            return "sync_blocked_long" if elapsed >= _SYNC_BLOCKED_LONG_AFTER else "sync_blocked"
        if self._contract_fallback:
            return "sync_blocked"
        return None

    def sync_blocked_since(self) -> datetime | None:
        """Trusted UTC timestamp of the first continuous 401, or None when sync is not blocked by 401.

        Owner: SV-Client · Task: T-084
        """
        return self._first_unauthorized_at

    def _save_sync_state(self) -> None:
        try:
            self._state_store.save(
                had_multiple_profiles=self._had_multiple_profiles,
                contract_v2_seen=self._contract_v2_seen,
                first_unauthorized_at=self._first_unauthorized_at,
            )
        except OSError:
            log.warning("sync_state_save_failed")

    def _note_unauthorized(self) -> None:
        if self._first_unauthorized_at is None:
            self._first_unauthorized_at = self.ctx.trusted_time.now()
            self._save_sync_state()
        self._code = "sync_blocked_long" if self.sync_block_code() == "sync_blocked_long" else "sync_unauthorized"

    def _clear_unauthorized(self) -> None:
        if self._first_unauthorized_at is not None:
            self._first_unauthorized_at = None
            self._save_sync_state()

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
        return HealthReport(ok=True, code=self._code, detail=self.sync_block_code() or "")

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
                self._note_unauthorized()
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
                self._code = "sync_blocked" if self._contract_fallback else "ok"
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
        """Run one sync round (bindings, commands, policies, uploads) and return next delay."""
        status = self._status()
        self._remember_multi_profile(status)
        try:
            heartbeat = await self._send_heartbeat(status)
        except Unauthorized:
            self._note_unauthorized()
            raise
        self._pin_mismatch = False
        self._clear_unauthorized()
        self._update_contract(heartbeat)
        await self.bus.publish(ServerContact(heartbeat.server_time))

        # A map answer confirms the bindings; so does a round that could not ask for one,
        # and a server that does not know the map (contract < 2).
        old_server = self._sent_map and heartbeat.latest_policy_versions is None and heartbeat.contract < 2
        if old_server:
            self._forget_contract()
        if heartbeat.latest_policy_versions is not None or not self._sent_map or old_server:
            self._awaiting_binding = False
        # Order of one round (T-084 §2): bindings, commands, policies, uploads.
        self._reconcile_bindings(status, heartbeat)
        await self._handle_commands(heartbeat.pending_commands)
        after_commands = self._status() if heartbeat.pending_commands else status
        policy_error = await self._sync_policies(after_commands, heartbeat)
        await self._flush_events()
        if policy_error is not None:
            raise policy_error
        return self._next_delay(heartbeat)

    def _remember_multi_profile(self, status: HeartbeatStatus) -> None:
        if status.policy_versions is not None and len(status.policy_versions) > 1 and not self._had_multiple_profiles:
            self._had_multiple_profiles = True
            self._save_sync_state()

    def _keep_the_map(self) -> None:
        """The server binds several children here: keep asking for the map, whatever is undone."""
        self._several_seen = True
        if not self._had_multiple_profiles:
            self._had_multiple_profiles = True
            self._save_sync_state()

    def expect_more_children(self) -> Callable[[], None]:
        """Ask for the server's map from now on, before a second child is bound.

        If the PC stops right after the server bound him, the map is then what keeps the
        first child's updates coming and shows the binding this PC does not have. The
        returned function takes it back when the server bound nobody.

        Owner: SV-Client · Task: T-109
        """
        if self._had_multiple_profiles:
            return lambda: None
        self._had_multiple_profiles = True
        self._save_sync_state()

        def undo() -> None:
            if self._several_seen:  # a heartbeat meanwhile proved there is more than one child
                return
            self._had_multiple_profiles = False
            self._save_sync_state()

        return undo

    def _use_profile_map(self, status: HeartbeatStatus) -> bool:
        return status.policy_versions is not None and self._had_multiple_profiles and self._contract_v2_seen

    async def _send_heartbeat(self, status: HeartbeatStatus) -> HeartbeatResponse:
        send_map = self._sent_map = self._use_profile_map(status)
        try:
            code, raw = await self._api.request(
                "POST",
                "/heartbeat",
                limit=_HEARTBEAT_REPLY_BYTES,
                content=self._heartbeat(status, include_map=send_map),
            )
        except httpx.HTTPStatusError as exc:
            if not (send_map and exc.response.status_code == 422):
                raise
            code, raw = await self._fallback_scalar_heartbeat(status)
        if code == 422 and send_map:
            code, raw = await self._fallback_scalar_heartbeat(status)
        if code != 200:
            raise InvalidResponse("heartbeat_status")
        heartbeat = HeartbeatResponse.model_validate_json(raw)
        if heartbeat.server_time.utcoffset() is None:
            raise InvalidResponse("heartbeat_time")
        return heartbeat

    async def _fallback_scalar_heartbeat(self, status: HeartbeatStatus) -> tuple[int, bytes]:
        """Fall back to scalar heartbeat after a 422 from an older server without erasing anything."""
        self._sent_map = False
        self._forget_contract()
        return await self._api.request(
            "POST", "/heartbeat", limit=_HEARTBEAT_REPLY_BYTES, content=self._heartbeat(status, include_map=False)
        )

    def _forget_contract(self) -> None:
        """Send the scalar heartbeat until the server says contract 2 again."""
        self._contract_v2_seen = False
        self._contract_fallback = True
        self._code = "sync_blocked"
        self._save_sync_state()
        log.warning("heartbeat_contract_fallback", code="sync_blocked")

    def _update_contract(self, heartbeat: HeartbeatResponse) -> None:
        if heartbeat.contract >= 2 and (not self._contract_v2_seen or self._contract_fallback):
            self._contract_v2_seen = True
            self._contract_fallback = False
            self._save_sync_state()

    def _reconcile_bindings(self, status: HeartbeatStatus, heartbeat: HeartbeatResponse) -> None:
        """Pause sync for children missing from the server's map; never erase anything."""
        if heartbeat.latest_policy_versions is None:
            self._paused_children.clear()
            return
        server_bound = {str(cid).lower() for cid in heartbeat.latest_policy_versions}
        if len(server_bound) > 1:
            self._keep_the_map()
        local_children = set(status.policy_versions) if status.policy_versions is not None else set()
        self._paused_children = {cid.lower() for cid in local_children if cid.lower() not in server_bound}
        if status.policy_versions is not None:
            self._report_unmapped(server_bound - {cid.lower() for cid in local_children})

    def _report_unmapped(self, unmapped: set[str]) -> None:
        """Say once how many children the server binds to this PC that no account here has.

        Nothing is enforced for them; adding the child again on this PC repairs it.
        """
        if len(unmapped) != self._unmapped:
            self._unmapped = len(unmapped)
            if unmapped:
                log.warning("sync_child_not_mapped", count=self._unmapped)

    async def _sync_policies(self, status: HeartbeatStatus, heartbeat: HeartbeatResponse) -> Exception | None:
        """Fetch outdated policies: per child when the server sent a map, else scalar."""
        if self._awaiting_binding:
            return None
        if status.policy_versions is not None:
            self._forget_removed(status.policy_versions)
            if heartbeat.latest_policy_versions is not None:
                return await self._sync_child_policies(status.policy_versions, heartbeat.latest_policy_versions)
            return await self._fetch_behind(status.policy_versions, heartbeat.latest_policy_version)
        latest = heartbeat.latest_policy_version
        if latest > status.policy_version and latest > self._last_refused:
            try:
                await self.fetch_policy(latest)
            except Exception as exc:
                return exc
        return None

    def _forget_removed(self, local_versions: Mapping[str, int]) -> None:
        """A removed child's refusals and validators must not outlive him."""
        local = {cid.lower() for cid in local_versions}
        for table in (self._last_refused_by_child, self._etags):
            for cid in [cid for cid in table if cid not in local]:
                del table[cid]

    async def _fetch_behind(self, local_versions: Mapping[str, int], latest: int) -> Exception | None:
        """A scalar round on a shared PC: the one number cannot say whose rules are newer."""
        oldest = min(local_versions.values(), default=None)
        # Several children: somebody with no rules yet is asked for too.
        unknown = len(local_versions) > 1 and oldest == 0
        if oldest is None or (latest <= oldest and not unknown):
            return None
        wanted = {
            cid: version
            for cid, version in local_versions.items()
            if not (refused := self._last_refused_by_child.get(cid.lower(), 0)) or latest > refused
        }
        return await self._fetch_each(wanted, latest)

    async def _fetch_each(self, local_versions: Mapping[str, int], advertised: int = 0) -> Exception | None:
        """Ask for every child that is not paused; one failure does not stop the others."""
        first_error: Exception | None = None
        for cid in sorted(local_versions):
            if cid.lower() in self._paused_children:
                continue
            try:
                await self.fetch_policy(advertised, child_id=cid.lower())
            except httpx.HTTPStatusError as exc:
                if exc.response.status_code != 404:  # 404: no rules for this child yet
                    first_error = first_error or exc
            except Exception as exc:
                first_error = first_error or exc
        return first_error

    async def refresh_policies(self) -> None:
        """Ask now for the newest policy of every child this PC serves."""
        versions = self._status().policy_versions
        if versions is None:
            await self.fetch_policy()
        elif not self._awaiting_binding and (error := await self._fetch_each(versions)) is not None:
            raise error

    async def _sync_child_policies(
        self, local_versions: Mapping[str, int], server_versions: Mapping[UUID, int]
    ) -> Exception | None:
        first_error: Exception | None = None
        server_by_str = {str(cid).lower(): ver for cid, ver in server_versions.items()}
        for cid, current in sorted(local_versions.items()):
            norm = cid.lower()
            if norm in self._paused_children or norm not in server_by_str:
                continue
            latest = server_by_str[norm]
            if latest > current and latest > self._last_refused_by_child.get(norm, 0):
                try:
                    await self.fetch_policy(latest, child_id=norm)
                except Exception as exc:
                    if first_error is None:
                        first_error = exc
        return first_error

    def _next_delay(self, heartbeat: HeartbeatResponse) -> float:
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

    def _heartbeat(self, status: HeartbeatStatus, *, include_map: bool = False) -> bytes:
        flags = self._flags | status.flags
        if self._pin_mismatch:
            flags |= {"tls_pin_mismatch"}
        payload: dict[str, object] = {
            "device_id": self._device_id,
            "agent_version": self._agent_version,
            "policy_version": self._scalar_version(status, include_map),
            "state": status.state,
            "used_today_sec": status.used_today_sec,
            "outbox_len": self._outbox.count(),
            "mono_uptime_sec": max(0, int(self.ctx.clock.monotonic() - self._started_at)),
            "wall_clock_skew_sec": int(self.ctx.trusted_time.skew_seconds()),
            "flags": [flag for flag in _WIRE_FLAGS if flag in flags],
        }
        if include_map and status.policy_versions is not None:
            payload["active_child_id"] = UUID(status.active_child_id) if status.active_child_id else None
            payload["policy_versions"] = {UUID(cid): ver for cid, ver in status.policy_versions.items()}
        heartbeat = Heartbeat.model_validate(payload)
        return _encode_heartbeat(heartbeat, status.budget_used)

    @staticmethod
    def _scalar_version(status: HeartbeatStatus, include_map: bool) -> int:
        """Today's heartbeat of a one-child PC names its policy whoever is at the console."""
        versions = status.policy_versions
        if include_map or status.active_child_id is not None or versions is None or len(versions) != 1:
            return status.policy_version
        return next(iter(versions.values()))

    def request_policy_refresh(self) -> None:
        """Ask the sync worker to fetch without holding up the next command."""
        self._policy_requested.set()

    async def _refresh_policy(self) -> None:
        while True:
            await self._policy_requested.wait()
            # A command during this fetch requests a second check for a newer policy.
            self._policy_requested.clear()
            try:
                await self.refresh_policies()
            except PinMismatch:
                self._pin_mismatch = True
                log.warning("policy_refresh_failed", code="tls_pin_mismatch")
            except SecretStoreError:
                log.warning("policy_refresh_failed", code="sync_secret_unavailable")
            except (httpx.HTTPError, InvalidResponse, ValidationError, OSError, Unauthorized, RefreshUncertain):
                log.warning("policy_refresh_failed", code="sync_offline")

    async def fetch_policy(self, advertised: int = 0, *, child_id: str | None = None) -> None:
        """Check for a newer policy using the latest version after any other fetch.

        `advertised` is the version the heartbeat announced (0 when a command asked for a refresh).
        When `child_id` is given, fetches `GET /policy?child_id=<cid>` with a per-child ETag.
        """
        async with self._policy_lock:
            await self._fetch_policy(advertised, child_id=child_id)

    async def _fetch_policy(self, advertised: int, *, child_id: str | None = None) -> None:
        """Ask for a policy newer than the one in force."""
        status = self._status()
        if child_id is not None:
            current = (status.policy_versions or {}).get(child_id, 0)
            path = f"/policy?child_id={child_id}"
            etag = self._etags.get(child_id) or f'"{child_id}:v{current}"'
            if etag != f'"{child_id}:v{current}"':
                etag = f'"{child_id}:v{current}"'
        else:
            path = "/policy"
            etag = f'"v{status.policy_version}"'
        code, body = await self._api.request("GET", path, limit=MAX_CACHE_BYTES, headers={"If-None-Match": etag})
        if code == 304:
            if child_id is not None:
                self._etags[child_id] = etag
            return
        if code != 200:
            raise InvalidResponse("policy_status")
        envelope = SignedEnvelope.model_validate_json(body)
        # publish() awaits the engine, so a refusal arrives inside this window and nowhere else.
        self._advertised, self._handing_over, self._handing_over_child = advertised, True, child_id
        try:
            await self.bus.publish(PolicyReceived(envelope, "server"))
        finally:
            self._handing_over = False
            self._handing_over_child = None
        if child_id is not None:
            refreshed = (self._status().policy_versions or {}).get(child_id, 0)
            self._etags[child_id] = f'"{child_id}:v{refreshed}"'

    async def _flush_events(self) -> None:
        if self._awaiting_binding or self.ctx.clock.monotonic() < self._flush.not_before:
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
        batch = self._outbox.batch(self._flush.limit, exclude_children=self._paused_children)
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
                batch = self._outbox.batch(self._flush.limit, exclude_children=self._paused_children)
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
