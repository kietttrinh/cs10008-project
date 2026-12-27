"""Ask the server which notices the child may see, and keep the answer in memory (NT5).

Three things happen on the server that the PC cannot know by itself (a clock change, too many reports in
a day, a profile removed). This module fetches those notices and holds them so the tray's "what changed"
tab can show them next to the local rule changes.

Why it looks the way it does:

* It fetches on demand, never on a timer. One fetch follows the first server contact (after a random
  0-60 s so a thousand PCs that start together do not call at the same second), and one more when the
  tab asks for the list while the copy is older than five minutes.
* The snapshot lives in memory only. Nothing is written to disk, so there is nothing to clean up when a
  profile is removed or the program is uninstalled.
* The child id comes from the active policy (the event bus), never from a caller. A tray cannot ask for
  somebody else's notices.
* A "generation" counter marks which binding (which child on this PC) a snapshot or a request belongs to.
  An answer that arrives for an older binding is thrown away.
* It does not touch `SyncClient`: a failing notice feed never changes the sync status or the heartbeat.

Owner: SV-Client · Task: T-108
"""

from __future__ import annotations

import asyncio
import random
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Literal, Protocol
from urllib.parse import urlencode

import httpx
import structlog
from ogk_core.domain.child_notices import MAX_NOTICES, Notice, clean
from ogk_core.protocol.messages import ChildNoticesPage

from ogk_agent.modules.base import AgentContext, Module
from ogk_agent.service.bus_messages import PolicyActivated, ServerContact
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.sync_api import InvalidResponse
from ogk_agent.store.tokens import RefreshUncertain, Unauthorized

log = structlog.get_logger()

NOTICES_PATH = "/notices"  # the SyncApi base URL already ends with /api/v1/
_REPLY_LIMIT = 64 * 1024
_FIRST_FETCH_MAX_DELAY_SEC = 60.0
_BACKOFF_BASE_SEC = 30.0
_MAX_WAIT_SEC = 3600.0  # the longest any cooldown may last: 404 hold, Retry-After and backoff ceiling
_MAX_EXPONENT = 7  # 30 * 2**7 already passes the ceiling, and a bigger exponent only grows the number
_RATE_JITTER_SEC = 30.0


class NoticesApi(Protocol):
    """The part of `SyncApi` this module uses, so tests can pass a fake or a `SyncApi` over a fake transport."""

    async def request(
        self,
        method: str,
        path: str,
        *,
        limit: int,
        content: bytes | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> tuple[int, bytes]: ...


@dataclass(frozen=True, slots=True)
class _Failure:
    """What a failed request means for the next attempt."""

    kind: Literal["unbound", "unauthorized", "rate", "backoff"]
    wait_sec: float = 0.0


def _retry_after(headers: httpx.Headers) -> float | None:
    """Read `Retry-After` in seconds, capped at an hour. `None` means "no usable hint"."""
    value = headers.get("Retry-After", "").strip()
    if not value.isascii() or not value.isdecimal():
        return None  # the date form and junk are not worth parsing for a request this small
    if len(value) > 7:
        return _MAX_WAIT_SEC  # "a very long time" means the longest wait we allow, not none
    return min(float(value), _MAX_WAIT_SEC)


def _classify(error: Exception) -> _Failure:
    """Turn an exception into a plan. The real `SyncApi` raises `HTTPStatusError` for every 4xx and 5xx."""
    if isinstance(error, httpx.HTTPStatusError):
        status = error.response.status_code
        if status == 404:
            return _Failure("unbound")  # the server says this child is not bound to this PC
        if status == 401:
            return _Failure("unauthorized")
        if status == 429:
            wait = _retry_after(error.response.headers)
            if wait is not None:
                return _Failure("rate", wait)
    elif isinstance(error, Unauthorized | RefreshUncertain):
        return _Failure("unauthorized")
    return _Failure("backoff")  # 5xx, timeouts, bad bodies, pin mismatch, OSError and anything unexpected


def _outcome(task: asyncio.Task[bool]) -> bool:
    """Read a finished fetch without ever raising (a cancelled fetch means "nothing changed")."""
    if task.cancelled() or task.exception() is not None:
        return False
    return task.result()


class ServerNotices(Module):
    """Hold the child's server notices in memory and refresh them when asked.

    Owner: SV-Client · Task: T-108
    """

    name = "server_notices"

    def __init__(
        self,
        bus: EventBus,
        ctx: AgentContext,
        *,
        api: NoticesApi,
        uniform: Callable[[float, float], float] = random.uniform,
        sleep: Callable[[float], Awaitable[object]] = asyncio.sleep,
    ) -> None:
        super().__init__(bus, ctx)
        self._api, self._uniform, self._sleep = api, uniform, sleep
        self._child_id: str | None = None  # from the active policy only
        self._generation = 0
        # None means "no answer held". A held empty tuple is a real answer: "the server recorded nothing".
        self._snapshot: tuple[Notice, ...] | None = None
        self._fetched_at = 0.0
        # Two cooldowns on the monotonic clock. The 404 hold belongs to the binding (a new child may ask at
        # once); the backoff belongs to the server (switching users must not hammer a struggling server).
        self._unbound_until = 0.0
        self._unbound_child: str | None = None  # the child the 404 hold belongs to
        self._backoff_until = 0.0
        self._failures = 0
        self._fetch: asyncio.Task[bool] | None = None
        self._fetch_generation = 0
        self._first_contact: asyncio.Task[None] | None = None
        self._contact_seen = False  # a heartbeat reached the server at least once
        self._first_scheduled = False  # the one delayed first fetch has been scheduled
        self._stopped = False
        bus.subscribe(PolicyActivated, self._on_policy)
        bus.subscribe(ServerContact, self._on_contact)

    @property
    def state(self) -> Literal["ok", "unavailable"]:
        """`ok` while a server answer is held (even an empty one), otherwise `unavailable`."""
        return "ok" if self._snapshot is not None else "unavailable"

    @property
    def generation(self) -> int:
        """Counts bindings; a result tagged with an older number is never shown."""
        return self._generation

    def snapshot(self) -> tuple[Notice, ...]:
        """The notices held now. Memory only (decision D4): nothing is ever written to disk."""
        return self._snapshot or ()

    def bump_generation(self) -> None:
        """Start a new binding: drop the snapshot and the 404 hold. An old request's answer will be discarded."""
        self._generation += 1
        self._snapshot = None

    async def start(self) -> None:
        """Allow fetching. The bus subscriptions were made in the constructor, so there is nothing to open."""
        self._stopped = False

    async def stop(self) -> None:
        """Cancel the delayed first fetch and any request, and wait for them. Idempotent."""
        self._stopped = True
        tasks = [task for task in (self._first_contact, self._fetch) if task is not None]
        self._first_contact = self._fetch = None
        self._contact_seen = self._first_scheduled = False  # after a restart the first fetch may be scheduled again
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    async def refresh_if_stale(self, *, max_age_sec: float = 300.0) -> bool:
        """Fetch now if the snapshot is older than `max_age_sec` and no cooldown runs; join a request in flight.

        Returns True when this call ended with a changed snapshot or state. It never raises (a cancelled
        caller still gets `CancelledError`, as asyncio requires).
        """
        while not self._stopped and self._child_id is not None:
            task = self._fetch
            if task is not None and not task.done():
                same_binding = self._fetch_generation == self._generation
                # `wait` does not cancel the task if this caller is cancelled: the others still need it.
                await asyncio.wait({task})
                if same_binding:
                    return _outcome(task)
                continue  # that answer belongs to an old binding; look again for this one
            if self._is_fresh(max_age_sec) or self._cooling_down():
                return False
            # No await between the checks above and the task below, so two callers cannot both start one.
            task = self._start_fetch(self._child_id)
            await asyncio.wait({task})
            return _outcome(task)
        return False

    # ------------------------------------------------------------ bus events

    async def _on_policy(self, event: PolicyActivated) -> None:
        # The child of the active policy is the only child this module ever asks about.
        # An empty id is the built-in policy of a PC without a child: no child, no request.
        child_id = event.policy.child_id or None
        if child_id != self._child_id:
            self._child_id = child_id
            self.bump_generation()
        self._maybe_schedule_first_fetch()  # a child can become known after the first contact (new PC)

    async def _on_contact(self, event: ServerContact) -> None:
        # This runs inside the heartbeat's publish(): only schedule, never sleep or fetch here.
        self._contact_seen = True
        self._maybe_schedule_first_fetch()

    def _maybe_schedule_first_fetch(self) -> None:
        """Schedule the single delayed fetch once the server was reached AND the child is known."""
        if self._stopped or self._first_scheduled or not self._contact_seen or self._child_id is None:
            return
        self._first_scheduled = True
        self._first_contact = asyncio.create_task(self._first_fetch(), name="server_notices_first_fetch")

    async def _first_fetch(self) -> None:
        # A random delay spreads the first request of many PCs that started together.
        await self._sleep(self._uniform(0, _FIRST_FETCH_MAX_DELAY_SEC))
        if self._child_id is None:
            # The child went away while we waited: keep the trigger for the next policy that names one.
            self._first_scheduled = False
            return
        await self.refresh_if_stale()

    # ------------------------------------------------------------ one request

    def _is_fresh(self, max_age_sec: float) -> bool:
        age = self.ctx.clock.monotonic() - self._fetched_at
        return self._snapshot is not None and age < max_age_sec

    def _cooling_down(self) -> bool:
        now = self.ctx.clock.monotonic()
        # The 404 hold is a fact about one child: another child may ask at once, the same child may not.
        held = self._unbound_until if self._child_id == self._unbound_child else 0.0
        return now < max(held, self._backoff_until)

    def _start_fetch(self, child_id: str) -> asyncio.Task[bool]:
        self._fetch_generation = self._generation
        self._fetch = asyncio.create_task(self._fetch_once(child_id, self._generation), name="server_notices_fetch")
        return self._fetch

    async def _fetch_once(self, child_id: str, generation: int) -> bool:
        """Ask once and apply the outcome, unless the binding changed while waiting."""
        outcome: tuple[tuple[Notice, ...], int] | Exception
        try:
            outcome = await self._download(child_id)
        except Exception as error:
            outcome = error
        if generation != self._generation or self._stopped:
            return False  # an answer for an old binding, or after stop(), changes nothing
        before = (self._snapshot, self.state)
        if isinstance(outcome, Exception):
            self._apply_failure(outcome)
        else:
            self._apply_success(*outcome)
        return (self._snapshot, self.state) != before

    async def _download(self, child_id: str) -> tuple[tuple[Notice, ...], int]:
        query = urlencode({"child_id": child_id, "limit": MAX_NOTICES})
        status, raw = await self._api.request("GET", f"{NOTICES_PATH}?{query}", limit=_REPLY_LIMIT)
        if status != 200 or len(raw) > _REPLY_LIMIT:
            raise InvalidResponse("notices_status")
        page = ChildNoticesPage.model_validate_json(raw)
        # Server-anchored time: a child who moves the PC clock cannot make a future notice look current.
        return clean(page.entries, now=self.ctx.trusted_time.now())

    # ------------------------------------------------------------ applying an outcome

    def _apply_success(self, notices: tuple[Notice, ...], dropped: int) -> None:
        self._snapshot = notices
        self._fetched_at = self.ctx.clock.monotonic()
        self._failures = 0
        self._backoff_until = 0.0
        if self._unbound_child == self._child_id:
            self._unbound_until, self._unbound_child = 0.0, None  # only this child's own hold ends
        # Only the allowed log keys (NT2): one count for what is shown, one for what the allowlist removed.
        log.info("server_notices_fetched", count=len(notices))
        if dropped:
            log.warning("server_notices_dropped", count=dropped)

    def _apply_failure(self, error: Exception) -> None:
        failure = _classify(error)
        now = self.ctx.clock.monotonic()
        if failure.kind == "unbound":
            self._snapshot = None
            self._unbound_child, self._unbound_until = self._child_id, now + _MAX_WAIT_SEC
        elif failure.kind == "rate":
            # The server's own wait plus jitter, so every PC that was told "60 s" does not return at 60.0 s.
            self._backoff_until = now + failure.wait_sec + self._uniform(0, _RATE_JITTER_SEC)
        elif failure.kind in ("backoff", "unauthorized"):
            # A 401 is swallowed (the other modules own the credentials) but it still backs off: otherwise
            # every tab open would make SyncApi try to refresh the token again.
            self._failures += 1
            ceiling = min(_MAX_WAIT_SEC, _BACKOFF_BASE_SEC * 2 ** min(self._failures - 1, _MAX_EXPONENT))
            self._backoff_until = now + self._uniform(0, ceiling)  # "full jitter": anywhere from now to the ceiling
        # Only a code and the exception's class name are logged: a pydantic message would quote the input.
        log.warning("server_notices_failed", code=failure.kind, error_type=type(error).__name__)
