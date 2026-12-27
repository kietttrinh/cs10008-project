"""Which child is at the PC: console account -> SID -> child profile (F4.1, T-084).

Children who share a PC each use their own Windows account. This module turns the account at
the console into an `ActiveProfileChanged`, so no other module has to know about SIDs.

The SID is personal data about this PC. It lives only inside `_lookup`, on a worker thread:
never in an attribute, a message, a log line or an exception that leaves that function.

Owner: SV-Client · Task: T-084
"""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

import structlog

from ogk_agent.modules.base import AgentContext, HealthReport, Module
from ogk_agent.platform.session_signals import SessionInfo
from ogk_agent.service.bus_messages import ActiveProfileChanged, PowerEvent, SessionChanged
from ogk_agent.service.event_bus import EventBus

log = structlog.get_logger()

RETRY_DELAYS_SEC = (1.0, 2.0, 4.0, 8.0)  # the last one repeats for as long as the answer is unknown

LOOKUP_TIMEOUT_SEC = 5.0
MAX_LOOKUPS_IN_FLIGHT = 3  # a hung Windows call keeps its thread, so only this many may exist
_UNRESOLVED = "profile_unresolved"
_MAP_UNAVAILABLE = "profile_map_unavailable"
_NOT_CONFIRMED = -1  # no real Windows session has a negative id


class ProfileLookup(Protocol):
    """Port: the local `SID -> child_id` map.

    Owner: SV-Client · Task: T-084
    """

    def child_of(self, sid: str) -> str | None:
        """Child bound to this account. None ONLY when the map was read and has no such SID.

        A damaged or unreadable map must raise: answering None would turn a child into the parent.
        Called on a worker thread.
        """
        ...


@dataclass(frozen=True, slots=True)
class _Answer:
    """What one lookup learned, without the account it asked about."""

    child_id: str | None
    resolved: bool
    code: str = "ok"  # health code
    error_type: str | None = None  # class name only; exception text may hold a SID
    session: int | None = None  # console session the account was read for


class ProfileResolver(Module):
    """Publish the active child; unknown is retried and is never reported as the parent.

    Owner: SV-Client · Task: T-084
    """

    name = "profile_resolver"

    def __init__(
        self,
        bus: EventBus,
        ctx: AgentContext,
        *,
        sessions: SessionInfo,
        profiles: ProfileLookup,
        retry_delays: Sequence[float] = RETRY_DELAYS_SEC,
        lookup_timeout: float = LOOKUP_TIMEOUT_SEC,
    ) -> None:
        if not retry_delays or any(delay <= 0 for delay in retry_delays):
            raise ValueError("retry_delays needs at least one delay, all above zero")
        if lookup_timeout <= 0:
            raise ValueError("lookup_timeout must be above zero")
        super().__init__(bus, ctx)
        self._sessions = sessions
        self._profiles = profiles
        self._delays = tuple(retry_delays)
        self._timeout = lookup_timeout
        self._lookups: set[asyncio.Future[_Answer]] = set()  # outlive stop(): threads cannot be stopped
        self._counter: asyncio.Future[int] | None = None
        self._recount = False
        self._concurrent = False  # more than one user session was last seen
        self._logged: tuple[str, str] | None = None  # last failure written to the log
        self._running = False
        self._generation = 0  # only the newest lookup may be applied
        self._failures = 0
        self._timer: asyncio.TimerHandle | None = None
        self._tasks: set[asyncio.Task[None]] = set()
        self._publishing = asyncio.Lock()
        self._published: ActiveProfileChanged | None = None  # None: nothing said yet
        self._code = _UNRESOLVED
        self._confirmed: int | None = _NOT_CONFIRMED  # console session of the published answer
        # The bus has no unsubscribe, so subscribe once and ignore events while stopped.
        bus.subscribe(SessionChanged, self._on_session)
        bus.subscribe(PowerEvent, self._on_power)

    @property
    def active_child(self) -> str | None:
        """The mapped child, or None; `resolved` tells the parent apart from unknown."""
        return None if self._published is None else self._published.child_id

    @property
    def resolved(self) -> bool:
        return self._published is not None and self._published.resolved

    @property
    def busy(self) -> bool:
        """A lookup is running, or its answer is still being handed to the other modules.

        Owner: SV-Client · Task: T-084
        """
        return bool(self._tasks)

    def confirms(self, session: int | None) -> bool:
        """Whether the published answer was read for this console session.

        After a fast user switch the old answer stays published until the new lookup ends;
        this is how the gate and the meter know not to use it for the new session.
        """
        return self._confirmed == session

    async def start(self) -> None:
        if not self._running:
            self._running = True
            self.refresh()

    async def stop(self) -> None:
        self._running = False
        self._generation += 1
        self._cancel_retry()
        tasks = [task for task in self._tasks if task is not asyncio.current_task()]
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        self._published, self._code, self._logged = None, _UNRESOLVED, None
        self._confirmed = _NOT_CONFIRMED
        self._recount = self._concurrent = False

    async def health(self) -> HealthReport:
        """Unknown is a state to show, not a fault: restarting the module would not fix it."""
        return HealthReport(ok=True, code=self._code)

    def refresh(self) -> None:
        """Look again, e.g. after a profile was added or removed. Returns at once.

        It does not wait for the answer, so a handler of `ActiveProfileChanged` may call it.
        """
        self._failures = 0
        self._resolve_soon()

    async def wait_idle(self) -> None:
        """Wait for the work in flight (not for a scheduled retry)."""
        while True:
            pending: set[asyncio.Future[object]] = set(self._tasks)
            if self._counter is not None and not self._counter.done():
                pending.add(self._counter)
            if not pending:
                return
            await asyncio.wait(pending)

    async def _on_session(self, event: SessionChanged) -> None:
        # A lock keeps the binding. Every other kind reads the console afresh, so no session filter.
        if event.kind != "lock":
            self.refresh()

    async def _on_power(self, event: PowerEvent) -> None:
        if event.kind == "resume":
            self.refresh()

    def _resolve_soon(self) -> None:
        """A task, not an await: the bus calls handlers in order and Windows may be slow."""
        if not self._running:
            return
        self._cancel_retry()
        self._generation += 1
        task = asyncio.create_task(self._resolve(self._generation), name="profile-resolve")
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _resolve(self, generation: int) -> None:
        """The answer goes out first; the session count only feeds a warning and follows."""
        answer = await self._bounded_lookup(generation)
        if answer is None or generation != self._generation:
            return  # a newer lookup exists: this answer may describe the previous account
        if not answer.resolved:
            self._schedule_retry()
        self._count_soon()
        await self._apply(generation, answer)

    async def _bounded_lookup(self, generation: int) -> _Answer | None:
        """Give up after the timeout; None when superseded while waiting for a free thread.

        The abandoned thread keeps running and nobody reads its late answer.
        """
        try:
            async with asyncio.timeout(self._timeout):
                while len(self._lookups) >= MAX_LOOKUPS_IN_FLIGHT:
                    await asyncio.wait(self._lookups, return_when=asyncio.FIRST_COMPLETED)
                if generation != self._generation:
                    return None
                lookup = asyncio.ensure_future(asyncio.to_thread(self._lookup))
                self._lookups.add(lookup)
                lookup.add_done_callback(self._lookups.discard)
                return await asyncio.shield(lookup)
        except TimeoutError:
            return _Answer(None, False, _UNRESOLVED, error_type="TimeoutError")

    def _lookup(self) -> _Answer:
        """Ask Windows and the map, and drop the SID before returning."""
        code = _UNRESOLVED
        try:
            session = self._sessions.active_console_session()
            sid = self._sessions.active_console_sid()
            if not isinstance(sid, str) or not sid:
                return _Answer(None, False, code)
            code = _MAP_UNAVAILABLE
            child_id = self._profiles.child_of(sid)
            if self._sessions.active_console_session() != session:
                # The user switched between the two questions: this SID may not be of this session.
                return _Answer(None, False, _UNRESOLVED)
        except Exception as error:
            return _Answer(None, False, code, error_type=type(error).__name__)
        return _Answer(child_id, True, session=session)

    def _count_soon(self) -> None:
        """One counting thread at most: a stalled one is left alone and counts again later."""
        if self._counter is not None and not self._counter.done():
            self._recount = True
            return
        self._recount = False
        self._counter = asyncio.ensure_future(asyncio.to_thread(self._count_sessions))
        self._counter.add_done_callback(self._note_sessions)

    def _count_sessions(self) -> int:
        """Worker thread. A failure answers 0, which means unknown."""
        try:
            return self._sessions.user_session_count()
        except Exception as error:
            log.warning("session_count_failed", error_type=type(error).__name__)
            return 0

    def _note_sessions(self, counted: asyncio.Future[int]) -> None:
        """Warn once each time the PC goes from one user session to several."""
        if counted.cancelled() or not self._running:
            return
        count = counted.result()
        if count > 0:  # unknown keeps the last state
            if count > 1 and not self._concurrent:
                log.warning("concurrent_user_sessions_detected", count=count)
            self._concurrent = count > 1
        if self._recount:
            self._count_soon()

    async def _apply(self, generation: int, answer: _Answer) -> None:
        """Publish in order: the lock stops two changes interleaving across consumers."""
        async with self._publishing:
            if generation != self._generation:
                return
            self._log_failure(answer)
            self._code = answer.code
            event = ActiveProfileChanged(answer.child_id, answer.resolved)
            # Set before publishing: a consumer handling the event may ask `confirms` at once.
            confirmed = answer.session if answer.resolved else _NOT_CONFIRMED
            # The same child in a new session is news: DNS waits for it before it filters again.
            moved, self._confirmed = confirmed != self._confirmed, confirmed
            if event == self._published and not moved:
                return
            self._published = event
            self._log_change(answer)
            await self.bus.publish(event)

    def _log_failure(self, answer: _Answer) -> None:
        """One line per change of (code, error type), so retries do not flood the log."""
        if answer.resolved:
            self._logged = None
        elif answer.error_type is not None and self._logged != (answer.code, answer.error_type):
            self._logged = (answer.code, answer.error_type)
            log.warning("profile_lookup_failed", code=answer.code, error_type=answer.error_type)

    def _log_change(self, answer: _Answer) -> None:
        outcome = "unresolved" if not answer.resolved else "parent" if answer.child_id is None else "child"
        log.info("active_profile_changed", code=outcome)

    def _schedule_retry(self) -> None:
        """A timer, so that cancelling a retry can never cancel a publication half way."""
        delay = self._delays[min(self._failures, len(self._delays) - 1)]
        self._failures += 1
        self._timer = asyncio.get_running_loop().call_later(delay, self._resolve_soon)

    def _cancel_retry(self) -> None:
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None
