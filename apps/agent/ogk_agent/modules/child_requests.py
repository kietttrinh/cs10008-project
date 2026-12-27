"""ChildRequestService: the service owns every request the child makes in the tray (NT3).

Before this module the tray could send a `ChildRequest`, but nothing kept it, nothing sent it to
the server, and nothing told the tray what became of it. Now:

* the bus handler only puts the request in a queue (the pipe loop must never wait on a disk or
  on the network, NT1);
* the intake task checks it, writes it to `requests.json`, THEN tells the tray "pending" (so the
  tray never shows a wait that a crash could erase);
* the delivery task sends `POST /requests` right away and keeps retrying with the same `eid`
  (a UUIDv7 the service made), so a lost answer can never create a second request;
* a decision is written to disk first and then shown to the tray; a tray that was away hears it
  when it comes back (at-least-once: "queued" for the pipe is not "shown").

The tray can only ask. It never chooses the `eid` or the child, and no decision here changes
the time ledger: minutes come only from a verified signed command (decision intake: step 6).

Owner: SV-Client · Task: T-100
"""

from __future__ import annotations

import asyncio
import contextlib
import random
import re
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from typing import Literal
from uuid import UUID

import structlog

from ogk_agent.modules.base import AgentContext, HealthReport, Module
from ogk_agent.modules.blocked_subjects import BlockedSubjects
from ogk_agent.modules.request_delivery import DeliveryResult, RequestApi, RequestSender, RetrySchedule
from ogk_agent.modules.subjects import fold_subject, strict_exe, strict_host
from ogk_agent.service.bus_messages import (
    ActiveProfileChanged,
    AppBlocked,
    ChildRequested,
    DomainBlocked,
    PolicyActivated,
    RequestAnswered,
    RequestOffered,
    ServerContact,
    TrayConnected,
    TrayLost,
)
from ogk_agent.service.event_bus import EventBus
from ogk_agent.store.request_store import MAX_ENTRIES, RequestStore, StoredRequest
from ogk_agent.store.uuid7 import UUID7Generator

log = structlog.get_logger()

MAX_MORE_TIME_MIN = 120  # the same limit as the tray dialog and `ipc.ChildRequest`
MAX_PENDING_WRONG_BLOCK = 5
WRONG_BLOCK_SPACING_SEC = 30.0  # between two accepted wrong_block requests (monotonic clock)
UNSENT_LIMIT = timedelta(minutes=30)  # a request the server never saw is dropped after this
REPLAY_WINDOW = timedelta(minutes=10)  # a decided request is repeated to trays for this long after the first offer
KEEP_UNOFFERED = timedelta(hours=24)  # and kept at most this long when no tray ever heard it
SENT_LIMIT = timedelta(hours=24)  # backstop: the server's own 30 minute expiry never reached us, so end it here
_JOBS = 64  # requests waiting for the intake task; more than this are answered "unavailable"
_CODE = re.compile(r"[a-z_]{1,64}")
FALLBACK_CODE = "decided"  # shown instead of a server code that is not a short lower-case code

Decision = Literal["approved", "rejected"]
Outcome = Literal["done", "skipped", "failed"]  # what `_update` did: wrote it, nothing to do, disk refused
_MAX_GRANTED_MIN = 1440  # the same limit as the store
_CODE_MAX = 64
_SUBJECT_MAX = 253


@dataclass(frozen=True, slots=True)
class RequestTimings:
    """Timings in seconds; tests pass their own.

    Owner: SV-Client · Task: T-100
    """

    poll_sec: float = 1.0  # how often the delivery task looks at due retries, expiry and old entries
    attempt_sec: float = 5.0  # one POST may take this long (NT3 budget)


class ChildRequestService(Module):
    """Validate, store, deliver and answer the child's requests.

    `api=None` means this PC cannot reach a server (not enrolled, no `server_url`, no keys): a
    valid request is then answered `unavailable` at once and nothing is stored.

    Owner: SV-Client · Task: T-100
    """

    name = "child_requests"

    def __init__(
        self,
        bus: EventBus,
        ctx: AgentContext,
        store: RequestStore,
        *,
        child_id: str | UUID | None,
        api: RequestApi | None,
        bound_children: Callable[[], frozenset[str]] | None = None,
        accepts: Callable[[str], bool] | None = None,
        active_child: Callable[[], str | None] | None = None,
        session_child: Callable[[int], str | None] | None = None,
        new_id: Callable[[datetime], UUID] | None = None,
        uniform: Callable[[float, float], float] = random.uniform,
        timings: RequestTimings = RequestTimings(),
    ) -> None:
        super().__init__(bus, ctx)
        self._store = store
        self._child_id = str(UUID(str(child_id))) if child_id is not None else None
        self._bound_children = bound_children
        self._active_child_fn = active_child
        self._session_child_fn = session_child
        self._accepts_child = accepts  # False while a child's data is being deleted
        self._active_child_id: str | None = self._child_id
        self._new_id = new_id or UUID7Generator()
        self._timings = timings
        if self._child_id is None and self._bound_children is None:
            api = None
        self._sender = RequestSender(api, attempt_sec=timings.attempt_sec) if api is not None else None
        self._schedule = RetrySchedule(ctx.clock, uniform)
        self._blocked_by: dict[str, BlockedSubjects] = {}  # recent blocks, per child
        self._entries: dict[str, StoredRequest] = {}
        self._loaded = False  # an unread file is not an empty one: see `decide`
        self._queue: deque[ChildRequested] = deque()  # bounded by hand, see `_on_requested`
        self._replay_session: int | None = None  # a tray adoption waiting for its replay (never dropped)
        self._work = asyncio.Event()  # set when the intake task has something to do
        self._wake = asyncio.Event()  # set to run the delivery task now instead of at the next poll
        self._write_lock = asyncio.Lock()  # one disk write at a time, so the file never goes backwards
        self._tray_session: int | None = None
        self._session_children: dict[int, str | None] = {}
        self._last_wrong_block: dict[str, float] = {}
        self._tasks: tuple[asyncio.Task[None], ...] = ()
        self._subscribe(bus)

    def _subscribe(self, bus: EventBus) -> None:
        bus.subscribe(ActiveProfileChanged, self._on_profile_changed)
        bus.subscribe(ChildRequested, self._on_requested)
        bus.subscribe(TrayConnected, self._on_tray_connected)
        bus.subscribe(TrayLost, self._on_tray_lost)
        bus.subscribe(RequestOffered, self._on_offered)
        bus.subscribe(ServerContact, self._on_server_contact)
        bus.subscribe(PolicyActivated, self._on_policy)
        bus.subscribe(AppBlocked, self._on_app_blocked)
        bus.subscribe(DomainBlocked, self._on_domain_blocked)

    def _is_multi_child(self) -> bool:
        return (
            self._bound_children is not None or self._active_child_fn is not None or self._session_child_fn is not None
        )

    def _allowed_children(self) -> frozenset[str]:
        if self._bound_children is not None:
            return frozenset(cid.lower() for cid in self._bound_children())
        return frozenset({self._child_id}) if self._child_id is not None else frozenset()

    def _current_active_child(self) -> str | None:
        if self._active_child_fn is not None:
            cid = self._active_child_fn()
            return cid.lower() if cid is not None else None
        return self._active_child_id

    def _child_for_session(self, session_id: int | None) -> str | None:
        if not self._is_multi_child():
            return self._child_id
        if session_id is not None:
            if self._session_child_fn is not None:
                cid = self._session_child_fn(session_id)
                return cid.lower() if cid is not None else None
            if session_id in self._session_children:
                return self._session_children[session_id]
        return self._current_active_child()

    def _blocked_for(self, child_id: str | None) -> BlockedSubjects:
        """One ring per child: a sibling's blocks must not make a name reportable."""
        key = (child_id or "").lower() if self._is_multi_child() else ""
        return self._blocked_by.setdefault(key, BlockedSubjects(self.ctx.clock))

    def _session_for_child(self, child_id: str) -> int | None:
        if not self._is_multi_child():
            return self._tray_session if child_id == self._child_id else None
        if self._session_child_fn is not None:  # asked live: the account may have changed
            session = self._tray_session
            return session if session is not None and self._child_for_session(session) == child_id else None
        for sid, mapped in self._session_children.items():
            if mapped == child_id:
                return sid
        return None

    # ------------------------------------------------------------ lifecycle

    async def start(self) -> None:
        """Load the stored requests, then start the intake and delivery tasks."""
        if self._tasks and not any(task.done() for task in self._tasks):
            return
        await self._cancel_tasks()
        if self._child_id is not None or self._bound_children is not None:
            async with self._write_lock:
                await self._load_entries()
            await self._forget_other_children()
        log.info("child_requests_loaded", count=len(self._entries))
        self._tasks = (
            asyncio.create_task(self._intake_loop(), name="ogk-request-intake"),
            asyncio.create_task(self._delivery_loop(), name="ogk-request-delivery"),
        )
        self._wake.set()
        self._work.set()

    async def _load_entries(self) -> None:
        """Read the file. The caller holds the write lock."""
        self._entries = {entry.eid: entry for entry in await asyncio.to_thread(self._store.load)}
        self._loaded = True

    async def _forget_other_children(self) -> None:
        """Drop requests of children that are no longer bound to this PC (T-084 §2).

        Owner: SV-Client · Task: T-100, T-084
        """
        try:
            allowed = self._allowed_children()
        except Exception:  # a damaged profile map must not delete anybody's requests
            log.warning("child_requests_filter_skipped", code="profile_map_unavailable")
            return
        own = {eid: entry for eid, entry in self._entries.items() if entry.child_id in allowed}
        if len(own) == len(self._entries):
            return
        self._entries = own  # also when the write below fails
        with contextlib.suppress(OSError):
            await asyncio.to_thread(self._store.save, list(own.values()))

    async def stop(self) -> None:
        await self._cancel_tasks()

    async def health(self) -> HealthReport:
        if self._tasks and any(task.done() for task in self._tasks):
            return HealthReport(ok=False, code="requests_task_stopped")
        return HealthReport(ok=True, code=self._store.health_code)

    async def _cancel_tasks(self) -> None:
        tasks, self._tasks = self._tasks, ()
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    # ------------------------------------------------------------ bus handlers (never block)

    async def _on_requested(self, event: ChildRequested) -> None:
        """Queue the work and return: the pipe loop that published this must not wait (NT1).

        A request that is valid but finds the queue full still gets an answer ("unavailable"), so
        the child never waits for something nobody holds. A malformed one stays silent, as always.
        """
        if len(self._queue) < _JOBS:
            self._queue.append(event)
            self._work.set()
            return
        folded = _folded(event)
        if _well_formed(folded):
            log.warning("child_request_dropped", code="request_queue_full")
            await self._reject(folded, "unavailable")
        else:
            log.warning("child_request_dropped", code="request_malformed")

    async def _on_profile_changed(self, event: ActiveProfileChanged) -> None:
        self._active_child_id = event.child_id.lower() if event.child_id is not None else None
        if self._session_child_fn is not None and self._tray_session is not None:
            self._replay_session = self._tray_session  # the tray may have said Hello before we knew
            self._work.set()

    async def _on_tray_connected(self, event: TrayConnected) -> None:
        # Its own slot, not the request queue: a flood of requests must not make the replay get lost.
        self._tray_session = event.session_id
        if self._is_multi_child():
            cid = (
                self._session_child_fn(event.session_id)
                if self._session_child_fn is not None
                else self._current_active_child()
            )
            self._session_children[event.session_id] = cid.lower() if cid is not None else None
        self._replay_session = event.session_id
        self._work.set()

    async def _on_offered(self, event: RequestOffered) -> None:
        """The bridge really queued a decision for the tray of this session: remember when it was first heard."""
        entry = self._entries.get(event.request_id)
        if entry is None or event.session_id != self._session_for_child(entry.child_id):
            return
        if entry.state == "decided" and entry.offered_at is None:
            changes = {"offered_at": self.ctx.trusted_time.now(), **self._untrusted_flag()}
            await self._update(lambda draft: _change(draft, entry.eid, changes, when=lambda e: e.offered_at is None))

    async def _on_tray_lost(self, event: TrayLost) -> None:
        if event.session_id is None:
            self._tray_session = None
            self._session_children.clear()
            return
        self._session_children.pop(event.session_id, None)
        if self._tray_session == event.session_id:
            self._tray_session = None

    async def _on_server_contact(self, _event: ServerContact) -> None:
        """The sync client just reached the server, so stop waiting and send what is queued."""
        self._schedule.reset()
        self._wake.set()

    async def _on_policy(self, event: PolicyActivated) -> None:
        policy = event.policy
        self._blocked_for(policy.child_id).set_rules(policy.domain_rules, policy.app_rules)

    async def _on_app_blocked(self, event: AppBlocked) -> None:
        self._blocked_for(event.child_id or self._current_active_child()).note(event.exe_name)

    async def _on_domain_blocked(self, event: DomainBlocked) -> None:
        self._blocked_for(event.child_id or self._current_active_child()).note(event.domain)

    # ------------------------------------------------------------ intake task

    async def _intake_loop(self) -> None:
        while True:
            await self._work.wait()
            self._work.clear()  # anything queued from now on sets it again
            session, self._replay_session = self._replay_session, None
            if session is not None:
                await self._run_replay(session)
            while self._queue:
                await self._run_job(self._queue.popleft())

    async def _run_replay(self, session_id: int) -> None:
        try:
            await self._replay(session_id)
        except Exception:
            log.error("child_request_job_failed", code="request_replay_failed")

    async def _run_job(self, event: ChildRequested) -> None:
        try:
            await self._accept(event)
        except Exception:
            log.error("child_request_job_failed", code="request_job_failed")
            if _well_formed(_folded(event)):  # a request we understood must still get an answer
                with contextlib.suppress(Exception):
                    await self._reject(_folded(event), "unavailable")

    async def _accept(self, event: ChildRequested) -> None:
        """Check one request, store it, and answer `pending` or a coded refusal."""
        event = _folded(event)
        if not _well_formed(event):
            log.warning("child_request_dropped", code="request_malformed")  # no answer: the dialog never builds this
            return
        if self._sender is None:
            await self._reject(event, "unavailable")
            return
        stamped = event.child_id.lower() if event.child_id and self._is_multi_child() else None
        child_id = stamped or self._child_for_session(event.session_id)
        if child_id is None or not self._still_bound(child_id):
            await self._reject(event, "unmapped_session")
            return
        if event.kind == "wrong_block":
            await self._accept_block_report(event, child_id)
        elif (existing := self._pending_more_time(child_id)) is not None:
            await self._offer(existing, event.session_id)  # the same id again, never a second request
        else:
            await self._store_new(event, child_id)

    async def _accept_block_report(self, event: ChildRequested, child_id: str) -> None:
        """A wrong-block report must name something blocked here, and it is kept under THAT name."""
        subject = event.subject
        # Ask "is it an exe name?" first: "game.exe" is also shaped like a host name, but no real domain ends in .exe.
        is_exe = strict_exe(subject) is not None
        blocked = self._blocked_for(child_id)
        canonical = blocked.match_exe(subject) if is_exe else blocked.match_host(subject)
        if canonical is None:
            await self._reject(event, "not_blocked")
        elif not _reportable(canonical, is_exe=is_exe):
            # The matched rule name can be wider than what the server accepts (a one-label suffix such as
            # "test" is a legal policy rule, but `POST /requests` needs a dotted host). Refuse it here, before
            # it is stored and before it uses a rate-limit slot, instead of sending it for a 422 later.
            await self._reject(event, "refused")
        elif (code := self._limit(canonical, child_id)) is not None:
            await self._reject(event, code)
        else:
            await self._store_new(replace(event, subject=canonical[:_SUBJECT_MAX]), child_id)

    def _limit(self, subject: str, child_id: str) -> str | None:
        """`rate_limited` when a limit of spec 2.2 is reached for `child_id`, else None."""
        waiting = [
            e
            for e in self._entries.values()
            if e.child_id == child_id and e.kind == "wrong_block" and e.state != "decided"
        ]
        last = self._last_wrong_block.get(child_id)
        too_soon = last is not None and self.ctx.clock.monotonic() - last < WRONG_BLOCK_SPACING_SEC
        same = any(e.subject.casefold() == subject.casefold() for e in waiting)
        if too_soon or len(waiting) >= MAX_PENDING_WRONG_BLOCK or same:
            return "rate_limited"
        return None

    async def _store_new(self, event: ChildRequested, child_id: str) -> None:
        now = self.ctx.trusted_time.now()
        entry = StoredRequest(
            eid=str(self._new_id(now)),
            child_id=child_id,
            kind=event.kind,
            subject=event.subject,
            minutes=event.minutes,
            reason=event.reason,
            state="queued",
            created_at=now,
            time_untrusted=not self.ctx.trusted_time.has_server_time(),
        )
        # Asked inside the write lock: a removal that has started must not get a new row.
        outcome = await self._update(lambda draft: self._still_bound(child_id) and _add(draft, entry))
        if outcome == "skipped" and not self._still_bound(child_id):
            await self._reject(event, "unmapped_session")
            return
        if outcome != "done":
            # "skipped": the file is full of requests nobody answered. "failed": the disk refused the write.
            await self._reject(event, "rate_limited" if outcome == "skipped" else "unavailable")
            return
        if event.kind == "wrong_block":
            self._last_wrong_block[child_id] = self.ctx.clock.monotonic()
        log.info("child_request_stored", kind=event.kind, count=len(self._entries))
        await self._publish(entry, event.session_id)  # only now: the request is on disk
        self._wake.set()

    def _still_bound(self, child_id: str) -> bool:
        if self._accepts_child is not None and not self._accepts_child(child_id):
            return False
        try:
            return self._bound_children is None or child_id in self._allowed_children()
        except Exception:  # the profile map cannot be read: refuse rather than guess
            return False

    def belongs_to(self, eid: str, child_id: str | None) -> bool:
        """Whether a command for `child_id` may answer request `eid` (unknown ids: yes).

        Owner: SV-Client · Task: T-084
        """
        entry = self._entries.get(eid)
        return entry is None or child_id is None or entry.child_id == child_id.lower()

    def _pending_more_time(self, child_id: str) -> StoredRequest | None:
        return next(
            (
                e
                for e in self._entries.values()
                if e.child_id == child_id and e.kind == "more_time" and e.state != "decided"
            ),
            None,
        )

    # ------------------------------------------------------------ answers to the tray

    async def decide(self, eid: str, decision: Decision, *, minutes: int | None = None, reason_code: str = "") -> bool:
        """Write a command's decision before it can be acknowledged.

        False means the request needs no change. A write failure must reach command intake, and so
        must a store that could not be read yet: the request may be in it.

        Owner: SV-Client · Task: T-100
        """
        self._require_loaded()
        outcome = await self._record_decision(eid, decision, minutes=minutes, reason_code=reason_code)
        if outcome == "failed":
            raise OSError("requests_write_failed")
        return outcome == "done"

    def accepts_minutes(self, eid: str) -> bool:
        """Whether a grant may answer this request. Asked before any time is added.

        A request this PC no longer knows still accepts one: the parent signed it, and only the
        display is lost. A closed request does not: an approved one got its time already, and a
        refused one could not record the new answer, so every repeat would add the time again.
        Raises while the file has not been read, because then every request looks unknown.

        Owner: SV-Client · Task: T-100
        """
        self._require_loaded()
        entry = self._entries.get(eid)
        return entry is None or (entry.kind == "more_time" and entry.state != "decided")

    def _require_loaded(self) -> None:
        if (self._child_id is not None or self._bound_children is not None) and not self._loaded:
            raise OSError("requests_not_loaded")

    def session_of(self, child_id: str) -> int | None:
        """The session of this child's tray, if it has one.

        Owner: SV-Client · Task: T-084
        """
        return self._session_for_child(child_id.lower())

    async def clear(self, child_id: str | None = None, tray: int | None = None) -> None:
        """Forget requests on disk (for one child when `child_id` is given, else all), or raise (`purge`, NT2).

        Owner: SV-Client · Task: T-100, T-084
        """
        target = child_id.lower() if child_id is not None else None
        async with self._write_lock:
            if not self._loaded:  # a resumed removal runs before `start`
                await self._load_entries()
            gone = [e for e in self._entries.values() if target is None or e.child_id == target]
            kept = {eid: entry for eid, entry in self._entries.items() if entry not in gone}
            self._queue = deque(e for e in self._queue if target is not None and e.child_id != target)
            await asyncio.to_thread(self._store.save, list(kept.values()))
            await asyncio.to_thread(self._store.clear_damaged_copies)
            self._entries = kept
        if target is None:
            self._blocked_by.clear()
        else:
            self._blocked_by.pop(target, None)
        for entry in gone:
            if entry.state == "decided" and entry.offered_at is not None:
                continue  # the tray heard this answer
            self._schedule.forget(entry.eid)
            session = tray if tray is not None else self._session_for_child(entry.child_id)
            if session is None:  # end the wait shown to that child only
                continue
            if entry.state == "decided":  # decided a moment ago: say the real answer, not "expired"
                await self._publish(entry, session)
            else:
                await self.bus.publish(
                    RequestAnswered(entry.eid, "rejected", entry.kind, entry.subject, None, "expired", session)
                )

    async def mark_not_applied(self, eid: str) -> None:
        """Close a pending request when the meter could not add time.

        Owner: SV-Client · Task: T-100
        """
        await self.decide(eid, "rejected", reason_code="not_applied")

    async def _record_decision(
        self, eid: str, decision: Decision, *, minutes: int | None = None, reason_code: str = ""
    ) -> Outcome:
        """Save before telling the tray, and back off delivery if the disk refuses.

        Owner: SV-Client · Task: T-100
        """

        def can_decide(entry: StoredRequest) -> bool:
            # A more-time approval can only come from a grant that added time.
            return entry.state != "decided" and (
                entry.kind != "more_time" or decision == "rejected" or (minutes is not None and minutes > 0)
            )

        changes: dict[str, object] = {
            "state": "decided",
            "decision": decision,
            "decision_minutes": None if minutes is None else min(max(minutes, 0), _MAX_GRANTED_MIN),
            "reason_code": _safe_code(reason_code),
            "decided_at": self.ctx.trusted_time.now(),
            **self._untrusted_flag(),
        }
        outcome = await self._update(lambda draft: _change(draft, eid, changes, when=can_decide))
        if outcome == "failed":
            self._schedule.failed(eid, DeliveryResult("retry"))
        if outcome != "done":
            return outcome
        self._schedule.forget(eid)
        log.info("child_request_decided", code=_safe_code(reason_code) or decision)
        entry = self._entries[eid]
        await self._offer(entry, self._session_for_child(entry.child_id))
        return "done"

    def _untrusted_flag(self) -> dict[str, object]:
        """`time_untrusted` for a timestamp taken before the server set the clock, else nothing."""
        return {} if self.ctx.trusted_time.has_server_time() else {"time_untrusted": True}

    async def _offer(self, entry: StoredRequest, session_id: int | None) -> None:
        """Publish the entry's current state for the tray. The bridge answers with `RequestOffered`."""
        if session_id is not None:  # no tray: the replay on the next adoption does it
            await self._publish(entry, session_id)

    async def _publish(self, entry: StoredRequest, session_id: int | None) -> None:
        pending = entry.state != "decided"
        await self.bus.publish(
            RequestAnswered(
                request_id=entry.eid,
                status="pending" if pending else entry.decision or "rejected",
                kind=entry.kind,
                subject=entry.subject,
                minutes=(entry.minutes if entry.kind == "more_time" else None) if pending else entry.decision_minutes,
                reason_code="" if pending else entry.reason_code,
                session_id=session_id,
            )
        )

    async def _reject(self, event: ChildRequested, code: str) -> None:
        """Answer a request that was not stored. It gets a fresh id so the tray still sees a status."""
        log.info("child_request_rejected", kind=event.kind, code=code)
        request_id = str(self._new_id(self.ctx.trusted_time.now()))
        await self.bus.publish(
            RequestAnswered(request_id, "rejected", event.kind, event.subject, None, code, event.session_id)
        )

    async def _replay(self, session_id: int) -> None:
        """A tray was adopted: tell it again about every request of THAT session's child only."""
        await self._prune()
        target_child = self._child_for_session(session_id)
        if target_child is None:
            return
        for eid in list(self._entries):
            entry = self._entries.get(eid)
            # The tray may have left again while this waited in the queue; then there is nobody to tell.
            if (
                entry is not None
                and entry.child_id == target_child
                and session_id == self._session_for_child(target_child)
            ):
                await self._offer(entry, session_id)

    # ------------------------------------------------------------ delivery task

    async def _delivery_loop(self) -> None:
        while True:
            try:
                await asyncio.wait_for(self._wake.wait(), self._timings.poll_sec)
            except TimeoutError:
                pass
            self._wake.clear()
            try:
                await self.run_pass()
            except Exception:
                log.error("child_request_pass_failed", code="request_pass_failed")

    async def run_pass(self) -> None:
        """One round: re-stamp early times, drop what is old, then send what is due."""
        await self._restamp()
        await self._drop_unsent()
        await self._prune()
        if self._sender is None:
            return
        for entry in list(self._entries.values()):
            if entry.state == "queued" and self._schedule.due(entry.eid):
                await self._deliver(entry)

    async def _deliver(self, entry: StoredRequest) -> None:
        """One POST for one request. Whatever goes wrong, the request waits for its next turn."""
        assert self._sender is not None  # run_pass checked
        try:
            result = await self._sender.send(entry)
        except Exception:  # an error nobody planned for must not leave this request retried at every poll
            result = DeliveryResult("retry")
        await self._apply(entry.eid, result)

    async def _apply(self, eid: str, result: DeliveryResult) -> None:
        current = self._entries.get(eid)
        if current is None or current.state != "queued":
            return  # decided or dropped while the POST was in flight: a late answer never undoes that
        if result.outcome == "refused":
            await self._record_decision(eid, "rejected", reason_code="refused")
        elif result.outcome != "sent":
            self._schedule.failed(eid, result)
            log.warning("child_request_send_failed", code=result.outcome)
        else:
            sent = await self._update(lambda draft: _change(draft, eid, {"state": "sent"}, when=_is_queued))
            if sent == "failed":
                self._schedule.failed(eid, DeliveryResult("retry"))  # not on disk: send again later, same eid
                return
            self._schedule.forget(eid)
            await self._finish_from_reply(current, result)

    async def _finish_from_reply(self, entry: StoredRequest, result: DeliveryResult) -> None:
        """A repeat answer may already carry the decision (the push can be lost).

        Only a refusal, or an approved wrong_block report, ends the request here. An approved
        `more_time` stays `sent`: minutes are shown only after the signed `add_minutes` was applied
        (spec 2.4, Q1 (e)), and finishing it now would make that later command impossible to match.
        """
        if result.decision == "rejected" or (result.decision == "approved" and entry.kind == "wrong_block"):
            await self._record_decision(
                entry.eid, result.decision, minutes=result.minutes, reason_code=result.reason_code
            )
        elif result.decision is not None:
            log.info("child_request_approval_waits", code="awaits_command")

    async def _restamp(self) -> None:
        """The server set the clock for the first time: give early timestamps trusted values.

        A request made while the PC clock was wrong would otherwise look hours too old (or too young)
        the moment real time arrives. Its age starts now instead.
        """
        if not self.ctx.trusted_time.has_server_time():
            return
        if not any(entry.time_untrusted for entry in self._entries.values()):
            return
        now = self.ctx.trusted_time.now()
        await self._update(lambda draft: _restamp(draft, now))

    async def _drop_unsent(self) -> None:
        """End what the server will never answer: unsent after 30 minutes, "sent" after a day.

        The server owns the expiry of a request it has; the 24 hour limit is only a backstop so
        that a request can not stay on the PC for ever when that expiry never reaches us.
        """
        if not self.ctx.trusted_time.has_server_time():
            return  # the age comes from trusted time; without it the request is kept and checked later
        now = self.ctx.trusted_time.now()
        for entry in list(self._entries.values()):
            age = now - entry.created_at
            if entry.state == "queued" and age >= UNSENT_LIMIT:
                await self._record_decision(entry.eid, "rejected", reason_code="unsent")
            elif entry.state == "sent" and age >= SENT_LIMIT:
                await self._record_decision(entry.eid, "rejected", reason_code="expired")

    async def _prune(self) -> None:
        if not self.ctx.trusted_time.has_server_time():
            return  # the ages of decided requests need trusted time too
        now = self.ctx.trusted_time.now()
        if any(_forgettable(entry, now) for entry in self._entries.values()):
            await self._update(lambda draft: _forget(draft, now))

    # ------------------------------------------------------------ disk

    async def _update(self, change: Callable[[dict[str, StoredRequest]], bool]) -> Outcome:
        """Apply `change` to a copy, write the copy in a worker thread, and keep it only if the write worked.

        Why a copy: memory and disk must never disagree. The delivery task reads the same entries,
        and it must not see (and POST) a request that is not on disk yet, nor keep a change the
        disk refused. The lock makes every change wait for the one before it.
        The worker thread keeps a slow disk from freezing the event loop that reads the pipe (NT1).
        """
        async with self._write_lock:
            draft = dict(self._entries)
            if not change(draft):
                return "skipped"
            try:
                await asyncio.to_thread(self._store.save, list(draft.values()))
            except (OSError, ValueError):
                log.error("requests_store_write_failed", code="requests_write_failed")
                return "failed"
            self._entries = draft
        return "done"


def _add(draft: dict[str, StoredRequest], entry: StoredRequest) -> bool:
    """Add a request. At the limit make room: first a decided one a tray already heard, then the oldest decided."""
    if len(draft) >= MAX_ENTRIES:
        decided = [e for e in draft.values() if e.state == "decided"]
        heard = [e for e in decided if e.offered_at is not None]
        victim = next(iter(heard or decided), None)
        if victim is None:
            return False
        del draft[victim.eid]
    draft[entry.eid] = entry
    return True


def _change(
    draft: dict[str, StoredRequest],
    eid: str,
    changes: dict[str, object],
    *,
    when: Callable[[StoredRequest], bool],
) -> bool:
    """Replace one entry with a validated copy. False when it is gone or `when` says it no longer applies."""
    current = draft.get(eid)
    if current is None or not when(current):
        return False
    # model_validate, not model_copy: a copy skips the field limits, and a file that breaks them is
    # moved aside as "damaged" at the next start, which would lose every pending request.
    draft[eid] = StoredRequest.model_validate({**current.model_dump(), **changes})
    return True


def _restamp(draft: dict[str, StoredRequest], now: datetime) -> bool:
    changed = False
    for eid, entry in list(draft.items()):
        if entry.time_untrusted:
            changes = {
                "created_at": now,
                "decided_at": now if entry.decided_at is not None else None,
                "offered_at": now if entry.offered_at is not None else None,
                "time_untrusted": False,
            }
            draft[eid] = StoredRequest.model_validate({**entry.model_dump(), **changes})
            changed = True
    return changed


def _folded(event: ChildRequested) -> ChildRequested:
    """The same request with the typed subject lower-cased (only a wrong_block names one)."""
    if event.kind != "wrong_block":
        return event
    return replace(event, subject=fold_subject(event.subject))


def _safe_code(code: str) -> str:
    """A short lower-case code is kept; anything else (a sentence from the server) becomes a fixed code."""
    if not code:
        return ""
    return code if _CODE.fullmatch(code) else FALLBACK_CODE


def _forget(draft: dict[str, StoredRequest], now: datetime) -> bool:
    gone = [eid for eid, entry in draft.items() if _forgettable(entry, now)]
    for eid in gone:
        del draft[eid]
    return bool(gone)


def _is_queued(entry: StoredRequest) -> bool:
    return entry.state == "queued"


def _well_formed(event: ChildRequested) -> bool:
    """The rules of spec 2.1: a more_time request names nothing, a wrong_block names one clean subject."""
    if event.kind == "more_time":
        return 1 <= event.minutes <= MAX_MORE_TIME_MIN and event.reason is not None and event.subject == ""
    clean = strict_host(event.subject) or strict_exe(event.subject)
    return event.minutes == 0 and event.reason is None and clean is not None


def _reportable(subject: str, *, is_exe: bool) -> bool:
    """True when the matched name passes the same strict check the child's own text passed.

    The service stores and sends the RULE's name, not the typed text, so that name must also be
    something the server's request contract accepts (a dotted host or a bare `name.exe`).
    """
    return (strict_exe(subject) if is_exe else strict_host(subject)) is not None


def _forgettable(entry: StoredRequest, now: datetime) -> bool:
    """A decided request goes 10 minutes after a tray first heard it, or 24 hours after the decision."""
    if entry.state != "decided" or entry.decided_at is None:
        return False
    heard_long_ago = entry.offered_at is not None and now - entry.offered_at >= REPLAY_WINDOW
    return heard_long_ago or now - entry.decided_at >= KEEP_UNOFFERED
