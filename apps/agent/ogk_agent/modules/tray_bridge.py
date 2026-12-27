"""TrayBridge: connects the service to the tray in the child's session over the pipe.

The service runs in session 0 and cannot show anything or read the child's input. This module
accepts the tray's connection, turns its reports into bus events and turns the service's
decisions into messages. It decides nothing about rules: the tray can only report and ask,
and no message from it can unlock, add time or change a rule.

Owner: SV-Client · Task: T-015, T-090, T-084, T-098, T-115
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from typing import Any

import structlog
from ogk_core.protocol import ipc

from ogk_agent.ipc import tray_messages
from ogk_agent.ipc.pipe_server import PipeConnection, PipeNameTaken, PipeServer
from ogk_agent.ipc.tray_changes import ChangesSource, ConsoleChangesSource, LogPicker
from ogk_agent.ipc.tray_conversation import RulesSource, TrayConversation
from ogk_agent.ipc.tray_link import TrayLink
from ogk_agent.ipc.tray_presence import HelloAdmission, HelloCommit, TrayPresence
from ogk_agent.ipc.tray_status import StatusFeed, StatusProvider, TodayFeed, TodayProvider
from ogk_agent.modules.base import AgentContext, HealthReport, Module
from ogk_agent.modules.profile_scope import ProfileScope
from ogk_agent.platform.session_signals import SessionInfo
from ogk_agent.service.bus_messages import (
    ActiveProfileChanged,
    AppBlocked,
    ChildRequested,
    DomainBlocked,
    GraceStarted,
    LockRequested,
    PolicyActivated,
    QuotaWarning,
    RequestAnswered,
    RequestOffered,
    SessionChanged,
    UnlockGranted,
)
from ogk_agent.service.event_bus import EventBus
from ogk_agent.store.rule_changes import RuleChangeStore

log = structlog.get_logger()

_QUEUE_SIZE = 256
_NOTICES = (QuotaWarning, GraceStarted, LockRequested, AppBlocked, DomainBlocked)

# The rule-change log (one file, or a way to pick the log of the child at the PC) and "is a policy
# active?" (a missing log is only "empty" while none is).
ChangesInputs = tuple[RuleChangeStore | LogPicker, Callable[[], bool]]


@dataclass(frozen=True, slots=True)
class BridgeTimings:
    """Timings in seconds; tests pass their own.

    Owner: SV-Client · Task: T-015
    """

    hello_sec: float = 5.0  # a client must say Hello within this
    send_sec: float = 2.0  # one write may take this long before the tray counts as stuck
    tick_sec: float = 1.0
    status_sec: float = 5.0  # an unchanged status is repeated this often
    flush_sec: float = 0.5  # at stop, how long queued messages may still leave
    silent_sec: float = 15.0  # time an unlocked tray may stay silent before the gate closes (NT1)
    query_sec: float = 5.0  # minimum time between usage replies on one connection (the status cadence)


class TrayBridge(Module):
    """Accept the tray, forward events both ways and report the pipe's health.

    While its session is unlocked, the tray must send a frame within each silence interval
    (`BridgeTimings.silent_sec`). Locking pauses that deadline and unlocking starts a full
    interval. Closing the owning connection publishes `TrayLost` in either state.

    Attach the enforcement gate to the bus BEFORE building this module, and build it AFTER
    the modules whose state `status` reads: handlers run in subscription order.

    Owner: SV-Client · Task: T-015
    """

    name = "tray_bridge"

    def __init__(
        self,
        bus: EventBus,
        ctx: AgentContext,
        *,
        server: PipeServer,
        sessions: SessionInfo,
        status: StatusProvider,
        today: TodayProvider,
        changes: ChangesInputs | None = None,
        rules: RulesSource | None = None,
        send_lock_now: bool,
        timings: BridgeTimings = BridgeTimings(),
        queue_size: int = _QUEUE_SIZE,
        admit_hello: HelloAdmission | None = None,
        commit_hello: HelloCommit | None = None,
        child_at_console: Callable[[], str | None] | None = None,
    ) -> None:
        super().__init__(bus, ctx)
        self._server = server
        self._presence = TrayPresence(bus, sessions, admit_hello=admit_hello, commit_hello=commit_hello)
        # The bridge owns the presence, so it builds the source. Without `changes` a changes query gets no reply.
        self._changes: ChangesSource | None = None
        if changes is not None:
            self._changes = ConsoleChangesSource(changes[0], self._presence, changes[1])
        self._rules = rules  # without it a rules query gets no reply
        self._feed = StatusFeed(ctx.clock, status, self.send, interval_sec=timings.status_sec)
        self._today = TodayFeed(ctx.clock, today, self.send, interval_sec=timings.status_sec)
        self._send_lock_now = send_lock_now  # False in overlay mode: the coordinator shows the lock
        self._timings = timings
        self._queue_size = queue_size
        self._running = False
        self._failure: str | None = None
        self._rule_owner = ""  # who set the rules, for the grace message (NT4)
        self._scope = ProfileScope()
        self._child_at_console = child_at_console  # None: a PC without profiles, nothing to attribute
        self._loops: tuple[asyncio.Task[None], ...] = ()
        self._conversations: set[asyncio.Task[None]] = set()
        self._subscribe()

    def _subscribe(self) -> None:
        # Once, here: the supervisor restarts this same object.
        for event_type in _NOTICES:
            self.bus.subscribe(event_type, self._on_notice)
        self.bus.subscribe(ActiveProfileChanged, self._on_profile)
        self.bus.subscribe(PolicyActivated, self._on_policy)
        self.bus.subscribe(UnlockGranted, self._on_unlock)
        self.bus.subscribe(RequestAnswered, self._on_request_answered)
        self.bus.subscribe(SessionChanged, self._presence.session_changed)

    async def start(self) -> None:
        """Claim the pipe name and begin accepting. A taken name is reported, not raised."""
        if self._running:
            return
        try:
            await self._server.start()
        except PipeNameTaken:
            self._failure = PipeNameTaken.code
            log.warning("pipe_squatted")  # threat S9: serve nothing, the gate stays closed
            return
        self._failure = None
        self._running = True
        self._presence.open()
        self._loops = (
            asyncio.create_task(self._accept(), name="ogk-pipe-accept"),
            asyncio.create_task(self._run_ticks(), name="ogk-pipe-tick"),
        )

    async def stop(self) -> None:
        """Release the tray (publishing `TrayLost` once), then every task and the pipe."""
        self._running = False
        loops, self._loops = self._loops, ()
        await _cancel(loops)
        await self._presence.shutdown(self._timings.flush_sec)
        await _cancel(tuple(self._conversations))
        await self._server.stop()
        self._failure = None

    async def health(self) -> HealthReport:
        if self._failure is not None:
            return HealthReport(ok=False, code=self._failure)
        if self._running and any(task.done() for task in self._loops):
            return HealthReport(ok=False, code="pipe_tick_stopped")
        return HealthReport(ok=True)

    def send(self, message: ipc.ServiceToTray) -> bool:
        """Queue a message for the tray without waiting; False when there is no tray."""
        return self._running and self._presence.send(message)

    async def tick(self) -> None:
        """Drop a tray that left the console and send status and usage when due."""
        if not self._running:
            return
        await self._presence.release_stale()
        self._feed.push()
        self._today.push()

    async def _run_ticks(self) -> None:
        while True:
            await asyncio.sleep(self._timings.tick_sec)
            try:
                await self.tick()
            except Exception:
                log.warning("pipe_tick_failed")

    async def _accept(self) -> None:
        try:
            while True:
                self._serve(await self._server.accept())
        except Exception:  # includes PipeClosed: nobody asked this loop to end
            self._failure = "pipe_accept_failed"
            log.warning("pipe_accept_failed")

    def _serve(self, connection: PipeConnection) -> None:
        link = TrayLink(
            connection,
            queue_size=self._queue_size,
            send_timeout_sec=self._timings.send_sec,
            silent_timeout_sec=self._timings.silent_sec,
        )
        conversation = TrayConversation(
            self.bus,
            self._presence,
            link,
            hello_timeout_sec=self._timings.hello_sec,
            on_adopted=self._on_adopted,
            answer_today=self._today.answer,
            query_min_interval_sec=self._timings.query_sec,
            clock=self.ctx.clock,
            attribute=self._attribute,
            answer_changes=self._changes,
            rules=self._rules,
        )
        task = asyncio.create_task(conversation.run(), name="ogk-pipe-client")
        self._conversations.add(task)
        task.add_done_callback(self._conversations.discard)

    def _attribute(self, event: object) -> object | None:
        """Stamp a request with the child of its session, or with none (T-084).

        The conversation only dispatches reports of the console session, so the child at
        the console is the child of the sender. A parent's (or an unknown account's)
        request carries no child, so the request service answers it with a refusal.
        """
        if not isinstance(event, ChildRequested) or self._child_at_console is None:
            return event
        return replace(event, child_id=self._child_at_console())

    def _on_adopted(self) -> None:
        self._feed.push(force=True)
        self._today.push(force=True)

    async def _on_notice(self, event: Any) -> None:
        if isinstance(event, AppBlocked | DomainBlocked) and self._is_another_childs(event.child_id):
            return  # queued before a switch: the child now at the PC must not see it
        message = self._notice(event)
        if message is not None:
            self.send(message)

    def _is_another_childs(self, child_id: str | None) -> bool:
        current = self._child_at_console
        return child_id is not None and current is not None and child_id != current()

    def _notice(self, event: object) -> ipc.ServiceToTray | None:
        match event:
            case QuotaWarning(minutes_left=minutes):
                return tray_messages.warn(minutes)
            case GraceStarted(seconds=seconds, reason_code=reason):
                return tray_messages.grace_start(seconds, reason, self._rule_owner)
            case LockRequested(reason_code=reason, set_by=set_by) if self._send_lock_now:
                return ipc.LockNow(decision=tray_messages.lock_decision(reason, set_by))
            case AppBlocked(exe_name=name, category=category, reason_code=reason, set_by=set_by):
                view = tray_messages.decision_view("app", reason, set_by, subject=name, category=category)
                return ipc.ShowBlocked(decision=view)
            case DomainBlocked(domain=name, category=category, reason_code=reason, set_by=set_by):
                view = tray_messages.decision_view("domain", reason, set_by, subject=name, category=category)
                return ipc.ShowBlocked(decision=view)
            case _:
                return None

    async def _on_request_answered(self, event: RequestAnswered) -> None:
        """Show the child what became of a request. The bridge only forwards: the service decided.

        An answer meant for another session is dropped here (it could carry another child's subject).
        `RequestOffered` is published only when the message was really queued for the tray, because
        the service keeps a decision until a tray has heard it.
        """
        session = self._presence.owner_session()
        if session is None or (event.session_id is not None and event.session_id != session):
            return
        if self.send(tray_messages.request_update(event)):
            await self.bus.publish(RequestOffered(event.request_id, session))

    async def _on_profile(self, event: ActiveProfileChanged) -> None:
        if self._scope.switch(event):
            self._rule_owner = ""  # the previous child's parent name must not explain anything

    async def _on_policy(self, event: PolicyActivated) -> None:
        if not self._scope.accepts(event.policy.child_id):
            return
        self._scope.learn(event.policy.child_id)
        # Remembered even before start(): the cached policy is announced while modules start.
        self._rule_owner = event.policy.set_by_display
        self._feed.push(force=True)

    async def _on_unlock(self, _event: UnlockGranted) -> None:
        self._feed.push(force=True)


async def _cancel(tasks: Iterable[asyncio.Task[None]]) -> None:
    pending = tuple(tasks)
    for task in pending:
        task.cancel()
    await asyncio.gather(*pending, return_exceptions=True)
