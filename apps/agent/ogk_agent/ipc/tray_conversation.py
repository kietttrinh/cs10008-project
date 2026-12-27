"""The protocol on one connection: prove who you are, then report.

Order of checks: the OS-reported session of the client process must be the console session;
the first frame must be a `Hello` that names that same session; only then does the tray open
the gate. Afterwards every frame is checked against the whitelist and anything else is
dropped with a code. The content of a bad frame is never logged.

Owner: SV-Client · Task: T-015, T-090, T-098, T-115
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable

import structlog
from ogk_core.domain.clock import Clock
from ogk_core.domain.policy import Policy
from ogk_core.protocol import ipc

from ogk_agent.ipc import tray_messages
from ogk_agent.ipc.pipe_server import FrameEnd
from ogk_agent.ipc.tray_changes import ChangesAnswer, ChangesBusy, ChangesSource
from ogk_agent.ipc.tray_link import TrayLink
from ogk_agent.ipc.tray_messages import bus_event, parse_tray
from ogk_agent.ipc.tray_presence import TrayPresence
from ogk_agent.ipc.tray_rules import rules_summary
from ogk_agent.service.event_bus import EventBus

log = structlog.get_logger()

# The signed policy of the child in this session, or None when no parent's rules may be shown there.
RulesSource = Callable[[int], Policy | None]

_MAX_DROP_LOGS = 10  # a client that sends rubbish in a loop must not fill the disk


class TrayConversation:
    """Serve one connection from the first byte until it closes.

    Owner: SV-Client · Task: T-015, T-090, T-098
    """

    def __init__(
        self,
        bus: EventBus,
        presence: TrayPresence,
        link: TrayLink,
        *,
        hello_timeout_sec: float,
        on_adopted: Callable[[], None],
        answer_today: Callable[[Callable[[ipc.TodayReport], bool]], bool],
        query_min_interval_sec: float,
        clock: Clock,
        attribute: Callable[[object], object | None] | None = None,
        answer_changes: ChangesSource | None = None,
        rules: RulesSource | None = None,
    ) -> None:
        self._bus = bus
        self._presence = presence
        self._link = link
        self._hello_timeout = hello_timeout_sec
        self._on_adopted = on_adopted
        self._answer_today = answer_today
        self._query_min_interval = query_min_interval_sec
        self._clock = clock
        self._attribute = attribute  # says which child a report is for; None from it drops it
        self._answer_changes = answer_changes
        self._rules = rules
        # When each view's last query was ADMITTED. One entry per view, so a quick `today` query can never
        # make the service ignore a `changes` query (and the other way round).
        self._admitted_at: dict[str, float] = {}
        self._changes_task: asyncio.Task[None] | None = None
        self._drops = 0

    async def run(self) -> None:
        self._link.start()
        try:
            if await self._greet():
                self._on_adopted()
                await self._listen()
        except Exception:  # an OS error on one connection must not become an unseen task error
            log.warning("pipe_connection_failed")
        finally:
            changes = self._changes_task
            if changes is not None:
                changes.cancel()  # first, and without waiting: the gate below must close even if we are cancelled again
            await self._presence.release(self._link)  # publishes only if this link is the tray
            await self._link.close()
            if changes is not None:
                # Consume the task's outcome. The thread inside a read cannot be stopped; its late result is dropped.
                await asyncio.gather(changes, return_exceptions=True)

    async def _greet(self) -> bool:
        session_id = self._link.session_id
        if not self._presence.is_console(session_id):
            log.warning("pipe_session_refused")  # before reading: a foreign client gets no time
            return False
        deadline = asyncio.get_running_loop().time() + self._hello_timeout
        try:
            async with asyncio.timeout_at(deadline):
                hello = self._decode(await self._link.read_frame())
            if isinstance(hello, ipc.Hello) and hello.session_id == session_id:
                return await self._presence.adopt(self._link, deadline=deadline)
        except TimeoutError:
            pass
        log.warning("pipe_hello_refused")
        return False

    async def _listen(self) -> None:
        while True:
            try:
                frame = await self._link.read_report()
            except TimeoutError:
                log.warning("pipe_tray_silent")  # NT1 requires reports while the desktop is unlocked.
                return
            if isinstance(frame, FrameEnd):
                self._decode(frame)
                return
            if not self._presence.owns(self._link):  # checked before the message can count
                return
            await self._dispatch(frame)
            await asyncio.sleep(0)  # buffered frames must not starve the other tasks

    async def _dispatch(self, frame: bytes) -> None:
        message = parse_tray(frame)
        if isinstance(message, ipc.QueryView):
            if message.view == "today":
                self._reply_today()
            elif message.view == "changes":
                self._start_changes()
            else:
                self._reply_rules()
            return
        session_id = self._link.session_id
        event = None if message is None or session_id is None else bus_event(message, session_id)
        if event is not None and self._attribute is not None:
            event = self._attribute(event)
        if event is None:
            self._note_drop()
            return
        await self._bus.publish(event)

    def _admit(self, view: str) -> bool:
        """Say whether a query for `view` may be served now, and remember the time if it is.

        Only an ADMITTED query moves the view's time. A rejected one does not, so a tray that polls is
        served again one interval after its last served query, however often it asked in between.
        """
        now = self._clock.monotonic()  # the injected clock, so tests move time without touching the event loop
        last = self._admitted_at.get(view)
        if last is not None and now - last < self._query_min_interval:
            return False
        self._admitted_at[view] = now
        return True

    def _reply_today(self) -> None:
        # Every attempt counts, even a failed one: a tray that keeps asking must not make the service rebuild
        # (and log) the report each time.
        if self._admit("today"):
            # A reply belongs to this connection and must never be sent to a later owner.
            self._answer_today(self._link.offer)

    def _reply_rules(self) -> None:
        """Answer from the policy in memory. No `await`, so the console cannot switch on the way."""
        session_id = self._link.session_id
        if self._rules is None or session_id is None or not self._admit("rules"):
            return
        try:
            policy = self._rules(session_id)
            report = None if policy is None else rules_summary(policy)
        except Exception as error:  # a strange policy must not cost the child the whole connection
            log.warning("pipe_rules_unavailable", error_type=type(error).__name__)  # never the message
            return
        if report is not None:
            self._link.offer(report)

    def _start_changes(self) -> None:
        """Start the reply to a `changes` query in the background; the listen loop must go on reading.

        An `await` here would leave the tray's `InputActivity` and `ForegroundApp` frames unread while a
        slow read waits for a file lock, so idle time and the foreground program would go stale (NT1).
        """
        source = self._answer_changes
        task = self._changes_task
        if source is None or (task is not None and not task.done()):
            return  # no source: no reply. A reply is already on its way: this query is not admitted.
        previous = self._admitted_at.get("changes")
        if not self._admit("changes"):
            return
        self._changes_task = asyncio.create_task(self._reply_changes(source, previous), name="ogk-pipe-changes")

    async def _reply_changes(self, source: ChangesSource, previous: float | None) -> None:
        try:
            answer = await source.read(self._link.session_id)
        except ChangesBusy:
            # Refused, not attempted: give the admission back, so the tray may ask again at once.
            self._forget_admission("changes", previous)
            return
        except Exception as error:  # a broken source must not become an unseen task error
            log.warning("pipe_changes_unavailable", error_type=type(error).__name__)
            return
        if answer is not None:
            self._offer_changes(answer)

    def _forget_admission(self, view: str, previous: float | None) -> None:
        if previous is None:
            self._admitted_at.pop(view, None)
        else:
            self._admitted_at[view] = previous

    def _offer_changes(self, answer: ChangesAnswer) -> None:
        try:
            report, skipped = tray_messages.changes_report(answer.items, total_rejected=answer.rejected)
        except ValueError:  # the newest row alone does not fit one frame
            log.warning("pipe_changes_unavailable")
            return
        if not report.items and skipped > 0:
            # Every row was rejected. An empty list would tell the child "nothing changed" about a log with rows.
            log.warning("pipe_changes_unavailable")
            return
        if skipped > 0:
            log.warning("pipe_changes_rows_skipped", count=skipped)  # a count only, never what the rows said
        # No `await` between the check and `offer`: the console cannot switch in between. The read may
        # have taken a while, and a reply must never reach a link that no longer is the tray.
        if self._presence.owns(self._link):
            self._link.offer(report)

    @staticmethod
    def _decode(frame: bytes | FrameEnd) -> ipc.TrayToService | None:
        if isinstance(frame, FrameEnd):
            if frame is FrameEnd.TOO_LARGE:
                log.warning("pipe_frame_too_large")
            return None
        return parse_tray(frame)

    def _note_drop(self) -> None:
        if self._drops < _MAX_DROP_LOGS:
            self._drops += 1
            log.warning("pipe_message_dropped")
