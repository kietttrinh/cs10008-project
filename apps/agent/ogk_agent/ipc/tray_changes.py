"""Where the changes reply gets its rows: a small seam between the pipe and the rule-change log.

`TrayConversation` asks a `ChangesSource` for the history of the session that is asking and
never touches a file itself. Today there is one source, `ConsoleChangesSource`: it reads the log of
the child at the PC (T-084), or the one log of a PC that was never paired. A merge with the
server's notices (T-108) can plug in behind the same protocol. The conversation does not change.

Owner: SV-Client · Task: T-098, T-084
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

import structlog
from ogk_core.domain.rule_diff import RuleChangeView

from ogk_agent.ipc.tray_presence import TrayPresence
from ogk_agent.store.rule_changes import MAX_TRAY_LINES, RuleChangesRead, RuleChangeStore

log = structlog.get_logger()

# The builder keeps at most 100 rows AFTER it dropped the invalid ones, so the read must not cut the list
# first: our own commits keep at most 100 rows, but a file edited by hand can hold many more (all of them
# bad, or the valid ones far back). The store parses at most this many of the newest lines.
READ_LIMIT = MAX_TRAY_LINES


# Whose log this session may read now, as (child ID, log); None when it is not a confirmed child's.
LogPicker = Callable[[int], tuple[str, RuleChangeStore] | None]


@dataclass(frozen=True, slots=True)
class ChangesAnswer:
    """The rows for one reply, newest first, and how many lines the store already rejected.

    Owner: SV-Client · Task: T-098
    """

    items: tuple[RuleChangeView, ...]
    rejected: int


class ChangesBusy(Exception):
    """A read is already running somewhere in the service, so this query is refused (not answered).

    It is NOT an `OSError` on purpose: a failed read means "tell nobody anything" but still counts
    as an attempt, while a refused one must not count at all (the tray may ask again at once).

    Owner: SV-Client · Task: T-098
    """


class ChangesSource(Protocol):
    """Give the rows for a session, or None when no reply may be sent at all.

    Raises `ChangesBusy` when the source refuses because another read is still running.

    Owner: SV-Client · Task: T-098
    """

    async def read(self, session_id: int | None) -> ChangesAnswer | None: ...


class ConsoleChangesSource:
    """Read the log for the console session, one read at a time in the whole service.

    With a `LogPicker` the child of the asking session is looked up before and after the read: if
    another account came to the PC meanwhile, the rows are dropped, because one child must not see
    another child's rules.

    A thread cannot be cancelled once it runs. If every query could start its own read, a locked file
    plus a tray that reconnects would pile up blocked threads, so only one read exists at a time.

    Owner: SV-Client · Task: T-098
    """

    def __init__(
        self, store: RuleChangeStore | LogPicker, presence: TrayPresence, policy_active: Callable[[], bool]
    ) -> None:
        self._store = store
        self._presence = presence
        self._policy_active = policy_active
        # The running read IS the "busy" flag: no flag has to be cleared by hand, so there is no
        # way to forget it (a cancelled reader, a queued job or an error cannot leave it set).
        self._inflight: asyncio.Task[RuleChangesRead | None] | None = None

    @property
    def busy(self) -> bool:
        """True from the moment a read starts until its worker thread really returned."""
        return self._inflight is not None and not self._inflight.done()

    async def read(self, session_id: int | None) -> ChangesAnswer | None:
        if session_id is None or not self._presence.is_console(session_id):
            return None  # not the console: no reply, not even an empty one
        if self.busy:
            raise ChangesBusy
        picked = self._pick(session_id)
        if picked is None:
            return None
        child, store = picked
        # No `await` between the busy check above and this assignment, so two callers cannot both start.
        task = self._inflight = asyncio.create_task(
            asyncio.to_thread(store.read_for_tray, READ_LIMIT), name="ogk-changes-read"
        )
        task.add_done_callback(self._finished)
        try:
            # `shield`: cancelling THIS reader (the tray left) must not cancel the job. A job that was
            # cancelled before its thread started would never run, and one that already runs cannot be stopped.
            result = await asyncio.shield(task)
        except OSError as error:  # includes `RuleChangesUnavailable`
            log.warning("pipe_changes_unavailable", error_type=type(error).__name__)  # never the message
            return None
        now = self._pick(session_id)
        if now is None or now[0] != child or not self._presence.is_console(session_id):
            return None  # another child (or a parent) is at the PC now
        return self._answer(result)

    def _pick(self, session_id: int) -> tuple[str | None, RuleChangeStore] | None:
        return (None, self._store) if isinstance(self._store, RuleChangeStore) else self._store(session_id)

    def _finished(self, task: asyncio.Task[RuleChangesRead | None]) -> None:
        """Read the job's error, and let go of the finished job so its rows are not kept until the next query."""
        _consume(task)
        if self._inflight is task:
            self._inflight = None

    def _answer(self, result: RuleChangesRead | None) -> ChangesAnswer | None:
        if result is not None:
            return ChangesAnswer(result.items, result.corrupt_lines)
        if self._policy_active():
            # A policy is active but there is no log: the first commit failed. That is "unknown", not "nothing".
            log.warning("pipe_changes_unavailable")
            return None
        return ChangesAnswer((), 0)  # a PC that really recorded nothing yet


def _consume(task: asyncio.Task[RuleChangesRead | None]) -> None:
    """Read the error of a finished job even if its reader is gone, so it is never reported as lost."""
    if not task.cancelled():
        task.exception()
