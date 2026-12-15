"""Send operational status and daily usage to the tray when each is due.

Owner: SV-Client · Task: T-015, T-090
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence

import structlog
from ogk_core.domain.clock import Clock
from ogk_core.domain.today_usage import UsageRow
from ogk_core.protocol import ipc

from ogk_agent.ipc.tray_messages import status_update, today_report

log = structlog.get_logger()

StatusProvider = Callable[[], Mapping[str, object]]
TodayProvider = Callable[[], Sequence[UsageRow]]


class StatusFeed:
    """Read the status through a callable and send it when it is due.

    The remaining seconds change every tick, so they do not count as a "change": the phase,
    the quota and the policy version do.

    Owner: SV-Client · Task: T-015
    """

    def __init__(
        self,
        clock: Clock,
        provider: StatusProvider,
        send: Callable[[ipc.ServiceToTray], bool],
        *,
        interval_sec: float,
    ) -> None:
        self._clock = clock
        self._provider = provider
        self._send = send
        self._interval = interval_sec
        self._sent: tuple[tuple[str, int, int], float] | None = None  # (what changed matters, when)

    def push(self, *, force: bool = False) -> None:
        try:
            message = status_update(self._provider())
        except Exception:  # a broken status must not take the tray connection down
            log.warning("pipe_status_failed")
            return
        key = (message.phase, message.quota_sec, message.policy_version)
        now = self._clock.monotonic()
        if not force and self._sent is not None:
            last_key, sent_at = self._sent
            if key == last_key and now - sent_at < self._interval:
                return
        if self._send(message):
            self._sent = (key, now)


class TodayFeed:
    """Send changed usage on the status cadence so updates leave room for other messages.

    Owner: SV-Client · Task: T-015, T-090
    """

    def __init__(
        self,
        clock: Clock,
        provider: TodayProvider,
        send: Callable[[ipc.ServiceToTray], bool],
        *,
        interval_sec: float,
    ) -> None:
        self._clock = clock
        self._provider = provider
        self._send = send
        self._interval = interval_sec
        self._sent: tuple[tuple[UsageRow, ...], float] | None = None

    def _read(self) -> tuple[tuple[UsageRow, ...], ipc.TodayReport] | None:
        try:
            rows = tuple(self._provider())
            return rows, today_report(rows)
        except Exception:  # The tray can still show status if the usage report fails.
            log.warning("pipe_today_failed")
            return None

    def answer(self, offer: Callable[[ipc.TodayReport], bool]) -> bool:
        """Build a report for a query and hand it to `offer` (the asking link only, never a broadcast).

        A reply that was queued counts as sent: the tray now shows these rows, so the periodic update must
        compare with them. Otherwise a tray corrected by a reply could be left on a report that is stale.
        """
        snapshot = self._read()
        if snapshot is None or not offer(snapshot[1]):
            return False
        self._sent = snapshot[0], self._clock.monotonic()
        return True

    def push(self, *, force: bool = False) -> None:
        """Remember accepted updates so the next tick can retry a rejected one."""
        snapshot = self._read()
        if snapshot is None:
            return
        rows, report = snapshot
        now = self._clock.monotonic()
        if not force and self._sent is not None:
            last_rows, sent_at = self._sent
            if rows == last_rows or now - sent_at < self._interval:
                return
        if self._send(report):
            self._sent = rows, now
