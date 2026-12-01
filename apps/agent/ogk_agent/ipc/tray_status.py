"""Decide when the tray needs a fresh `StatusUpdate`: on a real change, or every few seconds.

Owner: SV-Client · Task: T-015
"""

from __future__ import annotations

from collections.abc import Callable, Mapping

import structlog
from ogk_core.domain.clock import Clock
from ogk_core.protocol import ipc

from ogk_agent.ipc.tray_messages import status_update

log = structlog.get_logger()

StatusProvider = Callable[[], Mapping[str, object]]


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
