"""The background queue of the mail-sending requests, and the per-flow mail quota (spec T-085 §3.14, §3.18).

The signup and reset request handlers do no account work: they put one job here and answer 202,
so a known and an unknown email take the same path and time. One worker runs the jobs one at a
time (the database work never runs in parallel). The queue holds at most 100 jobs; a full queue
drops the new job (the client still got its 202) and logs ``mail_queue_full``. Jobs are lost on a
restart: the pages tell the parent to ask again if no mail arrives.

``MailQuota``: a server-wide daily limit per flow (signup 50, reset 100), counted from the rows of
the last 24 hours. Reaching it is reported once (WARNING + an audit row written by the caller),
not again until the count falls below the limit. Logs never carry an address, a token or an IP.

Owner: SV-Server · Task: T-085
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable

import structlog

from ogk_server.application.ports import MailPurpose

QUEUE_MAX = 100

Job = Callable[[], Awaitable[None]]
log = structlog.get_logger(__name__)


class MailJobQueue:
    """Bounded FIFO of jobs and its single worker (``run``, started in the app lifespan)."""

    def __init__(self, maxsize: int = QUEUE_MAX) -> None:
        self._queue: asyncio.Queue[Job] = asyncio.Queue(maxsize=maxsize)

    def submit(self, job: Job) -> bool:
        """Queue ``job`` without waiting; False (and one WARNING) when the queue is full."""
        try:
            self._queue.put_nowait(job)
        except asyncio.QueueFull:
            log.warning("mail_queue_full")
            return False
        return True

    async def run(self) -> None:
        """Run jobs forever, one at a time; a failing job is logged by class name and skipped."""
        while True:
            job = await self._queue.get()
            try:
                await job()
            except Exception as exc:
                log.error("mail_job_failed", error_class=type(exc).__name__)
            finally:
                self._queue.task_done()

    async def drain(self) -> None:
        """Wait until every queued job has run (tests, shutdown)."""
        await self._queue.join()


class MailQuota:
    """Server-wide daily mail limit of one flow, reported once per exhaustion."""

    def __init__(self, purpose: MailPurpose, limit: int) -> None:
        self._purpose = purpose
        self._limit = limit
        self._reported = False

    def check(self, sent_last_24h: int) -> tuple[bool, bool]:
        """``(allowed, report_now)``; ``report_now`` is True once, when the quota is first reached."""
        if sent_last_24h < self._limit:
            self._reported = False
            return True, False
        if self._reported:
            return False, False
        self._reported = True
        log.warning("mail_quota_exhausted", purpose=self._purpose)
        return False, True
