"""The background queue of the mail-sending requests, and the per-flow mail quota (spec T-085 §3.14, §3.18).

The signup and reset request handlers do no account work: they put one job here and answer 202,
so a known and an unknown email take the same path and time. One worker runs the jobs one at a
time (the database work never runs in parallel). The queue holds at most 100 jobs; a full queue
drops the new job (the client still got its 202) and logs ``mail_queue_full``. Jobs are lost on a
restart: the pages tell the parent to ask again if no mail arrives.

``MailOutbox``: a job never waits for SMTP. It posts its mail here and ends, and each mail is sent
by its own task (the sender still allows only 2 SMTP sessions at once). Otherwise a job that sends
a mail would hold the single worker for a TLS session and its retries, and the delivery time of a
later mail would tell an observer whether an earlier email had an account (sec-review L1). At most
100 mails wait; more are dropped with ``mail_outbox_full``.

``MailQuota``: a server-wide daily limit per flow (signup 50, reset 100), counted from the rows of
the last 24 hours. Reaching it is reported once (WARNING + an audit row, ``report_exhausted``),
not again until the count falls below the limit. The report is claimed when the quota is first
found full, and handed back if the audit write fails, so a lost write is retried by the next
refusal instead of being silenced (review #145). Logs never carry an address, a token or an IP.

Owner: SV-Server · Task: T-085
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from datetime import datetime

import structlog

from ogk_server.application.ports import Actor, MailPurpose, MailSender, OutgoingMail, UnitOfWork

QUEUE_MAX = 100
OUTBOX_MAX = 100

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


class MailOutbox:
    """Fire-and-forget mail: one task per mail, at most ``limit`` pending; failures logged by class."""

    def __init__(self, mailer: MailSender, limit: int = OUTBOX_MAX) -> None:
        self._mailer = mailer
        self._limit = limit
        self._tasks: set[asyncio.Task[None]] = set()

    def post(self, mail: OutgoingMail, not_after: datetime | None) -> bool:
        """Start sending ``mail`` without waiting; False (and one WARNING) when too many are pending."""
        if len(self._pending()) >= self._limit:
            log.warning("mail_outbox_full", purpose=mail.purpose)  # the link row stays; no mail for it
            return False
        self._tasks.add(asyncio.create_task(self._send(mail, not_after)))
        return True

    def _pending(self) -> set[asyncio.Task[None]]:
        """Forget finished sends (pruned here, not by a done-callback) and return the rest."""
        self._tasks = {task for task in self._tasks if not task.done()}
        return self._tasks

    async def _send(self, mail: OutgoingMail, not_after: datetime | None) -> None:
        try:
            await self._mailer.send(mail, not_after)
        except Exception as exc:  # the sender logs SMTP failures itself; this is anything else
            log.error("mail_send_failed", error_class=type(exc).__name__)

    async def drain(self) -> None:
        """Wait until every pending mail is sent or given up (tests)."""
        while pending := self._pending():
            await asyncio.gather(*pending, return_exceptions=True)

    async def close(self) -> None:
        """Cancel the pending mails (server shutdown); they are lost, as queued jobs are."""
        pending = self._pending()
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)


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

    def report_failed(self) -> None:
        """The audit row was not written: the next refused request reports again."""
        self._reported = False


async def report_exhausted(quota: MailQuota, uow: UnitOfWork, target: str) -> None:
    """Append ``mail.quota_exhausted`` (system actor, no IP); on failure hand the report back."""
    try:
        async with uow as u:
            await u.audit.append(Actor.system(), None, "mail.quota_exhausted", target)
            await u.commit()
    except Exception:
        quota.report_failed()
        raise
