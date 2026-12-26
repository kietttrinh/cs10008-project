"""Link tokens, the bounded background queue and the per-flow mail quota (spec T-085 §3.13–§3.15, §3.18).

Owner: SV-Server · Task: T-085
"""

from __future__ import annotations

import asyncio
import hashlib
from datetime import UTC, datetime

import pytest
from ogk_server.application.email_links import build_link, new_token, token_hash, well_formed_token
from ogk_server.application.mail_jobs import OUTBOX_MAX, QUEUE_MAX, MailJobQueue, MailOutbox, MailQuota
from ogk_server.application.ports import OutgoingMail
from structlog.testing import capture_logs

# --- tokens and links ------------------------------------------------------------------------


def test_f5_new_token_is_256_bits_and_only_its_hash_is_kept() -> None:
    token, digest = new_token()
    assert well_formed_token(token) and len(token) == 43
    assert digest == hashlib.sha256(token.encode()).hexdigest() == token_hash(token)
    assert new_token()[0] != token


@pytest.mark.parametrize("bad", ["", "a" * 42, "a" * 44, "a" * 42 + "=", "a" * 42 + "/", "a" * 42 + "é", "a" * 256])
def test_f5_malformed_tokens_are_refused(bad: str) -> None:
    assert well_formed_token(bad) is False


def test_f5_link_uses_the_configured_origin_and_a_fragment() -> None:
    token, _ = new_token()
    assert (
        build_link("https://ogk.example", "/reset-password", token) == f"https://ogk.example/reset-password#t={token}"
    )


# --- background queue ------------------------------------------------------------------------


async def test_f5_mail_jobs_run_one_at_a_time_in_order() -> None:
    queue = MailJobQueue()
    order: list[int] = []
    running = 0

    def job(n: int):  # type: ignore[no-untyped-def]
        async def run() -> None:
            nonlocal running
            running += 1
            assert running == 1
            await asyncio.sleep(0)
            order.append(n)
            running -= 1

        return run

    for n in range(5):
        assert queue.submit(job(n)) is True
    worker = asyncio.create_task(queue.run())
    await queue.drain()
    worker.cancel()
    assert order == [0, 1, 2, 3, 4]


async def test_f5_mail_queue_full_drops_job() -> None:
    queue = MailJobQueue()

    async def nothing() -> None:
        return None

    for _ in range(QUEUE_MAX):
        assert queue.submit(nothing) is True
    with capture_logs() as events:
        assert queue.submit(nothing) is False
    assert QUEUE_MAX == 100
    assert events == [{"event": "mail_queue_full", "log_level": "warning"}]


async def test_f5_a_failing_job_does_not_stop_the_worker() -> None:
    queue = MailJobQueue()
    done: list[str] = []

    async def boom() -> None:
        raise RuntimeError("lan@example.test")  # an exception text may hold an address

    async def ok() -> None:
        done.append("ok")

    queue.submit(boom)
    queue.submit(ok)
    worker = asyncio.create_task(queue.run())
    with capture_logs() as events:
        await queue.drain()
    worker.cancel()
    assert done == ["ok"]
    assert events == [{"event": "mail_job_failed", "log_level": "error", "error_class": "RuntimeError"}]


# --- quotas ----------------------------------------------------------------------------------


def test_f5_mail_quota_reports_once_until_the_count_falls() -> None:
    quota = MailQuota("signup", limit=50)
    assert quota.check(49) == (True, False)
    with capture_logs() as events:
        assert quota.check(50) == (False, True)  # refused, report now
        assert quota.check(51) == (False, False)  # still full: no second report
    assert events == [{"event": "mail_quota_exhausted", "log_level": "warning", "purpose": "signup"}]
    assert quota.check(10) == (True, False)
    assert quota.check(50) == (False, True)  # full again: reported again


def test_mail_quota_per_flow_independent() -> None:
    signup, reset = MailQuota("signup", limit=50), MailQuota("reset", limit=100)
    assert signup.check(50)[0] is False
    assert reset.check(50)[0] is True


# --- outbox (sec-review L1) ------------------------------------------------------------------


class SlowSender:
    """A ``MailSender`` that holds each mail until ``release`` is set."""

    def __init__(self) -> None:
        self.release = asyncio.Event()
        self.sent: list[OutgoingMail] = []
        self.deadlines: list[datetime | None] = []

    async def send(self, mail: OutgoingMail, not_after: datetime | None) -> bool:
        await self.release.wait()
        self.sent.append(mail)
        self.deadlines.append(not_after)
        return True


def _mail(to: str = "lan@ogk.example") -> OutgoingMail:
    return OutgoingMail(to=to, subject="s", body="b", purpose="signup")


async def test_mail_job_queue_not_blocked_by_send() -> None:
    """Sec-review L1: a job that sends a mail must not delay the next job, or delivery timing would
    tell an observer which email has an account."""
    sender = SlowSender()
    outbox = MailOutbox(sender)
    queue = MailJobQueue()
    worker = asyncio.create_task(queue.run())
    order: list[str] = []

    async def sends_mail() -> None:
        order.append("first")
        outbox.post(_mail(), None)

    async def sends_nothing() -> None:
        order.append("second")

    queue.submit(sends_mail)
    queue.submit(sends_nothing)
    await asyncio.wait_for(queue.drain(), timeout=1)  # the slow mail is still pending
    assert order == ["first", "second"] and sender.sent == []
    sender.release.set()
    await outbox.drain()
    assert [m.to for m in sender.sent] == ["lan@ogk.example"]
    worker.cancel()


async def test_mail_outbox_sends_in_parallel_with_their_deadlines() -> None:
    sender = SlowSender()
    outbox = MailOutbox(sender)
    deadline = datetime(2026, 12, 22, 10, 0, tzinfo=UTC)
    assert outbox.post(_mail("a@ogk.example"), deadline) and outbox.post(_mail("b@ogk.example"), None)
    await asyncio.sleep(0)
    sender.release.set()
    await outbox.drain()
    assert sorted(m.to for m in sender.sent) == ["a@ogk.example", "b@ogk.example"]
    assert sorted(sender.deadlines, key=str) == sorted([deadline, None], key=str)


async def test_mail_outbox_full_drops_the_mail() -> None:
    assert OUTBOX_MAX == 100
    sender = SlowSender()
    outbox = MailOutbox(sender, limit=2)
    with capture_logs() as logs:
        assert outbox.post(_mail(), None) and outbox.post(_mail(), None)
        assert outbox.post(_mail(), None) is False
    assert [e["event"] for e in logs] == ["mail_outbox_full"]
    assert "lan@" not in repr(logs)
    sender.release.set()
    await outbox.drain()
    assert len(sender.sent) == 2


async def test_mail_outbox_a_raising_sender_is_logged_by_class_only() -> None:
    class Broken:
        async def send(self, mail: OutgoingMail, not_after: datetime | None) -> bool:
            raise RuntimeError("lan@ogk.example refused")

    outbox = MailOutbox(Broken())
    with capture_logs() as logs:
        outbox.post(_mail(), None)
        await outbox.drain()
    assert [(e["event"], e.get("error_class")) for e in logs] == [("mail_send_failed", "RuntimeError")]
    assert "lan@" not in repr(logs)


async def test_mail_outbox_close_cancels_pending_sends() -> None:
    sender = SlowSender()
    outbox = MailOutbox(sender)
    outbox.post(_mail(), None)
    await asyncio.sleep(0)
    await outbox.close()
    sender.release.set()
    await asyncio.sleep(0)
    assert sender.sent == []


def test_mail_quota_report_handed_back_after_a_failed_write() -> None:
    """Review #145: a failed audit write must not silence the report until the count falls."""
    quota = MailQuota("reset", limit=1)
    assert quota.check(1) == (False, True)
    quota.report_failed()
    assert quota.check(1) == (False, True)
    assert quota.check(1) == (False, False)
