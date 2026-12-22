"""Link tokens, the bounded background queue and the per-flow mail quota (spec T-085 §3.13–§3.15, §3.18).

Owner: SV-Server · Task: T-085
"""

from __future__ import annotations

import asyncio
import hashlib

import pytest
from ogk_server.application.email_links import build_link, new_token, token_hash, well_formed_token
from ogk_server.application.mail_jobs import QUEUE_MAX, MailJobQueue, MailQuota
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
