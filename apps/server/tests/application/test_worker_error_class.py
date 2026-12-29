"""Every loop worker names the class of an error it survives, and nothing else about it (T-124 part A).

Owner: SV-Server · Task: T-124
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from typing import Any, cast

import pytest
from ogk_server.workers.idle_devices import IdleDeviceWorker
from ogk_server.workers.mail_rows import MailRowSweeper
from ogk_server.workers.policy_renewal import PolicyRenewalWorker
from ogk_server.workers.request_expiry import RequestExpiryWorker
from ogk_server.workers.retention import RetentionWorker
from ogk_server.workers.rollup import RollupWorker
from ogk_server.workers.socket_sweeper import SocketSweeper
from structlog.testing import capture_logs

PRIVATE_TEXT = "mother@home.test in /var/lib/ogk/ogk.db"  # what a real error message could carry

Sleep = Callable[[float], Awaitable[None]]
Job = Callable[..., Any]


class _BrokenHub:
    """``connected_ids`` is the first thing a sweep round asks for."""

    def __init__(self, job: Job) -> None:
        self.connected_ids = job


def _sweeper(job: Job, sleep: Sleep) -> SocketSweeper:
    return SocketSweeper(cast(Any, _BrokenHub(job)), cast(Any, lambda: None), 60, sleep)


WORKERS: dict[str, Callable[[Job, Sleep], Any]] = {
    "rollup_round_failed": lambda job, sleep: RollupWorker(job, 60, sleep),
    "retention_round_failed": lambda job, sleep: RetentionWorker(job, 60, sleep),
    "idle_devices_round_failed": lambda job, sleep: IdleDeviceWorker(job, 60, sleep),
    "request_expiry_round_failed": lambda job, sleep: RequestExpiryWorker(job, 60, sleep),
    "policy_renewal_round_failed": lambda job, sleep: PolicyRenewalWorker(job, 60, sleep),
    "mail_rows_round_failed": lambda job, sleep: MailRowSweeper(job, 60, sleep),
    "socket_sweep_failed": _sweeper,
}


@pytest.mark.parametrize("name", WORKERS)
async def test_f6_worker_logs_only_the_error_class(name: str) -> None:
    """Two failing rounds: the loop goes on after the first, and each writes one line without the message."""
    rounds = 0

    def job(*_: object) -> None:
        nonlocal rounds
        rounds += 1
        raise PermissionError(PRIVATE_TEXT)

    async def sleep(_: float) -> None:
        if rounds == 2:
            raise asyncio.CancelledError

    with capture_logs() as logs, pytest.raises(asyncio.CancelledError):
        await WORKERS[name](job, sleep).run()
    assert logs == [{"event": name, "log_level": "error", "error_class": "PermissionError"}] * 2


@pytest.mark.parametrize("name", WORKERS)
async def test_f6_a_cancelled_round_still_ends_the_worker(name: str) -> None:
    def job(*_: object) -> None:
        raise asyncio.CancelledError

    async def sleep(_: float) -> None:
        return None

    with capture_logs() as logs, pytest.raises(asyncio.CancelledError):
        await WORKERS[name](job, sleep).run()
    assert logs == []
