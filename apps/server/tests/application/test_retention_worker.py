"""``RetentionWorker``: the hourly loop around ``ApplyRetention`` (spec T-046 §3.5).

Owner: SV-Server · Task: T-046
"""

from __future__ import annotations

import asyncio

import pytest
from ogk_server.application.retention import RetentionReport
from ogk_server.workers.retention import RetentionWorker
from structlog.testing import capture_logs


async def test_f3_4_retention_worker_sleeps_between_rounds_and_survives_a_failure() -> None:
    rounds: list[int] = []
    slept: list[float] = []

    async def apply() -> RetentionReport:
        rounds.append(1)
        if len(rounds) == 1:
            raise RuntimeError("database is locked")
        return RetentionReport({}, more=False)

    async def sleep(seconds: float) -> None:
        slept.append(seconds)
        if len(slept) == 2:
            raise asyncio.CancelledError

    with capture_logs() as logs, pytest.raises(asyncio.CancelledError):
        await RetentionWorker(apply, 3600, sleep).run()
    assert (len(rounds), slept) == (2, [3600, 3600])
    assert [e["event"] for e in logs] == ["retention_round_failed"]


async def test_f3_4_retention_worker_runs_again_after_a_full_batch() -> None:
    reports = [RetentionReport({"events": 100_000}, more=True), RetentionReport({}, more=False)]
    slept: list[float] = []

    async def apply() -> RetentionReport:
        return reports.pop(0)

    async def sleep(seconds: float) -> None:
        slept.append(seconds)
        raise asyncio.CancelledError

    with pytest.raises(asyncio.CancelledError):
        await RetentionWorker(apply, 3600, sleep).run()
    assert (reports, slept) == ([], [3600])
