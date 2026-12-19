"""RollupWorker: window cadence (90 days once, 7 days hourly, 2 days otherwise) and survival.

Owner: SV-Server · Task: T-041
"""

from __future__ import annotations

import asyncio

import pytest
from ogk_server.application.rollup import RollupReport
from ogk_server.workers.rollup import RollupWorker, window_days
from structlog.testing import capture_logs


def test_f3_2_window_cadence() -> None:
    assert [window_days(n) for n in range(1, 26)] == [90] + [2] * 10 + [7] + [2] * 11 + [7, 2]


async def _run(roll_up: object, rounds: int) -> list[float]:
    sleeps: list[float] = []

    async def sleep(seconds: float) -> None:
        sleeps.append(seconds)
        if len(sleeps) == rounds:
            raise asyncio.CancelledError

    with pytest.raises(asyncio.CancelledError):
        await RollupWorker(roll_up, 300, sleep).run()  # type: ignore[arg-type]
    return sleeps


async def test_f3_2_worker_runs_each_round_with_its_window() -> None:
    seen: list[int] = []

    async def roll_up(days: int) -> RollupReport:
        seen.append(days)
        return RollupReport(children=1, failed=0)

    assert await _run(roll_up, 13) == [300] * 13
    assert seen == [90] + [2] * 10 + [7, 2]


async def test_f3_2_worker_survives_a_failed_round() -> None:
    seen: list[int] = []

    async def roll_up(days: int) -> RollupReport:
        seen.append(days)
        if len(seen) == 2:
            raise RuntimeError("database is locked")
        return RollupReport(children=0, failed=0)

    with capture_logs() as logs:
        await _run(roll_up, 3)
    assert seen == [90, 2, 2]
    assert [e["event"] for e in logs if e["log_level"] == "error"] == ["rollup_round_failed"]
