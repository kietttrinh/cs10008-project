"""RollupWorker: window cadence (90 days until caught up, 8 dates hourly, 2 days otherwise) and survival.

Owner: SV-Server · Task: T-041, T-112
"""

from __future__ import annotations

import asyncio

import pytest
from ogk_server.application.rollup import RollupReport
from ogk_server.workers.rollup import STARTUP_DELAY_SEC, RollupWorker, window_days
from structlog.testing import capture_logs


def test_f3_2_window_cadence() -> None:
    assert [window_days(n) for n in range(1, 26)] == [90] + [2] * 10 + [8] + [2] * 11 + [8, 2]
    assert [window_days(n, caught_up=False) for n in (1, 2, 12)] == [90, 90, 90]


async def _run(roll_up: object, rounds: int) -> list[float]:
    sleeps: list[float] = []

    async def sleep(seconds: float) -> None:
        sleeps.append(seconds)
        if len(sleeps) == rounds:
            raise asyncio.CancelledError

    with pytest.raises(asyncio.CancelledError):
        await RollupWorker(roll_up, 300, sleep, startup_delay_sec=45).run()  # type: ignore[arg-type]
    return sleeps


async def test_f3_2_worker_runs_each_round_with_its_window() -> None:
    seen: list[int] = []

    async def roll_up(days: int) -> RollupReport:
        seen.append(days)
        return RollupReport(children=1, failed=0)

    assert await _run(roll_up, 14) == [45] + [300] * 13
    assert seen == [90] + [2] * 10 + [8, 2]


async def test_f3_2_worker_survives_a_failed_round() -> None:
    seen: list[int] = []

    async def roll_up(days: int) -> RollupReport:
        seen.append(days)
        if len(seen) == 3:
            raise RuntimeError("database is locked")
        return RollupReport(children=0, failed=0)

    with capture_logs() as logs:
        await _run(roll_up, 5)
    assert seen == [90, 2, 2, 2]  # caught up in round 1: a later failure does not restart the 90 days
    assert [e["event"] for e in logs if e["log_level"] == "error"] == ["rollup_round_failed"]


@pytest.mark.parametrize(
    "outcomes",
    [
        [RuntimeError("database is locked"), RuntimeError("database is locked")],
        [RollupReport(children=3, failed=1), RollupReport(children=3, failed=2)],
    ],
)
async def test_f3_2_catch_up_repeats_until_a_round_has_no_failure(outcomes: list[object]) -> None:
    seen: list[int] = []

    async def roll_up(days: int) -> RollupReport:
        seen.append(days)
        outcome = outcomes[len(seen) - 1] if len(seen) <= len(outcomes) else RollupReport(children=3, failed=0)
        if isinstance(outcome, Exception):
            raise outcome
        assert isinstance(outcome, RollupReport)
        return outcome

    with capture_logs():
        await _run(roll_up, 6)
    assert seen == [90, 90, 90, 2, 2]


def test_f3_2_first_round_waits_for_the_agents_back_from_backoff() -> None:
    assert RollupWorker(_never, 300)._startup_delay == STARTUP_DELAY_SEC
    assert 30 <= STARTUP_DELAY_SEC <= 60


def test_f3_2_week_round_is_about_hourly_whatever_the_interval() -> None:
    assert RollupWorker(_never, 300)._week_every == 12
    assert RollupWorker(_never, 10)._week_every == 360  # a demo at 10 s still folds a week once an hour
    assert RollupWorker(_never, 3600)._week_every == 1
    assert [window_days(n, 1) for n in (1, 2, 3)] == [90, 8, 8]


async def _never(days: int) -> RollupReport:
    return RollupReport(children=0, failed=0)
