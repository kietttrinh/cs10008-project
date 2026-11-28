"""Supervisor: starts modules, checks health, restarts with backoff. See docs/05 §4.2.

One crashed or hung module must never take the others down, and a module that keeps
crashing must not burn the CPU or flood the log. The Supervisor gives every module its
own watch task, its own backoff counter and a timeout around every call into it.

Logging rule: a log line carries only `module`, `attempt` and `error_type`. Exception
text is never logged because it may contain a domain or a file path (privacy).

Owner: SV-Client · Task: T-013
"""

from __future__ import annotations

import asyncio
import random
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import TypeVar

import structlog

from ogk_agent.modules.base import Module

log = structlog.get_logger()

T = TypeVar("T")

# Jitter spreads restarts so that several modules do not retry at the same instant.
_JITTER = 0.2
# 2**60 is already far beyond any sane cap; the limit only stops a huge power of two.
_MAX_EXPONENT = 60


@dataclass(frozen=True, slots=True)
class SupervisorConfig:
    """Timings of the Supervisor, in seconds.

    Owner: SV-Client · Task: T-013
    """

    health_interval: float = 2.0
    health_timeout: float = 1.0
    start_timeout: float = 10.0
    stop_timeout: float = 3.0
    backoff_base: float = 0.5
    backoff_cap: float = 30.0
    stable_after: float = 30.0


@dataclass(frozen=True, slots=True)
class ModuleStatus:
    """Read-only snapshot of one module, for the tray later.

    Owner: SV-Client · Task: T-013
    """

    state: str
    attempts: int
    last_error_type: str


def backoff(attempt: int, base: float, cap: float, rng: random.Random) -> float:
    """Seconds to wait before restart number `attempt` (0 = the first restart).

    The first restart after a stable run is immediate: a one-off crash should heal
    at once. After that the wait doubles each time (base, 2*base, 4*base ...). Jitter
    of up to +20 % is added, and the cap is applied AFTER the jitter so the result
    never exceeds `cap`.

    Owner: SV-Client · Task: T-013
    """
    if attempt <= 0:
        return 0.0
    raw = base * 2 ** min(attempt - 1, _MAX_EXPONENT)
    return min(cap, raw * (1.0 + _JITTER * rng.random()))


def worst_case_detection(config: SupervisorConfig) -> float:
    """Upper bound, in seconds, from "the module died" to "the restart is issued".

    The death can happen just after a health poll (wait `health_interval`), the check
    may hang until its timeout, and a hung `stop()` runs until its timeout. The first
    restart has no backoff, so nothing else is added. This is a budget to measure
    against, not a guarantee.

    Owner: SV-Client · Task: T-013
    """
    return config.health_interval + config.health_timeout + config.stop_timeout


@dataclass(slots=True)
class _Slot:
    """Mutable book-keeping of one supervised module (private to the Supervisor)."""

    module: Module
    state: str = "starting"
    attempts: int = 0
    last_error_type: str = ""


class Supervisor:
    """Starts modules in order, watches their health and restarts the failing ones.

    Time sources are injected (`sleep`, `clock`, `rng`) so tests run in virtual time.

    Owner: SV-Client · Task: T-013
    """

    def __init__(
        self,
        modules: Sequence[Module],
        config: SupervisorConfig = SupervisorConfig(),
        *,
        sleep: Callable[[float], Awaitable[object]] = asyncio.sleep,
        clock: Callable[[], float] = time.monotonic,
        rng: random.Random | None = None,
    ) -> None:
        names = [module.name for module in modules]
        duplicates = sorted({name for name in names if names.count(name) > 1})
        if duplicates:
            raise ValueError(f"duplicate module names: {duplicates}")
        self._slots = [_Slot(module) for module in modules]
        self._config = config
        self._sleep = sleep
        self._clock = clock
        self._rng = rng if rng is not None else random.Random()  # noqa: S311
        # Set once every module has had its first start() (failed or not). The service
        # host waits for it before telling Windows "RUNNING". It does NOT mean "all
        # healthy": a slow or broken module must not hold the whole service back.
        self.launched = asyncio.Event()

    def status(self) -> Mapping[str, ModuleStatus]:
        """Snapshot of every module: state, restart count, last error type."""
        return {slot.module.name: ModuleStatus(slot.state, slot.attempts, slot.last_error_type) for slot in self._slots}

    async def run(self) -> None:
        """Launch all modules, supervise them, and run until cancelled.

        Module failures never leave this method. On cancellation the watch tasks are
        cancelled first and only then are the modules stopped, centrally and in
        reverse start order, so a module is never stopped by two parties at once.
        """
        watchers: list[asyncio.Task[None]] = []
        launched: list[_Slot] = []
        try:
            errors: list[str] = []
            for slot in self._slots:
                launched.append(slot)  # before the await: a cancel mid-start still stops it
                errors.append(await self._start(slot))
            self.launched.set()
            watchers = [
                asyncio.create_task(self._watch(slot, error), name=f"watch-{slot.module.name}")
                for slot, error in zip(self._slots, errors, strict=True)
            ]
            await asyncio.Event().wait()  # nothing to return: only cancellation ends run()
        finally:
            await self._shutdown(watchers, launched)

    async def _shutdown(self, watchers: list[asyncio.Task[None]], launched: list[_Slot]) -> None:
        for watcher in watchers:
            watcher.cancel()
        await asyncio.gather(*watchers, return_exceptions=True)
        for slot in reversed(launched):
            await self._stop(slot)
        for slot in self._slots:
            slot.state = "stopped"

    async def _watch(self, slot: _Slot, error: str) -> None:
        """Supervision loop of ONE module. `error` is the result of its first start."""
        attempt = 0
        healthy_since: float | None = None
        while True:
            if not error:
                error = await self._check(slot)
            if not error:
                healthy_since, attempt = self._note_healthy(slot, healthy_since, attempt)
                await self._sleep(self._config.health_interval)
                continue
            healthy_since = None
            error = await self._restart(slot, attempt, error)
            attempt += 1

    def _note_healthy(self, slot: _Slot, healthy_since: float | None, attempt: int) -> tuple[float, int]:
        """Record a good check. The restart counter resets only after a long healthy run.

        Resetting right after start() would let a module that dies at its first
        health check restart at the minimum delay forever (a crash loop).
        """
        now = self._clock()
        since = now if healthy_since is None else healthy_since
        if attempt and now - since >= self._config.stable_after:
            attempt = 0
        slot.state = "running"
        slot.attempts = attempt
        return since, attempt

    async def _restart(self, slot: _Slot, attempt: int, error: str) -> str:
        log.warning("module_failed", module=slot.module.name, attempt=attempt, error_type=error)
        slot.state = "backoff"
        slot.last_error_type = error
        slot.attempts = attempt + 1
        await self._stop(slot)  # always stop first: stop() is safe after a failed start
        cfg = self._config
        await self._sleep(backoff(attempt, cfg.backoff_base, cfg.backoff_cap, self._rng))
        return await self._start(slot)

    async def _start(self, slot: _Slot) -> str:
        """Start the module under its timeout; return "" or the error type."""
        slot.state = "starting"
        _, error = await self._guarded(slot.module.start(), self._config.start_timeout)
        if not error:
            slot.state = "running"
        return error

    async def _stop(self, slot: _Slot) -> None:
        """Stop the module under its timeout; every error is suppressed on purpose."""
        await self._guarded(slot.module.stop(), self._config.stop_timeout)

    async def _check(self, slot: _Slot) -> str:
        """Health check under its timeout; a raise, a hang or ok=False is a failure."""
        report, error = await self._guarded(slot.module.health(), self._config.health_timeout)
        if error:
            return error
        return "" if report is not None and report.ok else "unhealthy"

    @staticmethod
    async def _guarded(awaitable: Awaitable[T], limit: float) -> tuple[T | None, str]:
        """Await `awaitable` for at most `limit` s; turn any Exception into its type name.

        Only `Exception` is caught: `CancelledError` is a BaseException and must keep
        travelling up, otherwise the Supervisor could not be cancelled.
        """
        try:
            async with asyncio.timeout(limit):
                return await awaitable, ""
        except Exception as exc:
            return None, type(exc).__name__
