"""Fakes for the lock overlay presenter and the user-session tray launcher.

Tests use these fakes to verify `LockCoordinator` transitions, retries and error handling
without starting real Windows processes or pipes.

Owner: SV-Client · Task: T-079
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import replace
from threading import Event

from ogk_agent.platform.ports import LaunchResult, LockPresenter, LockScreenRequest, TrayLauncher


class FakeLockPresenter(LockPresenter):
    """Records `show` and `clear` calls in memory and can simulate failures or callbacks.

    Owner: SV-Client · Task: T-079
    """

    def __init__(
        self,
        *,
        on_show: Callable[[LockScreenRequest], Awaitable[None]] | None = None,
        on_clear: Callable[[int], Awaitable[None]] | None = None,
        before_show: Callable[[LockScreenRequest], Awaitable[None]] | None = None,
        before_clear: Callable[[int], Awaitable[None]] | None = None,
    ) -> None:
        self.shown: list[LockScreenRequest] = []
        self.cleared: list[int] = []
        self.calls: list[tuple[str, LockScreenRequest | int]] = []
        self.current: LockScreenRequest | None = None
        self.raise_on_show: Exception | None = None
        self.raise_on_clear: Exception | None = None
        self.fail_show_times: int = 0
        self.fail_clear_times: int = 0
        self.on_show = on_show
        self.on_clear = on_clear
        # The `before_*` hooks run after the call arrived but before it takes effect, so a test
        # can pause a slow UI between "asked to draw" and "drawn".
        self.before_show = before_show
        self.before_clear = before_clear

    async def show(self, request: LockScreenRequest) -> None:
        """Record the show call, optionally failing or triggering an async callback."""
        self.calls.append(("show", request))
        if self.fail_show_times > 0:
            self.fail_show_times -= 1
            raise RuntimeError("fake_show_failed")
        if self.raise_on_show is not None:
            raise self.raise_on_show
        if self.before_show is not None:
            await self.before_show(request)
        self.shown.append(request)
        self.current = request
        if self.on_show is not None:
            await self.on_show(request)

    async def clear(self, generation: int) -> None:
        """Record the clear call, optionally failing or triggering an async callback."""
        self.calls.append(("clear", generation))
        if self.fail_clear_times > 0:
            self.fail_clear_times -= 1
            raise RuntimeError("fake_clear_failed")
        if self.raise_on_clear is not None:
            raise self.raise_on_clear
        if self.before_clear is not None:
            await self.before_clear(generation)
        self.cleared.append(generation)
        if self.current is not None and self.current.generation <= generation:
            self.current = None
        if self.on_clear is not None:
            await self.on_clear(generation)


class FakeTrayLauncher(TrayLauncher):
    """Record calls and return scripted outcomes, or simulate a new process by default.

    Owner: SV-Client · Task: T-101
    """

    def __init__(self) -> None:
        self.launched_sessions: list[int] = []
        self.terminated_pids: list[int] = []
        self.results: list[LaunchResult | Exception] = []
        self.live_pids: set[int] = set()
        self.last_pid = 0
        self.last_creation_time = 0
        self.creation_times: dict[int, int] = {}
        self.on_launch: Callable[[int], Awaitable[None]] | None = None

    async def launch_in_session(self, session_id: int, *, cancelled: Event | None = None) -> LaunchResult:
        self.launched_sessions.append(session_id)
        if self.on_launch is not None:
            await self.on_launch(session_id)
        outcome = self.results.pop(0) if self.results else LaunchResult("launched", "ok", self.last_pid + 1)
        if isinstance(outcome, Exception):
            raise outcome
        if outcome.pid is not None:
            self.live_pids.add(outcome.pid)
            self.last_pid = outcome.pid
            created = outcome.creation_time
            if created is None:
                created = self.last_creation_time + 1
            self.last_creation_time = created
            self.creation_times[outcome.pid] = created
            outcome = replace(outcome, creation_time=created)
        return outcome

    async def is_running(self, pid: int) -> bool:
        return pid in self.live_pids

    async def terminate(self, pid: int) -> None:
        self.terminated_pids.append(pid)
        self.live_pids.discard(pid)
