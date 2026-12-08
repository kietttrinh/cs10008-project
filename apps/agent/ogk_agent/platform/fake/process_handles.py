"""FakeProcessHandleApi: scripted process handles so the S7 decision logic runs on any OS.

A real handle is bound to ONE process when it is opened; later PID reuse does not change what
it refers to. The fake keeps that property: `open` remembers the creation time it saw.

Owner: SV-Client · Task: T-030
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Literal

from ogk_agent.platform.ports import ProcessHandleError


class FakeProcessHandleApi:
    """Handles are small integers; `processes` maps pid to creation time (epoch seconds)."""

    def __init__(
        self,
        processes: dict[int, float],
        *,
        deny_open: bool = False,
        fail_at: Literal["creation_time", "terminate"] | None = None,
    ) -> None:
        self.processes = processes
        self._deny_open = deny_open
        self._fail_at = fail_at
        self.after_open: Callable[[], None] | None = None  # lets a test change the PID table
        self.opened: list[int] = []
        self.terminated: list[int] = []  # pids as given to open
        self.terminated_creation_times: list[float] = []
        self._handles: dict[int, tuple[int, float]] = {}
        self._next_handle = 1

    @property
    def open_handles(self) -> int:
        return len(self._handles)

    def open(self, pid: int) -> int:
        self.opened.append(pid)
        if self._deny_open or pid not in self.processes:
            raise ProcessHandleError("open_failed")
        handle = self._next_handle
        self._next_handle += 1
        self._handles[handle] = (pid, self.processes[pid])
        if self.after_open is not None:
            self.after_open()
        return handle

    def creation_time(self, handle: object) -> float:
        if self._fail_at == "creation_time":
            raise ProcessHandleError("query_failed")
        return self._handles[handle][1]  # type: ignore[index]

    def terminate(self, handle: object) -> None:
        if self._fail_at == "terminate":
            raise ProcessHandleError("terminate_failed")
        pid, created = self._handles[handle]  # type: ignore[index]
        self.terminated.append(pid)
        self.terminated_creation_times.append(created)

    def close(self, handle: object) -> None:
        self._handles.pop(handle, None)  # type: ignore[arg-type]
