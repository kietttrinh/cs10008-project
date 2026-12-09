"""FakeServiceControl: records what the service would tell Windows (tests only).

It implements the `ServiceControl` port of `service/host.py` (the real one is
`WindowsServiceControl` in `platform/windows/service_framework.py`). Each call is kept
as a tuple in `calls`, in order, so a test can assert the exact sequence of states.
Calls come from several threads, hence the lock.

Owner: SV-Client · Task: T-013
"""

from __future__ import annotations

import threading

from ogk_agent.service.host import ServiceState

Report = tuple[ServiceState, int, int, int]  # state, checkpoint, wait_hint_ms, exit_code


class FakeServiceControl:
    """Thread-safe recorder of `report`, `log_info` and `log_error` calls.

    Owner: SV-Client · Task: T-013
    """

    def __init__(self) -> None:
        self.calls: list[tuple[object, ...]] = []
        self._lock = threading.Lock()

    def report(self, state: ServiceState, checkpoint: int = 0, wait_hint_ms: int = 0, exit_code: int = 0) -> None:
        with self._lock:
            self.calls.append(("report", state, checkpoint, wait_hint_ms, exit_code))

    def log_info(self, code: str) -> None:
        with self._lock:
            self.calls.append(("log_info", code))

    def log_error(self, code: str) -> None:
        with self._lock:
            self.calls.append(("log_error", code))

    def reports(self) -> list[Report]:
        """Every report as (state, checkpoint, wait_hint_ms, exit_code)."""
        with self._lock:
            return [(c[1], c[2], c[3], c[4]) for c in self.calls if c[0] == "report"]  # type: ignore[misc]

    def states(self) -> list[ServiceState]:
        return [report[0] for report in self.reports()]

    def infos(self) -> list[str]:
        with self._lock:
            return [str(c[1]) for c in self.calls if c[0] == "log_info"]

    def errors(self) -> list[str]:
        with self._lock:
            return [str(c[1]) for c in self.calls if c[0] == "log_error"]
