"""FakeServiceEntry: stands in for the pywin32 entry point in tests.

It implements the `ServiceEntry` port of `service/host.py` (the real one is
`WindowsServiceEntry` in `platform/windows/service_framework.py`) and only records
which branch the entry point chose.

Owner: SV-Client · Task: T-013
"""

from __future__ import annotations

from collections.abc import Sequence


class FakeServiceEntry:
    """Records `run_under_scm` / `handle_command_line` calls in `calls`.

    Owner: SV-Client · Task: T-013
    """

    def __init__(self, command_line_result: int = 0) -> None:
        self.calls: list[tuple[object, ...]] = []
        self._result = command_line_result

    def run_under_scm(self) -> None:
        self.calls.append(("run_under_scm",))

    def handle_command_line(self, argv: Sequence[str]) -> int:
        self.calls.append(("handle_command_line", tuple(argv)))
        return self._result
