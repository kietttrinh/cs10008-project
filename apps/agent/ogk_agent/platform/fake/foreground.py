"""A scripted `ForegroundReader` for tests.

Owner: SV-Client · Task: T-015
"""

from __future__ import annotations

from ogk_agent.platform.ports import ForegroundReader


class FakeForegroundReader(ForegroundReader):
    """Answers with whatever name the test set.

    Owner: SV-Client · Task: T-015
    """

    def __init__(self, name: str | None = None) -> None:
        self.name = name

    def exe_name(self) -> str | None:
        return self.name
