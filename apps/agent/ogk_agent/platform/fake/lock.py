"""Provide a lock target that tests can use without changing the desktop.

Owner: SV-Client · Task: T-021
"""


class FakeLocker:
    """Count lock requests so tests can check what the tray asked Windows to do."""

    def __init__(self) -> None:
        self.calls = 0
        self.idle_sec: int | None = 0
        self.sleep_sec = 0

    def lock(self) -> None:
        self.calls += 1

    def sample_activity(self) -> tuple[int | None, int]:
        """Let tests move the desktop and sleep counters without waiting."""
        return self.idle_sec, self.sleep_sec
