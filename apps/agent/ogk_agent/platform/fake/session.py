"""FakeSessionInfo: a scripted `SessionInfo` for tests (the real one is `WtsSessionInfo`).

Owner: SV-Client - Task: T-021
"""

from __future__ import annotations

from collections.abc import Mapping


class FakeSessionInfo:
    """Answers every `SessionInfo` question from values set by the test.

    Defaults to "nobody at the console, no known process, account not determined".

    Owner: SV-Client - Task: T-021
    """

    def __init__(self, active: int | None = None, pids: Mapping[int, int] | None = None) -> None:
        self.logged_on = True
        self._active = active
        self._pids: dict[int, int] = dict(pids or {})  # copied: later edits by the caller must not leak in
        self._sid: str | None = None
        self._session_count = 0

    def set_active(self, session_id: int | None) -> None:
        self._active = session_id

    def set_pid(self, pid: int, session_id: int | None) -> None:
        """Pretend that `pid` runs in `session_id` (None removes it, as if it had ended)."""
        if session_id is None:
            self._pids.pop(pid, None)
        else:
            self._pids[pid] = session_id

    def set_sid(self, sid: str | None) -> None:
        """The console account; None plays a failed lookup."""
        self._sid = sid

    def set_session_count(self, count: int) -> None:
        self._session_count = count

    def active_console_sid(self) -> str | None:
        return None if self._active is None else self._sid

    def user_session_count(self) -> int:
        return self._session_count

    def active_console_session(self) -> int | None:
        return self._active

    def logged_on_console_session(self) -> int | None:
        return self._active if self.logged_on else None

    def session_of_pid(self, pid: int) -> int | None:
        return self._pids.get(pid)
