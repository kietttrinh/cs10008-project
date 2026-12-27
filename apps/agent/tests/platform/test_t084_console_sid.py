"""Which account sits at the console: the Windows adapter (scripted), the fake and the demo wrapper.

Owner: SV-Client · Task: T-084
"""

from __future__ import annotations

import os
from typing import Any

import pytest
from ogk_agent.platform.fake.session import FakeSessionInfo
from ogk_agent.platform.session_signals import NO_SESSION_ID
from ogk_agent.platform.windows.session import WtsSessionInfo
from ogk_agent.service.dev_tray import CurrentSessionAsConsole

SID = "S-1-5-21-111-222-333-1001"


class WinError(Exception):
    """Shaped like `pywintypes.error`: not an OSError, but it has `winerror`."""

    winerror = 1008


class Token:
    def __init__(self) -> None:
        self.closed = 0

    def Close(self) -> None:
        self.closed += 1


class Windows:
    """Scripted `win32ts` + `win32security`, with the pywin32 method names."""

    WTS_CURRENT_SERVER_HANDLE = 0
    WTSUserName = 5
    TokenUser = 1

    def __init__(self) -> None:
        self.console = [7]
        self.token = Token()
        self.queried: list[int] = []
        self.fail: str | None = None
        self.error: Exception = WinError(f"failed for {SID}")
        self.users: dict[int, str] = {0: "", 1: "An", 2: "Minh", 65536: ""}

    def _step(self, name: str) -> None:
        if self.fail == name:
            raise self.error

    def WTSGetActiveConsoleSessionId(self) -> int:
        return self.console.pop(0) if len(self.console) > 1 else self.console[0]

    def WTSQueryUserToken(self, session: int) -> Token:
        self.queried.append(session)
        self._step("token")
        return self.token

    def GetTokenInformation(self, token: Token, kind: int) -> tuple[str, int]:
        assert (token, kind, token.closed) == (self.token, self.TokenUser, 0)
        self._step("information")
        return ("binary-sid", 0)

    def ConvertSidToStringSid(self, sid: str) -> str:
        assert sid == "binary-sid"
        self._step("convert")
        return SID

    def WTSEnumerateSessions(self, server: int) -> list[dict[str, Any]]:
        self._step("enumerate")
        return [{"SessionId": number, "State": 4} for number in self.users]

    def WTSQuerySessionInformation(self, server: int, session: int, field: int) -> str:
        assert field == self.WTSUserName
        self._step(f"name{session}")
        return self.users[session]


def adapter(windows: Windows) -> WtsSessionInfo:
    return WtsSessionInfo(wts=windows, security=windows)


def test_console_user_sid_is_read_and_the_token_closed() -> None:
    windows = Windows()
    assert adapter(windows).active_console_sid() == SID
    assert (windows.queried, windows.token.closed) == ([7], 1)


def test_no_console_session_is_undetermined_without_asking_for_a_token() -> None:
    windows = Windows()
    windows.console = [NO_SESSION_ID]
    assert adapter(windows).active_console_sid() is None
    assert windows.queried == []


@pytest.mark.parametrize("text", [None, "", 0])
def test_an_unusable_sid_is_undetermined_never_text(monkeypatch: pytest.MonkeyPatch, text: object) -> None:
    windows = Windows()
    monkeypatch.setattr(windows, "ConvertSidToStringSid", lambda _sid: text)
    assert adapter(windows).active_console_sid() is None
    assert windows.token.closed == 1


def test_a_missing_binary_sid_is_undetermined(monkeypatch: pytest.MonkeyPatch) -> None:
    windows = Windows()
    monkeypatch.setattr(windows, "GetTokenInformation", lambda _token, _kind: (None, 0))
    assert adapter(windows).active_console_sid() is None
    assert windows.token.closed == 1


def test_session_zero_is_never_a_person() -> None:
    windows = Windows()
    windows.console = [0]
    assert adapter(windows).active_console_sid() is None
    assert windows.queried == []


def test_a_failed_token_lookup_is_undetermined_and_the_next_one_works() -> None:
    windows = Windows()
    windows.fail = "token"
    assert adapter(windows).active_console_sid() is None
    windows.fail = None
    assert adapter(windows).active_console_sid() == SID


@pytest.mark.parametrize("step", ["information", "convert"])
def test_the_token_is_closed_when_a_later_step_fails(step: str) -> None:
    windows = Windows()
    windows.fail = step
    assert adapter(windows).active_console_sid() is None
    assert windows.token.closed == 1


def test_an_unexpected_error_is_not_swallowed_and_the_token_is_still_closed() -> None:
    windows = Windows()
    windows.fail, windows.error = "information", ValueError("bug")
    with pytest.raises(ValueError, match="bug"):
        adapter(windows).active_console_sid()
    assert windows.token.closed == 1


def test_a_console_that_moved_during_the_lookup_is_undetermined() -> None:
    windows = Windows()
    windows.console = [7, 8]
    assert adapter(windows).active_console_sid() is None
    assert windows.token.closed == 1


def test_user_sessions_with_a_user_are_counted_even_when_disconnected() -> None:
    assert adapter(Windows()).user_session_count() == 2


def test_user_session_count_skips_what_cannot_be_read() -> None:
    windows = Windows()
    windows.fail = "name2"
    assert adapter(windows).user_session_count() == 1
    windows.fail = "enumerate"
    assert adapter(windows).user_session_count() == 0


def test_the_fake_answers_what_the_test_set() -> None:
    fake = FakeSessionInfo(active=1)
    assert (fake.active_console_sid(), fake.user_session_count()) == (None, 0)
    fake.set_sid(SID)
    fake.set_session_count(2)
    assert (fake.active_console_sid(), fake.user_session_count()) == (SID, 2)
    fake.set_active(None)
    assert fake.active_console_sid() is None
    assert SID not in repr(fake)


@pytest.mark.parametrize(("console", "expected"), [(3, SID), (1, None)])
def test_the_demo_wrapper_never_names_the_user_of_another_session(console: int, expected: str | None) -> None:
    real = FakeSessionInfo(active=console, pids={os.getpid(): 3})
    real.set_sid(SID)
    real.set_session_count(2)
    wrapper = CurrentSessionAsConsole(real)
    assert wrapper.active_console_sid() == expected
    assert wrapper.user_session_count() == 2
