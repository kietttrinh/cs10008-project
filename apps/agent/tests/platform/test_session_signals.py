"""Owner: SV-Client - F4.6 / F1.3 (session and power signals, T-021).

Pure logic only: the tables that turn Windows numbers into bus events, the one-line
helpers around pywin32's odd return values, and the active-console filter. The only
Windows-specific tests are at the bottom, marked `windows`, and they are skipped
everywhere else.
"""

from __future__ import annotations

import os
import sys

import pytest
from ogk_agent.platform import session_signals as se
from ogk_agent.platform.fake.session import FakeSessionInfo
from ogk_agent.service.bus_messages import PowerEvent, SessionChanged

# ---------------------------------------------------------------- map_session_change


@pytest.mark.parametrize(
    ("code", "kind"),
    [
        (se.WTS_CONSOLE_CONNECT, "console_connect"),
        (se.WTS_CONSOLE_DISCONNECT, "console_disconnect"),
        (se.WTS_SESSION_LOGON, "logon"),
        (se.WTS_SESSION_LOGOFF, "logoff"),
        (se.WTS_SESSION_LOCK, "lock"),
        (se.WTS_SESSION_UNLOCK, "unlock"),
    ],
)
def test_f4_6_session_code_maps_to_kind_and_keeps_session_id(code: int, kind: str) -> None:
    assert se.map_session_change(code, 3) == SessionChanged(kind=kind, session_id=3)  # type: ignore[arg-type]


def test_f4_6_session_codes_have_the_windows_values() -> None:
    """The numbers come from wtsapi32.h; a typo here would silently drop lock events."""
    assert (se.WTS_CONSOLE_CONNECT, se.WTS_CONSOLE_DISCONNECT) == (1, 2)
    assert (se.WTS_REMOTE_CONNECT, se.WTS_REMOTE_DISCONNECT) == (3, 4)
    assert (se.WTS_SESSION_LOGON, se.WTS_SESSION_LOGOFF) == (5, 6)
    assert (se.WTS_SESSION_LOCK, se.WTS_SESSION_UNLOCK) == (7, 8)
    assert (se.PBT_APMSUSPEND, se.PBT_APMRESUMESUSPEND, se.PBT_APMRESUMEAUTOMATIC) == (0x4, 0x7, 0x12)


@pytest.mark.parametrize("code", [se.WTS_REMOTE_CONNECT, se.WTS_REMOTE_DISCONNECT, 0, 9, 10, 0x12, 0xFFFF, -1])
def test_f4_6_remote_and_unknown_session_codes_are_ignored(code: int) -> None:
    assert se.map_session_change(code, 1) is None


@pytest.mark.parametrize("session_id", [-1, -100])
def test_f4_6_negative_session_id_is_ignored(session_id: int) -> None:
    assert se.map_session_change(se.WTS_SESSION_LOCK, session_id) is None


def test_f4_6_session_zero_is_a_valid_id() -> None:
    assert se.map_session_change(se.WTS_SESSION_LOCK, 0) == SessionChanged(kind="lock", session_id=0)


# ---------------------------------------------------------------- map_power_event


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        (se.PBT_APMSUSPEND, PowerEvent(kind="suspend")),
        (se.PBT_APMRESUMEAUTOMATIC, PowerEvent(kind="resume")),
        # 0x7 follows 0x12 when a person wakes the PC: counting it too would publish the
        # same wake-up twice, so the pure mapper drops it on purpose.
        (se.PBT_APMRESUMESUSPEND, None),
        (0, None),
        (0xA, None),  # PBT_APMQUERYSUSPEND-like codes and friends
        (0x8013, None),  # PBT_POWERSETTINGCHANGE
        (-1, None),
    ],
)
def test_f4_6_power_codes_mapped(code: int, expected: PowerEvent | None) -> None:
    assert se.map_power_event(code) == expected


# ---------------------------------------------------------------- normalise_session_id


@pytest.mark.parametrize(
    ("raw", "expected"),
    [(0xFFFFFFFF, None), (-1, None), (-5, None), (0, 0), (1, 1), (2, 2), (0x7FFFFFFF, 0x7FFFFFFF)],
)
def test_f4_6_normalise_session_id_turns_the_none_marker_into_none(raw: int, expected: int | None) -> None:
    assert se.normalise_session_id(raw) == expected


# ---------------------------------------------------------------- session_id_from_control_data


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        ((2,), 2),  # the real shape: a one-item tuple (dwSessionId,)
        ((0,), 0),
        ((2, "future field"), 2),  # the C struct may grow; the id stays first
        ([2], None),  # pywin32 sends a tuple, not a list: be strict
        ((), None),
        (None, None),
        ((-1,), None),
        ((True,), None),  # bool is an int subclass but never a session id
        (("2",), None),
        ((2.0,), None),
        (2, None),
        ("x", None),
    ],
)
def test_f4_6_session_id_from_control_data(data: object, expected: int | None) -> None:
    assert se.session_id_from_control_data(data) == expected


# ---------------------------------------------------------------- ActiveSessionFilter


def test_f4_6_filter_accepts_only_the_active_console_session() -> None:
    fake = FakeSessionInfo(active=1)
    flt = se.ActiveSessionFilter(fake)
    assert flt.accept(SessionChanged(kind="lock", session_id=1)) is True
    assert flt.accept(SessionChanged(kind="lock", session_id=2)) is False  # another account


def test_f4_6_filter_rejects_everything_when_nobody_is_at_the_console() -> None:
    flt = se.ActiveSessionFilter(FakeSessionInfo(active=None))
    assert flt.accept(SessionChanged(kind="unlock", session_id=1)) is False


def test_f4_6_filter_follows_a_fast_user_switch() -> None:
    fake = FakeSessionInfo(active=1)
    flt = se.ActiveSessionFilter(fake)
    event = SessionChanged(kind="unlock", session_id=2)
    assert flt.accept(event) is False
    fake.set_active(2)  # asked again at every event, never cached
    assert flt.accept(event) is True


# ---------------------------------------------------------------- Windows only (VM and CI runner)


@pytest.mark.windows
@pytest.mark.skipif(sys.platform != "win32", reason="needs pywin32 (Windows only)")
def test_f4_6_windows_wts_session_info_answers_for_this_process() -> None:
    from ogk_agent.platform.windows.session import WtsSessionInfo

    info = WtsSessionInfo()
    own = info.session_of_pid(os.getpid())
    assert isinstance(own, int)
    active = info.active_console_session()
    assert active is None or isinstance(active, int)


@pytest.mark.windows
@pytest.mark.skipif(sys.platform != "win32", reason="needs pywin32 (Windows only)")
def test_f4_6_windows_wts_session_of_unknown_pid_is_none() -> None:
    from ogk_agent.platform.windows.session import WtsSessionInfo

    assert WtsSessionInfo().session_of_pid(0x7FFFFFF0) is None  # no such process: error -> None


@pytest.mark.parametrize("new_active", [None, 2])
@pytest.mark.parametrize("kind", ["logoff", "console_disconnect"])
def test_f4_6_filter_accepts_departure_after_windows_changes_console(
    new_active: int | None,
    kind: str,
) -> None:
    fake = FakeSessionInfo(active=1)
    flt = se.ActiveSessionFilter(fake)
    assert flt.accept(SessionChanged(kind="logon", session_id=1))
    fake.set_active(new_active)
    assert flt.accept(SessionChanged(kind="lock", session_id=1)) is False
    assert flt.accept(SessionChanged(kind=kind, session_id=1))  # type: ignore[arg-type]


def test_f4_6_filter_accepts_first_event_when_it_is_a_queued_disconnect() -> None:
    fake = FakeSessionInfo(active=1)
    flt = se.ActiveSessionFilter(fake)
    fake.set_active(None)
    assert flt.accept(SessionChanged(kind="console_disconnect", session_id=1))


def test_f4_6_filter_remembers_first_console_lookup_even_during_an_unrelated_event() -> None:
    fake = FakeSessionInfo()
    flt = se.ActiveSessionFilter(fake)
    fake.set_active(1)
    assert not flt.accept(SessionChanged(kind="unlock", session_id=2))
    fake.set_active(None)
    assert flt.accept(SessionChanged(kind="console_disconnect", session_id=1))


def test_f4_6_filter_tracks_new_console_after_accepting_departure() -> None:
    fake = FakeSessionInfo(active=1)
    flt = se.ActiveSessionFilter(fake)
    fake.set_active(2)
    assert flt.accept(SessionChanged(kind="console_disconnect", session_id=1))
    fake.set_active(None)
    assert flt.accept(SessionChanged(kind="logoff", session_id=2))


@pytest.mark.parametrize(("state", "name", "expected"), [(0, "Bé", 7), (0, "", None), (4, "Bé", None)])
def test_t101_startup_checks_active_console_state_and_nonempty_username(
    state: int, name: str, expected: int | None
) -> None:
    from types import SimpleNamespace

    from ogk_agent.platform.windows.session import WtsSessionInfo

    def query(server: int, session: int, field: int) -> int | str:
        assert (server, session) == (0, 7)
        return {8: state, 5: name}[field]

    wts = SimpleNamespace(
        WTSGetActiveConsoleSessionId=lambda: 7,
        WTS_CURRENT_SERVER_HANDLE=0,
        WTSConnectState=8,
        WTSActive=0,
        WTSUserName=5,
        WTSQuerySessionInformation=query,
    )
    assert WtsSessionInfo(wts=wts).logged_on_console_session() == expected
