"""Owner: SV-Client - F4.6 (T-021). The scripted `SessionInfo` used by every non-Windows test."""

from __future__ import annotations

from ogk_agent.platform.fake.session import FakeSessionInfo


def test_f4_6_fake_session_info_returns_what_it_was_given() -> None:
    fake = FakeSessionInfo(active=2, pids={100: 1, 200: 2})
    assert fake.active_console_session() == 2
    assert fake.session_of_pid(100) == 1
    assert fake.session_of_pid(200) == 2


def test_f4_6_fake_session_info_defaults_to_nobody_at_the_console() -> None:
    fake = FakeSessionInfo()
    assert fake.active_console_session() is None
    assert fake.session_of_pid(1) is None


def test_f4_6_fake_session_info_unknown_pid_is_none() -> None:
    assert FakeSessionInfo(active=1, pids={5: 1}).session_of_pid(6) is None


def test_f4_6_fake_session_info_setters_change_later_answers() -> None:
    fake = FakeSessionInfo(active=1)
    fake.set_active(None)
    assert fake.active_console_session() is None
    fake.set_active(3)
    assert fake.active_console_session() == 3
    fake.set_pid(7, 3)
    assert fake.session_of_pid(7) == 3
    fake.set_pid(7, None)  # the process ended
    assert fake.session_of_pid(7) is None


def test_f4_6_fake_session_info_copies_the_pid_table() -> None:
    table = {1: 1}
    fake = FakeSessionInfo(pids=table)
    table[2] = 2  # a later change by the caller must not leak in
    assert fake.session_of_pid(2) is None
