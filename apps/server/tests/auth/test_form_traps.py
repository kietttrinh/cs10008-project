"""Honeypot and 2-second time trap of the two forms that send mail (spec T-085 §3.18).

Owner: SV-Server · Task: T-085
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from ogk_server.auth.form_traps import MIN_FORM_AGE_SEC, MailFormTraps
from ogk_server.auth.presession import (
    ALL_PURPOSES,
    LOGIN,
    LOGIN_CODE,
    RESET_CONFIRM,
    RESET_REQUEST,
    SIGNUP_CONFIRM,
    SIGNUP_REQUEST,
    PreSessionCsrf,
)
from ogk_server.infra.clock import FixedClock
from structlog.testing import capture_logs


@pytest.fixture
def clock() -> FixedClock:
    return FixedClock(datetime(2026, 12, 22, 9, 0, tzinfo=UTC))


def test_f5_presession_knows_the_four_t085_purposes(clock: FixedClock) -> None:
    assert ALL_PURPOSES == {LOGIN, LOGIN_CODE, SIGNUP_REQUEST, SIGNUP_CONFIRM, RESET_REQUEST, RESET_CONFIRM}
    csrf = PreSessionCsrf(clock, ALL_PURPOSES)
    cookie, token = csrf.issue(SIGNUP_REQUEST)
    assert csrf.verify(SIGNUP_REQUEST, cookie, token) == 0
    assert csrf.verify(RESET_REQUEST, cookie, token) is None  # a token of one form fails on another


def test_f5_mail_forms_honeypot_and_time_trap(clock: FixedClock) -> None:
    traps = MailFormTraps(clock)
    assert traps.tripped(honeypot="", age=MIN_FORM_AGE_SEC) is False
    assert traps.tripped(honeypot="https://spam.example", age=30) is True
    assert traps.tripped(honeypot="", age=MIN_FORM_AGE_SEC - 1) is True
    assert traps.tripped(honeypot="", age=0) is True


def test_f5_mail_form_traps_warn_at_most_once_a_minute_without_values(clock: FixedClock) -> None:
    traps = MailFormTraps(clock)
    with capture_logs() as events:
        traps.tripped(honeypot="bot@spam.example", age=30)
        traps.tripped(honeypot="", age=0)
        traps.tripped(honeypot="", age=0)
        clock.advance(timedelta(seconds=61))
        traps.tripped(honeypot="", age=0)
    warnings = [e for e in events if e["event"] == "mail_form_trap_hit"]
    assert len(warnings) == 2
    assert warnings[0]["honeypot"] == 1 and warnings[0]["too_fast"] == 0
    assert warnings[1]["honeypot"] == 0 and warnings[1]["too_fast"] == 3  # counted since the last warning
    assert "bot@spam.example" not in repr(events)


def test_f5_mail_form_traps_quiet_when_nothing_is_trapped(clock: FixedClock) -> None:
    traps = MailFormTraps(clock)
    with capture_logs() as events:
        traps.tripped(honeypot="", age=10)
    assert events == []


def test_time_trap_counts_milliseconds(clock: FixedClock) -> None:
    """T-085 review #145: 1.999 s is still too fast."""
    traps = MailFormTraps(clock)
    assert traps.tripped(honeypot="", age=1.999) is True
    assert traps.tripped(honeypot="", age=2.0) is False
