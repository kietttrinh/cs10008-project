"""Unconfirmed TOTP secrets in RAM (spec T-099). Owner: SV-Server · Task: T-099."""

from __future__ import annotations

from datetime import timedelta

from ogk_server.application.totp_setups import SETUP_TTL_SEC, TotpSetups
from ogk_server.infra.clock import FixedClock


def test_f5_totp_setup_belongs_to_one_session_and_expires(clock: FixedClock) -> None:
    setups = TotpSetups(clock)
    setups.put("session-a", "SECRET-A")
    assert setups.get("session-a") == "SECRET-A"
    assert setups.get("session-b") is None
    clock.advance(timedelta(seconds=SETUP_TTL_SEC - 1))
    assert setups.get("session-a") == "SECRET-A"
    clock.advance(timedelta(seconds=1))
    assert setups.get("session-a") is None


def test_f5_totp_setup_is_replaced_dropped_and_never_printed(clock: FixedClock) -> None:
    setups = TotpSetups(clock)
    setups.put("session-a", "SECRET-A")
    setups.put("session-a", "SECRET-B")
    assert setups.get("session-a") == "SECRET-B"
    assert "SECRET" not in repr(setups)
    setups.drop("session-a")
    setups.drop("session-a")
    assert setups.get("session-a") is None
