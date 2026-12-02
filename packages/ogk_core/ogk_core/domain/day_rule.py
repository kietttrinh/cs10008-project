"""Decide whether a new policy day can start a fresh quota.

Owner: SV-Client · Task: T-021
"""

from dataclasses import dataclass
from datetime import date
from typing import Literal

MONO_RESET_SEC = 20 * 3600


@dataclass(frozen=True)
class DayInputs:
    """Hold time evidence collected by the caller in the policy time zone."""

    saved_day: date | None
    trusted_day: date
    online_confirmed: bool
    mono_since_reset_sec: float
    standalone: bool
    clock_tamper: bool


@dataclass(frozen=True)
class ResetDecision:
    """Tell the caller whether to clear the counter and why."""

    reset: bool
    reason: Literal[
        "first_run",
        "server_day",
        "monotonic_20h",
        "standalone_day",
        "same_or_earlier_day",
        "unconfirmed_new_day",
    ]


def should_reset(inp: DayInputs) -> ResetDecision:
    """Allow a reset only when there is enough evidence to start a new day."""
    if inp.saved_day is None:
        return ResetDecision(True, "first_run")
    if inp.trusted_day <= inp.saved_day:
        return ResetDecision(False, "same_or_earlier_day")
    if inp.online_confirmed:
        return ResetDecision(True, "server_day")
    if inp.mono_since_reset_sec >= MONO_RESET_SEC:
        return ResetDecision(True, "monotonic_20h")
    # A stand-alone device has no server to confirm a change of day.
    if inp.standalone and not inp.clock_tamper:
        return ResetDecision(True, "standalone_day")
    return ResetDecision(False, "unconfirmed_new_day")
