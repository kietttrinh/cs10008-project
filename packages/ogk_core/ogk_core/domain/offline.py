"""Offline policy strategies and offline age calculation (F4.7, PDD §7). Owner: SV-Client · Task: T-055.

How it works, for a beginner
----------------------------
The seven-day threshold means the policy has expired. In stand-alone mode, expiry is enough
to cross it. In connected mode, a policy must also be expired and the last successful contact
must be more than seven days old. A recent heartbeat keeps the full policy active because the
server may still be reachable even when the parent has not published new rules. If the agent
has never reached the server, it uses expiry alone.

1. **Full Fail-Open (`FailOpen`)**: turn off rules after the threshold. The problem: unplugging the network
   cable or blocking the server IP becomes an easy way to bypass parental rules.
2. **Full Fail-Closed (`FailClosed`)**: keep locking the computer strictly forever. The problem: if the
   home server breaks while parents are away, a hard quota lock stops the child from doing schoolwork.
3. **Degraded-Safe (`DegradedSafe`, the default chosen in PDD §7)**:
   - Through the threshold (`offline_age <= 7 days`): apply the full cached policy.
   - After the threshold (`offline_age > 7 days`):
     * **Content filtering stays ON** (fail-closed for websites and blocked apps, because blocking games
       or adult sites does not stop homework).
     * **Daily quota becomes SOFT** (`quota_enforced=False`: still warn the child, never hard-lock the PC).
     * **Weekly schedule switches to `night_only`** (only lock during the sleep window 22:00–06:00).
     * **NT6 safety allowlist stays OPEN** (`nt6_open=True`, always true in every strategy).

Why the Strategy + Registry pattern (docs/en/02_ARCHITECTURE.md §4.5):
Putting each offline behavior in its own `OfflinePolicyStrategy` class and looking it up by name via
`get_strategy(name)` lets configuration switch strategies (or tests register a new one) without editing
the policy engine (`Open/Closed Principle`).
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, time, timedelta
from typing import ClassVar, Literal

from ogk_core.domain.schedule import Schedule

OFFLINE_LIMIT = timedelta(days=7)
NIGHT_START = time(22, 0)
NIGHT_END = time(6, 0)

ModeName = Literal["normal", "degraded_safe"]
ScheduleEnforcement = Literal["full", "night_only", "none"]


def _require_aware_datetime(name: str, value: object) -> datetime:
    """Validate that `value` is a timezone-aware `datetime`.

    Why require timezone-aware datetimes: a Standard Windows user can change the PC's local time zone,
    and comparing naive datetimes against UTC timestamps causes subtle bugs. Callers must convert
    `TrustedTime.now()` into the policy's time zone (or UTC) before calling into this module.
    """
    if not isinstance(value, datetime):
        raise ValueError(f"{name} must be a datetime, got {type(value).__name__}")
    if value.tzinfo is None or value.tzinfo.utcoffset(value) is None:
        raise ValueError(f"{name} must be a timezone-aware datetime")
    return value


def _require_timedelta(name: str, value: object) -> timedelta:
    """Validate that `value` is a `timedelta`."""
    if not isinstance(value, timedelta):
        raise ValueError(f"{name} must be a timedelta, got {type(value).__name__}")
    return value


def is_night(local_now: datetime) -> bool:
    """Return `True` when `local_now` falls in the `[22:00, 06:00)` night sleep window.

    Because the window crosses midnight, a time is in the night window if its wall clock is at or after
    22:00 (`>= NIGHT_START`) OR strictly before 06:00 (`< NIGHT_END`).
    """
    dt = _require_aware_datetime("local_now", local_now)
    current_time = dt.timetz().replace(tzinfo=None)
    return current_time >= NIGHT_START or current_time < NIGHT_END


def night_schedule() -> Schedule:
    """Return a 7×48 `Schedule` that locks only `[22:00, 06:00)` on every day of the week.

    `Schedule.night_lock()` already uses `22:00` to `06:00` (`NIGHT_START_MIN = 22 * 60`,
    `NIGHT_END_MIN = 6 * 60`), so we delegate directly to it.
    """
    return Schedule.night_lock()


@dataclass(frozen=True, slots=True)
class EffectiveRules:
    """Which parts of the cached policy remain enforced at the current offline age.

    Owner: SV-Client · Task: T-055.
    """

    mode: ModeName
    content_filtering: bool
    quota_enforced: bool
    schedule_enforced: ScheduleEnforcement
    nt6_open: bool = True

    def __post_init__(self) -> None:
        """Guarantee that NT6 emergency/school exemptions can never be turned off."""
        if not self.nt6_open:
            raise ValueError("nt6_open must always be True (principle NT6)")


NORMAL_RULES = EffectiveRules(
    mode="normal",
    content_filtering=True,
    quota_enforced=True,
    schedule_enforced="full",
    nt6_open=True,
)


class OfflinePolicyStrategy(ABC):
    """Abstract base class for deciding effective enforcement rules when the agent is offline.

    Owner: SV-Client · Task: T-055.
    """

    name: ClassVar[str]

    @abstractmethod
    def effective(self, *, offline_age: timedelta, local_now: datetime) -> EffectiveRules:
        """Compute the `EffectiveRules` for `offline_age` at policy-timezone time `local_now`."""


class DegradedSafe(OfflinePolicyStrategy):
    """Keep content protection and bedtime locks after the offline threshold.

    Owner: SV-Client · Task: T-055.
    """

    name: ClassVar[str] = "degraded_safe"

    def effective(self, *, offline_age: timedelta, local_now: datetime) -> EffectiveRules:
        """Return full normal rules up to 7 days (`<= OFFLINE_LIMIT`), or degraded-safe rules after."""
        age = _require_timedelta("offline_age", offline_age)
        _require_aware_datetime("local_now", local_now)
        if age <= OFFLINE_LIMIT:
            return NORMAL_RULES
        return EffectiveRules(
            mode="degraded_safe",
            content_filtering=True,
            quota_enforced=False,
            schedule_enforced="night_only",
            nt6_open=True,
        )


class FailOpen(OfflinePolicyStrategy):
    """Restore access to the computer by lifting all restrictions after the offline threshold.

    Owner: SV-Client · Task: T-055.
    """

    name: ClassVar[str] = "fail_open"

    def effective(self, *, offline_age: timedelta, local_now: datetime) -> EffectiveRules:
        """Return full normal rules up to 7 days, or open rules (`mode='normal'`, no locks) after."""
        age = _require_timedelta("offline_age", offline_age)
        _require_aware_datetime("local_now", local_now)
        if age <= OFFLINE_LIMIT:
            return NORMAL_RULES
        return EffectiveRules(
            mode="normal",
            content_filtering=False,
            quota_enforced=False,
            schedule_enforced="none",
            nt6_open=True,
        )


class FailClosed(OfflinePolicyStrategy):
    """Keep every restriction in force after the offline threshold.

    Owner: SV-Client · Task: T-055.
    """

    name: ClassVar[str] = "fail_closed"

    def effective(self, *, offline_age: timedelta, local_now: datetime) -> EffectiveRules:
        """Return full normal rules up to 7 days, or degraded mode with all rules still enforced after."""
        age = _require_timedelta("offline_age", offline_age)
        _require_aware_datetime("local_now", local_now)
        if age <= OFFLINE_LIMIT:
            return NORMAL_RULES
        return EffectiveRules(
            mode="degraded_safe",
            content_filtering=True,
            quota_enforced=True,
            schedule_enforced="full",
            nt6_open=True,
        )


_STRATEGY_REGISTRY: dict[str, Callable[[], OfflinePolicyStrategy]] = {
    DegradedSafe.name: DegradedSafe,
    FailOpen.name: FailOpen,
    FailClosed.name: FailClosed,
}


def register_strategy(name: str, factory: Callable[[], OfflinePolicyStrategy]) -> None:
    """Register an `OfflinePolicyStrategy` class or factory under `name`."""
    if type(name) is not str or not name:
        raise ValueError("strategy name must be a non-empty str")
    if not callable(factory):
        raise ValueError("strategy factory must be callable")
    _STRATEGY_REGISTRY[name] = factory


def get_strategy(name: str = DegradedSafe.name) -> OfflinePolicyStrategy:
    """Instantiate a registered `OfflinePolicyStrategy` by `name`, or raise `ValueError` if unknown."""
    if type(name) is not str or name not in _STRATEGY_REGISTRY:
        known = ", ".join(sorted(_STRATEGY_REGISTRY))
        raise ValueError(f"unknown offline strategy {name!r} (expected one of: {known})")
    return _STRATEGY_REGISTRY[name]()


def offline_age(
    *,
    trusted_now: datetime,
    expires_at: datetime,
    last_contact: datetime | None,
    standalone: bool,
) -> timedelta:
    """Give the strategy a nonnegative age that crosses seven days only when it may degrade.

    A connected policy that is still valid has age zero. Once it expires, measure from the
    last successful contact so that recent heartbeats keep full enforcement. For stand-alone
    mode or an expired policy without a contact, count from seven days before expiry. This
    puts the age at exactly seven days at expiry and avoids adding another week of grace.
    """
    now = _require_aware_datetime("trusted_now", trusted_now)
    exp = _require_aware_datetime("expires_at", expires_at)
    if type(standalone) is not bool:
        raise ValueError(f"standalone must be a bool, got {type(standalone).__name__}")
    contact = _require_aware_datetime("last_contact", last_contact) if last_contact is not None else None

    if not standalone and now <= exp:
        return timedelta(0)
    if standalone or contact is None:
        deadline = exp - OFFLINE_LIMIT
        return max(timedelta(0), now - deadline)
    return max(timedelta(0), now - contact)
