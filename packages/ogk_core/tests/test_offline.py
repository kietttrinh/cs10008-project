"""Unit tests for offline policy strategies and offline age calculation (F4.7, PDD §7).

Owner: SV-Client · Task: T-055
"""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone

import pytest
from ogk_core.domain.offline import (
    OFFLINE_LIMIT,
    DegradedSafe,
    EffectiveRules,
    FailClosed,
    FailOpen,
    OfflinePolicyStrategy,
    get_strategy,
    is_night,
    night_schedule,
    offline_age,
    register_strategy,
)
from ogk_core.domain.policy import Policy, safe_default_policy

ISSUED_AT = datetime(2026, 11, 29, tzinfo=UTC)
UTC7 = timezone(timedelta(hours=7))


def test_f4_7_six_days_full_policy() -> None:
    """Offline for 6 days (under the 7-day limit) keeps the full normal policy active."""
    strategy = DegradedSafe()
    now = datetime(2026, 11, 29, 14, 0, tzinfo=UTC7)

    rules = strategy.effective(offline_age=timedelta(days=6), local_now=now)

    assert rules == EffectiveRules(
        mode="normal",
        content_filtering=True,
        quota_enforced=True,
        schedule_enforced="full",
        nt6_open=True,
    )


@pytest.mark.parametrize("strategy", [DegradedSafe, FailOpen, FailClosed])
def test_f4_7_exactly_seven_days_still_normal(weeklong_policy: Policy, strategy: type[OfflinePolicyStrategy]) -> None:
    """A policy is still valid at its exact expiry instant under all three strategies."""
    now = weeklong_policy.expires_at
    age = offline_age(trusted_now=now, expires_at=now, last_contact=None, standalone=True)
    assert age == timedelta(days=7) == OFFLINE_LIMIT
    assert strategy().effective(offline_age=age, local_now=now) == EffectiveRules(
        mode="normal",
        content_filtering=True,
        quota_enforced=True,
        schedule_enforced="full",
        nt6_open=True,
    )


def test_f4_7_degraded_safe_after_7_days() -> None:
    """After 8 days offline: content filtering stays, quota goes soft, night lock stays, NT6 stays open."""
    strategy = DegradedSafe()
    now = datetime(2026, 11, 29, 14, 0, tzinfo=UTC7)

    rules = strategy.effective(offline_age=timedelta(days=8), local_now=now)

    assert rules.mode == "degraded_safe"
    assert rules.content_filtering is True
    assert rules.quota_enforced is False
    assert rules.schedule_enforced == "night_only"
    assert rules.nt6_open is True


def test_f4_7_night_lock_still_applies() -> None:
    """Check the schedule that degraded mode tells the agent to enforce."""
    early_morning = datetime(2026, 12, 8, 3, tzinfo=UTC7)
    rules = DegradedSafe().effective(offline_age=timedelta(days=8), local_now=early_morning)

    assert rules.schedule_enforced == "night_only"
    schedule = night_schedule()
    for hour, locked in ((21, False), (22, True), (23, True), (3, True), (6, False), (14, False)):
        probe = early_morning.replace(hour=hour)
        assert is_night(probe) is locked
        assert schedule.is_open_at(probe) is (not locked)


def test_f4_7_strategy_switch_by_config() -> None:
    """Strategies can be selected by name from configuration, and custom ones can be registered."""
    now = datetime(2026, 11, 29, 14, 0, tzinfo=UTC7)
    eight_days = timedelta(days=8)

    degraded = get_strategy("degraded_safe")
    assert isinstance(degraded, DegradedSafe)
    assert degraded.effective(offline_age=eight_days, local_now=now) == EffectiveRules(
        mode="degraded_safe",
        content_filtering=True,
        quota_enforced=False,
        schedule_enforced="night_only",
        nt6_open=True,
    )

    fail_open = get_strategy("fail_open")
    assert isinstance(fail_open, FailOpen)
    assert fail_open.effective(offline_age=eight_days, local_now=now) == EffectiveRules(
        mode="normal",
        content_filtering=False,
        quota_enforced=False,
        schedule_enforced="none",
        nt6_open=True,
    )

    fail_closed = get_strategy("fail_closed")
    assert isinstance(fail_closed, FailClosed)
    assert fail_closed.effective(offline_age=eight_days, local_now=now) == EffectiveRules(
        mode="degraded_safe",
        content_filtering=True,
        quota_enforced=True,
        schedule_enforced="full",
        nt6_open=True,
    )

    class _CustomStrategy(OfflinePolicyStrategy):
        name = "custom_test_strategy"

        def effective(self, *, offline_age: timedelta, local_now: datetime) -> EffectiveRules:
            return EffectiveRules("degraded_safe", True, False, "none", True)

    register_strategy("custom_test_strategy", _CustomStrategy)
    custom = get_strategy("custom_test_strategy")
    assert isinstance(custom, _CustomStrategy)
    assert custom.effective(offline_age=eight_days, local_now=now).schedule_enforced == "none"


def test_f4_7_unknown_strategy_name() -> None:
    """Requesting an unknown strategy name raises ValueError."""
    for bad_name in ("unknown", "", "DEGRADED_SAFE", "none"):
        with pytest.raises(ValueError, match="strategy"):
            get_strategy(bad_name)


@pytest.mark.parametrize(
    ("strategy_name", "days_offline"),
    [
        ("degraded_safe", 0),
        ("degraded_safe", 6),
        ("degraded_safe", 7),
        ("degraded_safe", 8),
        ("degraded_safe", 30),
        ("fail_open", 0),
        ("fail_open", 7),
        ("fail_open", 8),
        ("fail_closed", 0),
        ("fail_closed", 7),
        ("fail_closed", 8),
    ],
)
def test_f4_7_nt6_always_open_every_strategy(strategy_name: str, days_offline: int) -> None:
    """Safety principle NT6: emergency and school exemption allowlist is ALWAYS open in every strategy."""
    strategy = get_strategy(strategy_name)
    now = datetime(2026, 11, 29, 23, 0, tzinfo=UTC7)
    rules = strategy.effective(offline_age=timedelta(days=days_offline), local_now=now)
    assert rules.nt6_open is True


@pytest.fixture
def weeklong_policy() -> Policy:
    """Give the policy a full week of validity, as in a signed release."""
    default = safe_default_policy(child_id="child-1", now=ISSUED_AT)
    return replace(default, policy_id="policy-42", version=42, expires_at=ISSUED_AT + timedelta(days=7))


@pytest.mark.parametrize(
    ("since_issue", "mode"),
    [
        (timedelta(days=-1), "normal"),
        (timedelta(days=6), "normal"),
        (timedelta(days=7), "normal"),
        (timedelta(days=7, microseconds=1), "degraded_safe"),
        (timedelta(days=8), "degraded_safe"),
    ],
)
def test_f4_7_offline_age_standalone(weeklong_policy: Policy, since_issue: timedelta, mode: str) -> None:
    """An expired stand-alone policy crosses the strategy threshold immediately."""
    now = weeklong_policy.issued_at + since_issue
    age = offline_age(trusted_now=now, expires_at=weeklong_policy.expires_at, last_contact=now, standalone=True)
    assert DegradedSafe().effective(offline_age=age, local_now=now).mode == mode
    assert age == max(timedelta(0), since_issue)


@pytest.mark.parametrize(
    ("days_since_issue", "days_since_contact", "expected_age", "mode"),
    [
        (7, 8, 0, "normal"),
        (9, 1, 1, "normal"),
        (9, 7, 7, "normal"),
        (9, 8, 8, "degraded_safe"),
        (8, None, 8, "degraded_safe"),
        (9, -1, 0, "normal"),
    ],
)
def test_f4_7_offline_age_connected(
    weeklong_policy: Policy, days_since_issue: int, days_since_contact: int | None, expected_age: int, mode: str
) -> None:
    """Check expiry first so a stale heartbeat cannot shorten a valid policy."""
    now = weeklong_policy.issued_at + timedelta(days=days_since_issue)
    contact = None if days_since_contact is None else now - timedelta(days=days_since_contact)
    age = offline_age(trusted_now=now, expires_at=weeklong_policy.expires_at, last_contact=contact, standalone=False)
    assert DegradedSafe().effective(offline_age=age, local_now=now).mode == mode
    assert age == timedelta(days=expected_age)


def test_f4_7_naive_datetime_rejected() -> None:
    """All datetime functions in offline.py reject timezone-naive datetimes with ValueError."""
    aware = datetime(2026, 11, 29, 12, 0, tzinfo=UTC)
    naive = datetime(2026, 11, 29, 12, 0)

    with pytest.raises(ValueError, match="timezone-aware"):
        is_night(naive)

    for strategy_name in ("degraded_safe", "fail_open", "fail_closed"):
        with pytest.raises(ValueError, match="timezone-aware"):
            get_strategy(strategy_name).effective(offline_age=timedelta(days=1), local_now=naive)

    with pytest.raises(ValueError, match="timezone-aware"):
        offline_age(trusted_now=naive, expires_at=aware, last_contact=aware, standalone=False)

    with pytest.raises(ValueError, match="timezone-aware"):
        offline_age(trusted_now=aware, expires_at=naive, last_contact=aware, standalone=False)

    with pytest.raises(ValueError, match="timezone-aware"):
        offline_age(trusted_now=aware, expires_at=aware, last_contact=naive, standalone=False)
