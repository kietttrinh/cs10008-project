"""Unit tests for offline policy strategies and offline age calculation (F4.7, PDD §7).

Owner: SV-Client · Task: T-055
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest
from ogk_core.domain.offline import (
    NIGHT_END,
    NIGHT_START,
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
from ogk_core.domain.schedule import Schedule

UTC = UTC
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


def test_f4_7_exactly_seven_days_still_normal() -> None:
    """At the exact 7-day boundary (offline_age == OFFLINE_LIMIT), the policy is still normal."""
    assert OFFLINE_LIMIT == timedelta(days=7)
    now = datetime(2026, 11, 29, 14, 0, tzinfo=UTC7)

    for cls in (DegradedSafe, FailOpen, FailClosed):
        rules = cls().effective(offline_age=OFFLINE_LIMIT, local_now=now)
        assert rules == EffectiveRules(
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
    """Night window is [22:00, 06:00) across midnight, matching Schedule.night_lock()."""
    assert (NIGHT_START.hour, NIGHT_START.minute) == (22, 0)
    assert (NIGHT_END.hour, NIGHT_END.minute) == (6, 0)

    def dt(hour: int, minute: int) -> datetime:
        return datetime(2026, 11, 29, hour, minute, tzinfo=UTC7)

    assert is_night(dt(21, 59)) is False
    assert is_night(dt(22, 0)) is True
    assert is_night(dt(23, 30)) is True
    assert is_night(dt(0, 0)) is True
    assert is_night(dt(5, 59)) is True
    assert is_night(dt(6, 0)) is False

    sched = night_schedule()
    assert sched == Schedule.night_lock()
    for probe, expected_night in (
        (dt(21, 59), False),
        (dt(22, 0), True),
        (dt(23, 30), True),
        (dt(0, 0), True),
        (dt(5, 59), True),
        (dt(6, 0), False),
    ):
        assert sched.is_open_at(probe) is (not expected_night)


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


def test_f4_7_offline_age_standalone() -> None:
    """Stand-alone mode measures offline age purely from max(0, trusted_now - expires_at)."""
    expires = datetime(2026, 11, 10, 9, 0, tzinfo=UTC)

    # Before expiry -> 0
    before = datetime(2026, 11, 8, 9, 0, tzinfo=UTC)
    assert offline_age(trusted_now=before, expires_at=expires, last_contact=None, standalone=True) == timedelta(0)

    # After expiry -> exact difference, even if a last_contact were passed
    after = datetime(2026, 11, 18, 9, 0, tzinfo=UTC)
    recent_contact = datetime(2026, 11, 18, 8, 59, tzinfo=UTC)
    assert offline_age(
        trusted_now=after,
        expires_at=expires,
        last_contact=recent_contact,
        standalone=True,
    ) == timedelta(days=8)


def test_f4_7_server_up_but_policy_old_does_not_degrade() -> None:
    """Connected mode: if the server was contacted within 7 days, an old policy expires_at does NOT degrade the PC."""
    expires = datetime(2026, 11, 10, 9, 0, tzinfo=UTC)
    trusted_now = datetime(2026, 11, 20, 9, 0, tzinfo=UTC)  # 10 days past expires_at

    # Heartbeat succeeded 1 minute ago (server is up, just hasn't republished the policy) -> 0
    recent_contact = datetime(2026, 11, 20, 8, 59, tzinfo=UTC)
    assert offline_age(
        trusted_now=trusted_now,
        expires_at=expires,
        last_contact=recent_contact,
        standalone=False,
    ) == timedelta(0)

    # Exactly 7 days since last contact is still within the 7-day limit -> 0
    seven_days_ago = trusted_now - timedelta(days=7)
    assert offline_age(
        trusted_now=trusted_now,
        expires_at=expires,
        last_contact=seven_days_ago,
        standalone=False,
    ) == timedelta(0)

    # More than 7 days since last contact AND past expires_at -> degrades with (trusted_now - expires_at)
    eight_days_ago = trusted_now - timedelta(days=8)
    assert offline_age(
        trusted_now=trusted_now,
        expires_at=expires,
        last_contact=eight_days_ago,
        standalone=False,
    ) == timedelta(days=10)

    # Never contacted server (last_contact is None) and past expires_at -> (trusted_now - expires_at)
    assert offline_age(
        trusted_now=trusted_now,
        expires_at=expires,
        last_contact=None,
        standalone=False,
    ) == timedelta(days=10)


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
