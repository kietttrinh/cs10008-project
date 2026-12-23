"""Check which server notices can appear in the child's change history."""

from datetime import UTC, datetime, timedelta, timezone

import pytest
from ogk_core.domain import child_notices
from ogk_core.protocol import ipc
from ogk_core.protocol.messages import ChildNotice

NOW = datetime(2026, 12, 23, 8, tzinfo=UTC)
CLOCK_TAMPER = "device.clock_tamper_detected"
QUOTA_EXCEEDED = "device.event_quota_exceeded"
PROFILE_UNBOUND = "device.profile_unbound"


def _item(ts: datetime, action_code: str) -> ipc.AuditItemView:
    return ipc.AuditItemView(ts=ts, actor_display="", action_code=action_code)


def test_nt5_notice_allowlist_drops_every_other_code() -> None:
    codes = (CLOCK_TAMPER, "policy.quota_updated", QUOTA_EXCEEDED, "command.issued", "x.y", PROFILE_UNBOUND, "")
    # Bypass wire validation so the rules also see an empty code.
    entries = (ChildNotice.model_construct(ts=NOW, action_code=code) for code in codes)

    notices, dropped = child_notices.clean(entries, now=NOW)

    assert tuple(notice.action_code for notice in notices) == (CLOCK_TAMPER, QUOTA_EXCEEDED, PROFILE_UNBOUND)
    assert dropped == 4


def test_nt5_notice_forwarded_with_empty_params() -> None:
    entry = ChildNotice.model_validate(
        {
            "ts": NOW,
            "action_code": PROFILE_UNBOUND,
            "params": {"device": "PC"},
            "target": "child",
            "actor_display": "Parent",
        }
    )

    notices, _ = child_notices.clean([entry], now=NOW)

    assert child_notices.to_items(notices) == (
        ipc.AuditItemView(ts=NOW, action_code=PROFILE_UNBOUND, actor_display="", target="", params={}),
    )


def test_nt5_future_notice_dropped() -> None:
    cutoff = (NOW + timedelta(hours=24)).astimezone(timezone(timedelta(hours=7)))
    entries = [
        ChildNotice(ts=cutoff + timedelta(seconds=1), action_code=CLOCK_TAMPER),
        ChildNotice(ts=cutoff, action_code=PROFILE_UNBOUND),
    ]

    notices, dropped = child_notices.clean(entries, now=NOW)

    assert notices == (child_notices.Notice(ts=cutoff, action_code=PROFILE_UNBOUND),)
    assert dropped == 1


def test_nt5_notice_clean_keeps_at_most_50() -> None:
    entries = [ChildNotice(ts=NOW - timedelta(minutes=i), action_code=QUOTA_EXCEEDED) for i in range(60)]

    notices, dropped = child_notices.clean(entries, now=NOW)

    assert tuple(notice.ts for notice in notices) == tuple(entry.ts for entry in entries[:50])
    assert dropped == 10


def test_nt5_changes_merges_local_and_server_newest_first() -> None:
    east = timezone(timedelta(hours=7))
    west = timezone(timedelta(hours=-5))
    local_same = _item(NOW.astimezone(east), "policy.quota_updated")
    local_oldest = _item((NOW - timedelta(minutes=1)).astimezone(east), "policy.first_applied")
    server_newest = _item((NOW + timedelta(minutes=1)).astimezone(west), PROFILE_UNBOUND)
    server_same = _item(NOW.astimezone(west), CLOCK_TAMPER)

    assert child_notices.merge([local_same, local_oldest], [server_newest, server_same]) == (
        server_newest,
        local_same,
        server_same,
        local_oldest,
    )


def test_nt5_changes_tie_break_is_deterministic() -> None:
    local = [_item(NOW, "policy.schedule_updated"), _item(NOW, "policy.quota_updated")]
    server = [_item(NOW, PROFILE_UNBOUND), _item(NOW, CLOCK_TAMPER)]

    assert child_notices.merge(local, server) == child_notices.merge(local, server) == (*local, *server)


def test_nt5_changes_merge_is_capped() -> None:
    items = [_item(NOW - timedelta(minutes=i), "policy.quota_updated") for i in range(150)]
    local, server = items[::2], items[1::2]

    assert child_notices.merge(local, server) == tuple(items[:100])
    assert child_notices.merge(local, server, limit=1) == (items[0],)
    assert child_notices.merge(local, server, limit=0) == ()


def _notice_at(ts: datetime) -> ChildNotice:
    return ChildNotice.model_construct(ts=ts, action_code=PROFILE_UNBOUND)


def test_nt5_notice_too_old_or_overflowing_ts_dropped_and_merge_survives() -> None:
    # A lying server must not crash the reply: 0001-01-01 at +07:00 cannot even be converted to UTC.
    hostile = (
        _notice_at(datetime(1, 1, 1, tzinfo=timezone(timedelta(hours=7)))),
        _notice_at(datetime(1, 1, 1, tzinfo=UTC)),
        _notice_at(child_notices.OLDEST_NOTICE - timedelta(seconds=1)),
        _notice_at(datetime(9999, 12, 31, 23, 59, 59, tzinfo=timezone(timedelta(hours=-5)))),
    )

    notices, dropped = child_notices.clean(hostile, now=NOW)

    assert notices == ()
    assert dropped == 4
    assert child_notices.merge([], child_notices.to_items(notices)) == ()


def test_nt5_notice_at_the_oldest_allowed_instant_is_kept() -> None:
    notices, dropped = child_notices.clean((_notice_at(child_notices.OLDEST_NOTICE),), now=NOW)

    assert len(notices) == 1
    assert dropped == 0


def test_nt5_notice_clean_rejects_a_naive_now() -> None:
    # A naive "now" would be read as the PC's local time, which a child can change.
    with pytest.raises(ValueError, match="offset"):
        child_notices.clean((), now=datetime(2026, 12, 23, 8))
