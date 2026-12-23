"""Test query-active minutes and bucket boundaries. Owner: SV-Client · Task: T-103."""

from datetime import UTC, datetime, timedelta

from ogk_core.domain.query_tally import QueryTally
from ogk_core.domain.registrable import PublicSuffixes, registrable_domain
from ogk_core.domain.usage_buckets import BucketContext, ClosedBucket

_START = datetime(2026, 12, 1, 9, tzinfo=UTC)
_CONTEXT = BucketContext("child", "policy", "UTC")
_SITE = "news.example"


def test_f3_1_domain_query_minutes_times_sixty() -> None:
    tally = QueryTally()
    suffixes = PublicSuffixes.parse("example")
    for minute in (0, 1, 4, 6, 8, 12, 20):
        for host in ("www.news.example", "img.news.example"):
            site = registrable_domain(host, suffixes)
            assert site == _SITE
            assert tally.observe(_CONTEXT, site, _START + timedelta(minutes=minute)) == []
    assert tally.observe(_CONTEXT, _SITE, _START + timedelta(hours=1)) == [ClosedBucket(_CONTEXT, _SITE, _START, 420)]


def test_f3_1_domain_query_never_crosses_local_midnight() -> None:
    tally = QueryTally()
    context = BucketContext("child", "policy", "Asia/Kathmandu")
    midnight = _START.replace(hour=18, minute=15)
    assert tally.observe(context, _SITE, midnight - timedelta(seconds=1)) == []
    assert tally.observe(context, _SITE, midnight) == [ClosedBucket(context, _SITE, midnight.replace(minute=0), 60)]
    assert tally.close_due(midnight.replace(minute=0) + timedelta(hours=1)) == [
        ClosedBucket(context, _SITE, midnight, 60)
    ]


def test_f3_1_domain_query_restart_does_not_double_count_a_minute() -> None:
    tally = QueryTally()
    tally.observe(_CONTEXT, _SITE, _START)
    tally.observe(_CONTEXT, _SITE, _START + timedelta(minutes=1))
    assert tally.flush_all() == [ClosedBucket(_CONTEXT, _SITE, _START, 60)]
    restarted = QueryTally()
    restarted.observe(_CONTEXT, _SITE, _START + timedelta(minutes=1, seconds=30))
    assert restarted.close_due(_START + timedelta(hours=1)) == [ClosedBucket(_CONTEXT, _SITE, _START, 60)]


def test_f3_1_domain_query_cardinality_cap() -> None:
    tally = QueryTally()
    for index in range(202):
        tally.observe(_CONTEXT, f"site{index}.example", _START)
    tally.observe(_CONTEXT, "site0.example", _START + timedelta(minutes=1))
    rows = tally.close_due(_START + timedelta(hours=1))
    assert {row.subject for row in rows} == {f"site{index}.example" for index in range(200)}
    assert next(row for row in rows if row.subject == "site0.example").seconds == 120
    assert tally.dropped_sites == 2


def test_query_tally_discards_only_the_requested_child() -> None:
    tally = QueryTally()
    other = BucketContext("other", "policy", "UTC")
    tally.observe(_CONTEXT, _SITE, _START)
    tally.discard(other.child_id)
    assert tally.close_due(_START + timedelta(hours=1)) == [ClosedBucket(_CONTEXT, _SITE, _START, 60)]
    tally.observe(other, _SITE, _START + timedelta(hours=1))
    tally.discard(other.child_id)
    assert tally.close_due(_START + timedelta(hours=2)) == []


def test_query_tally_context_change_drops_the_unfinished_minute() -> None:
    tally = QueryTally()
    other = BucketContext("other", "policy", "UTC")
    tally.observe(_CONTEXT, _SITE, _START)
    assert tally.observe(other, _SITE, _START) == []
    assert tally.close_due(_START + timedelta(hours=1)) == [ClosedBucket(other, _SITE, _START, 60)]


def test_query_tally_context_change_closes_completed_minutes_immediately() -> None:
    tally = QueryTally()
    other = BucketContext("child", "new-policy", "UTC")
    tally.observe(_CONTEXT, _SITE, _START)
    now = _START + timedelta(minutes=1)
    tally.observe(_CONTEXT, _SITE, now)
    assert tally.observe(other, _SITE, now) == [ClosedBucket(_CONTEXT, _SITE, _START, 60)]
    assert tally.close_due(_START + timedelta(hours=1)) == [ClosedBucket(other, _SITE, _START, 60)]


def test_query_tally_drops_open_state_when_the_clock_steps_back() -> None:
    tally = QueryTally()
    tally.observe(_CONTEXT, "later.example", _START + timedelta(minutes=3))
    tally.observe(_CONTEXT, _SITE, _START)
    assert tally.close_due(_START + timedelta(hours=1)) == [ClosedBucket(_CONTEXT, _SITE, _START, 60)]


def test_query_tally_flush_uses_the_current_trusted_minute() -> None:
    tally = QueryTally()
    tally.observe(_CONTEXT, _SITE, _START)
    assert tally.flush_all(_START) == []
    tally.observe(_CONTEXT, _SITE, _START)
    assert tally.flush_all(_START + timedelta(minutes=1)) == [ClosedBucket(_CONTEXT, _SITE, _START, 60)]
