"""Observe which bus messages become durable usage events.

Owner: SV-Client · Task: T-014
"""

from __future__ import annotations

import asyncio
import re
import sqlite3
from collections.abc import AsyncIterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import NAMESPACE_URL, UUID, uuid5

import pytest
from dnslib import DNSRecord
from ogk_agent.modules.base import AgentContext, HealthReport
from ogk_agent.modules.dns_guard.pipeline import Ctx, DohHostFilter, PolicyFilter, Verdict
from ogk_agent.modules.event_recorder import EventRecorder, make_dns_block_publisher
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.service.bus_messages import (
    AppBlocked,
    ChildRequested,
    CommandReceived,
    DomainBlocked,
    LockRequested,
    PolicyActivated,
    QuotaWarning,
    UnlockGranted,
)
from ogk_agent.service.event_bus import EventBus
from ogk_agent.store.outbox import Outbox
from ogk_core.domain.clock import TrustedTime
from ogk_core.domain.domain_matcher import SuffixTrie
from ogk_core.domain.policy import AppRule, DomainRule, safe_default_policy
from ogk_core.domain.policy import Verdict as RuleVerdict
from ogk_core.domain.usage_buckets import BucketContext, ClosedBucket
from structlog.testing import capture_logs

DEVICE, CHILD = UUID(int=1), UUID(int=2)
APP = AppBlocked("Game.exe", "games", "app_blocked", "Parent")
DOMAIN = DomainBlocked("games.test", "games", "domain_blocked", "Parent")
LOCK = LockRequested("schedule_closed", "Parent")
START = datetime(2026, 12, 2, 9, tzinfo=UTC)


class Runtime:
    """Keep the real bus and database together with a clock that tests control."""

    def __init__(self, path: Path) -> None:
        self.clock = FakeClock(START)
        self.ctx = AgentContext(self.clock, TrustedTime(self.clock), path)
        self.bus = EventBus()
        self.outbox = Outbox(path / "outbox.db")
        self.recorder = EventRecorder(self.bus, self.ctx, self.outbox, device_id=str(DEVICE), child_id=CHILD)

    async def activate(
        self,
        policy_id: str = "local-policy",
        *,
        rules: tuple[DomainRule, ...] = (),
        app_rules: tuple[AppRule, ...] = (),
    ) -> None:
        policy = safe_default_policy(child_id=str(CHILD), now=self.clock.wall())
        await self.bus.publish(
            PolicyActivated(replace(policy, policy_id=policy_id, domain_rules=rules, app_rules=app_rules))
        )


@pytest.fixture
async def runtime(tmp_path: Path) -> AsyncIterator[Runtime]:
    run = Runtime(tmp_path)
    yield run
    await run.recorder.stop()
    run.outbox.close()


async def test_f4_6_recorder_writes_wire_types_and_trusted_time(runtime: Runtime) -> None:
    await runtime.recorder.start()
    await runtime.bus.publish(APP)
    assert runtime.outbox.count() == 0
    await runtime.activate()
    trusted = START + timedelta(minutes=30)
    assert runtime.ctx.trusted_time.sync(trusted)
    runtime.clock.w += timedelta(hours=2)
    for message in (APP, DOMAIN, QuotaWarning(5), LOCK, UnlockGranted("command"), ChildRequested("more_time", "", 5)):
        await runtime.bus.publish(message)
    events = runtime.outbox.batch()
    assert [(row.type, row.subject) for row in events] == [
        ("blocked_app", "Game.exe"),
        ("blocked_domain", "games.test"),
        ("quota_warning", "quota"),
        ("locked", "schedule_closed"),
        ("override_granted", "override"),
        ("unlock_request", "more_time"),
    ]
    for row in events:
        assert row.device_id == DEVICE and row.child_id == CHILD
        assert row.eid.version == 7 and row.ts == trusted
        assert row.policy_id == uuid5(NAMESPACE_URL, "ogk:policy:local-policy")
        assert set(row.model_dump()) == {
            "eid",
            "ts",
            "device_id",
            "child_id",
            "type",
            "subject",
            "duration_sec",
            "policy_id",
        }
    await runtime.activate(str(UUID(int=50)))
    await runtime.bus.publish(QuotaWarning(1))
    assert runtime.outbox.batch()[-1].policy_id == UUID(int=50)


async def test_f3_1_new_day_lock_lift_is_not_recorded_as_override(runtime: Runtime) -> None:
    """Midnight lifting a parent lock is not an override: no parent granted anything (NT5)."""
    await runtime.recorder.start()
    await runtime.activate()
    await runtime.bus.publish(LOCK)
    await runtime.bus.publish(UnlockGranted("new_day", source="new_day"))
    assert [row.type for row in runtime.outbox.batch()] == ["locked"]


async def test_f3_1_command_unlock_still_records_override_granted(runtime: Runtime) -> None:
    await runtime.recorder.start()
    await runtime.activate()
    await runtime.bus.publish(UnlockGranted("cmd-1", source="command"))
    await runtime.bus.publish(UnlockGranted("cmd-2"))  # the default source is a parent command
    assert [row.type for row in runtime.outbox.batch()] == ["override_granted", "override_granted"]


async def test_nt2_event_recorder_sanitises_subject(runtime: Runtime) -> None:
    await runtime.recorder.start()
    await runtime.activate(rules=(DomainRule("games", "games", RuleVerdict.BLOCK, "Parent", "games.test"),))
    inputs = (
        replace(APP, exe_name=r"C:\Users\Child\secret.exe"),
        replace(APP, exe_name="Café Game!!.exe"),
        replace(APP, exe_name="Private Document - Window Title"),
        replace(APP, exe_name="a" * 270 + ".exe"),
        replace(DOMAIN, domain="GAMES.TEsT."),
        replace(DOMAIN, domain="https://another.test/private"),
        ChildRequested("wrong_block", "private window title", 0),
        ChildRequested("wrong_block", "private.Games.Test.", 0),
        ChildRequested("more_time", "Private Document", 5),
    )
    for message in inputs:
        runtime.clock.advance(60)
        await runtime.bus.publish(message)
    subjects = [row.subject for row in runtime.outbox.batch()]
    assert subjects == [
        "unknown",
        "Caf Game.exe",
        "unknown",
        "a" * 249 + ".exe",
        "games.test",
        "unknown",
        "wrong_block",
        "games.test",
        "more_time",
    ]
    assert all(re.fullmatch(r"[A-Za-z0-9._\- ]{1,253}", subject) for subject in subjects)


async def test_f4_6_recorder_throttles_blocks_on_monotonic_time(runtime: Runtime) -> None:
    await runtime.recorder.start()
    await runtime.activate()
    for offset in (0, 2, 57, 1):
        runtime.clock.advance(offset)
        runtime.clock.w += timedelta(hours=4)
        await runtime.bus.publish(APP if offset == 0 else replace(APP, exe_name="GAME.exe"))
        await runtime.bus.publish(DOMAIN)
    assert [row.type for row in runtime.outbox.batch()] == ["blocked_app", "blocked_domain"] * 2


async def test_f4_6_recorder_records_one_lock_per_episode(runtime: Runtime) -> None:
    await runtime.recorder.start()
    await runtime.activate()
    for _ in range(40):
        await runtime.bus.publish(LOCK)
        runtime.clock.advance(2)
    assert runtime.outbox.count() == 1
    await runtime.bus.publish(UnlockGranted("command"))
    await runtime.bus.publish(LOCK)
    runtime.clock.advance(6)
    await runtime.bus.publish(LOCK)
    assert [row.type for row in runtime.outbox.batch()] == ["locked", "override_granted", "locked", "locked"]


async def test_f4_6_recorder_ignores_stopped_messages(runtime: Runtime) -> None:
    await runtime.recorder.start()
    await runtime.activate()
    await runtime.bus.publish(QuotaWarning(5))
    assert runtime.outbox.count() == 1
    await runtime.recorder.stop()
    await runtime.bus.publish(QuotaWarning(1))
    assert runtime.outbox.count() == 1
    await runtime.recorder.start()
    await runtime.recorder.start()
    await runtime.bus.publish(QuotaWarning(1))
    assert runtime.outbox.count() == 2


async def test_f4_6_recorder_stores_a_policy_received_while_stopped(runtime: Runtime) -> None:
    # Policy activation before start must still be stored for when recording begins.
    await runtime.activate()
    await runtime.recorder.start()
    await runtime.bus.publish(QuotaWarning(5))
    assert runtime.outbox.count() == 1


async def test_f3_4_recorder_leaves_purge_to_the_purge_command(runtime: Runtime) -> None:
    """One deleter only: a second one on the bus would hide whether the data is really gone."""
    await runtime.recorder.start()
    await runtime.activate()
    await runtime.bus.publish(QuotaWarning(5))
    await runtime.bus.publish(CommandReceived("purge", "purge", {}))
    assert runtime.outbox.count() == 1


async def test_f4_6_recorder_suppresses_only_same_parent_lock_reason_and_setter(runtime: Runtime) -> None:
    await runtime.recorder.start()
    await runtime.activate()
    await runtime.bus.publish(LockRequested("parent_lock", "Parent"))
    runtime.clock.advance(60)
    # Same parent lock reason and setter stay suppressed until unlock.
    await runtime.bus.publish(LockRequested("parent_lock", "Parent"))
    # A different setter or a different lock reason must still be recorded.
    await runtime.bus.publish(LockRequested("parent_lock", "OtherParent"))
    await runtime.bus.publish(LockRequested("schedule_closed", "Parent"))
    assert [(row.type, row.subject) for row in runtime.outbox.batch()] == [
        ("locked", "parent_lock"),
        ("locked", "parent_lock"),
        ("locked", "schedule_closed"),
    ]


async def test_nt2_wrong_block_exe_requires_matching_app_rule(runtime: Runtime) -> None:
    await runtime.recorder.start()
    app_rule = AppRule("app:game.exe", "games", RuleVerdict.BLOCK, "Parent", None, "Game.exe")
    await runtime.activate(app_rules=(app_rule,))
    inputs = (
        ChildRequested("wrong_block", "game.exe", 0),
        ChildRequested("wrong_block", "private note.exe", 0),
        ChildRequested("wrong_block", r"C:\Games\Game.exe", 0),
    )
    for message in inputs:
        runtime.clock.advance(60)
        await runtime.bus.publish(message)
    assert [row.subject for row in runtime.outbox.batch()] == [
        "Game.exe",
        "wrong_block",
        "wrong_block",
    ]


async def test_f4_6_recorder_throttles_child_requests_on_monotonic_time(runtime: Runtime) -> None:
    await runtime.recorder.start()
    app_rule = AppRule("app:game.exe", "games", RuleVerdict.BLOCK, "Parent", None, "Game.exe")
    await runtime.activate(app_rules=(app_rule,))
    for offset in (0, 2, 57, 1):
        runtime.clock.advance(offset)
        runtime.clock.w += timedelta(hours=4)
        await runtime.bus.publish(ChildRequested("more_time", "", 5))
        await runtime.bus.publish(ChildRequested("wrong_block", "game.exe" if offset == 0 else "GAME.EXE", 0))
    assert [(row.type, row.subject) for row in runtime.outbox.batch()] == [
        ("unlock_request", "more_time"),
        ("unlock_request", "Game.exe"),
        ("unlock_request", "more_time"),
        ("unlock_request", "Game.exe"),
    ]


async def test_nt3_event_recorder_unchanged(runtime: Runtime) -> None:
    # The request now also carries a coded reason and the session. The usage event must not change:
    # same type, same subject rule, same 60 s throttle, same seven fields.
    await runtime.recorder.start()
    app_rule = AppRule("app:game.exe", "games", RuleVerdict.BLOCK, "Parent", None, "Game.exe")
    await runtime.activate(app_rules=(app_rule,))
    await runtime.bus.publish(ChildRequested("more_time", "", 15, "homework", 3))
    await runtime.bus.publish(ChildRequested("more_time", "", 15, "other", 3))  # inside 60 s: throttled
    await runtime.bus.publish(ChildRequested("wrong_block", "game.exe", 0, None, 3))
    rows = runtime.outbox.batch()
    assert [(row.type, row.subject) for row in rows] == [
        ("unlock_request", "more_time"),
        ("unlock_request", "Game.exe"),
    ]
    assert "reason" not in rows[0].model_dump() and "session_id" not in rows[0].model_dump()


@pytest.mark.parametrize(("device", "child"), [(None, CHILD), (DEVICE, None)])
async def test_nt2_recorder_requires_both_ids(runtime: Runtime, device: UUID | None, child: UUID | None) -> None:
    bus = EventBus()
    recorder = EventRecorder(bus, runtime.ctx, runtime.outbox, device_id=device, child_id=child)
    await recorder.start()
    await bus.publish(PolicyActivated(safe_default_policy(child_id=str(CHILD), now=START)))
    await bus.publish(APP)
    assert runtime.outbox.count() == 0
    await recorder.stop()


async def test_f4_2_dns_block_callback_schedules_only_matched_suffix(runtime: Runtime) -> None:
    events: asyncio.Queue[DomainBlocked] = asyncio.Queue()

    async def receive(event: DomainBlocked) -> None:
        events.put_nowait(event)

    runtime.bus.subscribe(DomainBlocked, receive)
    callback = make_dns_block_publisher(runtime.bus)
    callback("private.games.test.", Verdict())
    callback("private.games.test.", Verdict(True, "domain_blocked", "Parent"))
    assert events.empty()
    rules = SuffixTrie()
    rules.add("games.test", {"verdict": "block", "category": "games", "set_by": "Parent"})
    rules.add("specific.games.test", {"verdict": "block", "category": "video", "set_by": "Parent"})

    async def upstream(ctx: Ctx) -> DNSRecord:
        pytest.fail(f"unexpected upstream call for {ctx.qtype}")

    await runtime.recorder.start()
    await runtime.activate()
    query = DNSRecord.question("private.specific.games.test.")
    await PolicyFilter(rules, callback).handle(Ctx(query, str(query.q.qname), "A", Verdict()), upstream)
    assert events.empty()
    assert await asyncio.wait_for(events.get(), 1) == DomainBlocked("specific.games.test", "video", "video", "Parent")
    query = DNSRecord.question("private.doh.test.")
    await DohHostFilter(["doh.test"], callback).handle(Ctx(query, str(query.q.qname), "A", Verdict()), upstream)
    doh_block = DomainBlocked("doh.test", "uncategorized", "domain_blocked", "OGK")
    assert await asyncio.wait_for(events.get(), 1) == doh_block
    assert [row.subject for row in runtime.outbox.batch()] == ["specific.games.test", "doh.test"]


async def test_f4_6_recorder_reports_recovered_outbox(tmp_path: Path) -> None:
    (tmp_path / "outbox.db").write_bytes(b"damaged")
    run = Runtime(tmp_path)
    try:
        assert await run.recorder.health() == HealthReport(ok=True, code="outbox_corrupt_recovered")
    finally:
        run.outbox.close()


# --- T-103: app_stop rows from closed usage buckets -------------------------------------------------------------


def _closed(
    subject: str = "minecraft.exe",
    seconds: int = 2400,
    *,
    child: str | None = None,
    policy: str | None = None,
    start: datetime = START,
) -> ClosedBucket:
    context = BucketContext(child or str(CHILD), policy or str(UUID(int=50)), "Asia/Ho_Chi_Minh")
    return ClosedBucket(context, subject, start, seconds)


async def test_f3_1_app_stop_recorded_with_bucket_start_and_frozen_ids(runtime: Runtime) -> None:
    await runtime.recorder.start()
    runtime.recorder.record_usage([_closed(), _closed("chrome.exe", 900, policy="local-policy")])
    first, second = runtime.outbox.batch()
    assert (first.type, first.subject, first.duration_sec, first.ts) == ("app_stop", "minecraft.exe", 2400, START)
    assert first.device_id == DEVICE and first.child_id == CHILD and first.policy_id == UUID(int=50)
    assert second.policy_id == uuid5(NAMESPACE_URL, "ogk:policy:local-policy")  # same mapping as PolicyActivated
    assert first.eid.version == 7 and first.eid != second.eid


async def test_nt2_app_stop_subject_is_sanitised_again_by_the_recorder(runtime: Runtime) -> None:
    await runtime.recorder.start()
    runtime.recorder.record_usage(
        [_closed(r"c:\users\child\secret.exe"), _closed("Private Document - Window Title"), _closed("Café!!.exe")]
    )
    runtime.recorder.record_usage([_closed("unknown"), _closed("other"), _closed("Chrome.EXE")])
    assert [row.subject for row in runtime.outbox.batch()] == [
        "unknown",
        "unknown",
        "caf.exe",
        "unknown",
        "other",
        "chrome.exe",
    ]


async def test_f3_1_no_bound_child_writes_nothing(runtime: Runtime) -> None:
    await runtime.recorder.start()
    runtime.recorder.record_usage([_closed(child="not-a-uuid")])
    assert runtime.outbox.count() == 0


async def test_f1_3_usage_write_failure_is_logged_by_code_and_swallowed(
    runtime: Runtime, monkeypatch: pytest.MonkeyPatch
) -> None:
    await runtime.recorder.start()

    def broken(_events: object) -> None:
        raise sqlite3.OperationalError("disk full: secret-subject")

    monkeypatch.setattr(runtime.outbox, "add_many", broken)
    with capture_logs() as logs:
        runtime.recorder.record_usage([_closed("secret-subject.exe")])  # must not raise
    assert [entry["event"] for entry in logs] == ["outbox_write_failed"]
    assert "secret-subject" not in repr(logs)


async def test_f3_1_usage_rows_are_one_transaction(runtime: Runtime, monkeypatch: pytest.MonkeyPatch) -> None:
    await runtime.recorder.start()
    calls: list[int] = []
    original = runtime.outbox.add_many
    monkeypatch.setattr(runtime.outbox, "add_many", lambda events: (calls.append(len(list(events))), original(events)))
    runtime.recorder.record_usage([_closed(f"p{i}.exe", 10 + i) for i in range(30)])
    assert calls == [30] and runtime.outbox.count() == 30
