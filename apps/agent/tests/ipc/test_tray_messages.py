"""Check the usage report at the boundary between the meter and the pipe.

Owner: SV-Client · Task: T-090
"""

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from ogk_agent.ipc import tray_messages
from ogk_agent.modules.rule_changes import RuleChangeRecorder
from ogk_agent.service.bus_messages import ChildRequested, PolicyActivated, RequestAnswered
from ogk_agent.store.rule_changes import RuleChangeStore
from ogk_core.domain.policy import AppRule, Verdict, safe_default_policy
from ogk_core.domain.rule_diff import MAX_PER_CODE, RuleChangeCode, RuleChangeView, RuleParam
from ogk_core.domain.schedule import Schedule
from ogk_core.domain.today_usage import MAX_ITEMS, UsageRow
from ogk_core.protocol import ipc

from apps.agent.tests.modules.test_policy_engine import EngineSetup


def test_f3_3_report_fits_frame_worst_case() -> None:
    rows = [UsageRow(str(index).zfill(253), "c" * 32, 86400) for index in range(MAX_ITEMS)]
    report = tray_messages.today_report(rows)
    framed = ipc.frame(report)
    assert len(framed) <= ipc.MAX_FRAME
    assert ipc.parse_from_service(framed[4:]) == report
    assert report.items == [
        ipc.TodayItem(subject=row.subject, category=row.category, seconds=row.seconds) for row in rows
    ]
    assert len(report.items) == 50


def test_f3_3_report_for_empty_ledger_has_no_items() -> None:
    assert tray_messages.today_report([]) == ipc.TodayReport(items=[])


def test_f3_3_report_rejects_invalid_rows() -> None:
    with pytest.raises(ValueError, match="subject"):
        tray_messages.today_report([UsageRow("x" * 254, "", 1)])


def test_f3_3_report_rejects_an_oversize_frame() -> None:
    with pytest.raises(ValueError, match="IPC message too large"):
        tray_messages.today_report([UsageRow("界" * 253, "c" * 32, 1)] * 100)


def test_nt3_reason_and_session_survive_the_bridge() -> None:
    request = ipc.ChildRequest(kind="more_time", minutes=15, reason="homework")
    event = tray_messages.bus_event(request, session_id=7)
    assert event == ChildRequested("more_time", "", 15, reason="homework", session_id=7)


def test_nt3_wrong_block_has_no_reason_and_keeps_its_subject() -> None:
    request = ipc.ChildRequest(kind="wrong_block", subject="games.test")
    event = tray_messages.bus_event(request, session_id=3)
    assert event == ChildRequested("wrong_block", "games.test", 0, reason=None, session_id=3)


def test_nt3_request_update_carries_codes_only_and_stays_inside_the_limits() -> None:
    answer = RequestAnswered("r" * 90, "rejected", "wrong_block", "s" * 300, None, "c" * 90, 4)
    update = tray_messages.request_update(answer)
    assert len(update.request_id) == 64 and len(update.subject) == 253 and len(update.reason_code) == 64
    assert ipc.parse_from_service(ipc.frame(update)[4:]) == update
    pending = tray_messages.request_update(RequestAnswered("id", "pending", "more_time", "", 15))
    assert (pending.status, pending.kind, pending.minutes, pending.subject, pending.reason_code) == (
        "pending",
        "more_time",
        15,
        "",
        "",
    )


_AUDIT_TIME = datetime(2026, 4, 15, 19, 30, tzinfo=UTC)


def _audit_view(
    index: int,
    *,
    code: str = "policy.app_blocked",
    target: str = "game.exe",
    params: dict[str, RuleParam] | None = None,
) -> RuleChangeView:
    return {
        "ts": (_AUDIT_TIME + timedelta(minutes=index)).isoformat(),
        "actor_display": f"Parent {index}",
        "action_code": code,
        "target": target,
        "params": params if params is not None else {},
    }


def test_nt5_changes_reply_is_newest_first_and_bounded() -> None:
    rows = [_audit_view(index) for index in (3, 2, 1)]
    rows[1]["ts"] = rows[0]["ts"]  # A stored tie keeps its position in the reply.
    report, skipped = tray_messages.changes_report(rows)
    assert report.items == [ipc.AuditItemView.model_validate(row) for row in rows]
    assert skipped == 0
    assert len(ipc.frame(report)[4:]) <= ipc.MAX_FRAME


def test_nt5_changes_reply_never_exceeds_100() -> None:
    rows = [_audit_view(index) for index in reversed(range(150))]
    report, skipped = tray_messages.changes_report(rows)
    assert report.items == [ipc.AuditItemView.model_validate(row) for row in rows[:100]]
    assert skipped == 0

    # A rejected row in the latest 100 leaves room for the next valid row.
    rows[0]["ts"] = "invalid"
    report, skipped = tray_messages.changes_report(rows)
    assert report.items == [ipc.AuditItemView.model_validate(row) for row in rows[1:101]]
    assert skipped == 1


def test_nt5_changes_older_valid_row_backfills_behind_many_invalid_rows() -> None:
    """A hand-edited log: 300 newer rows fail validation, one older row is fine. It must still be shown."""
    rows = [_audit_view(index) for index in reversed(range(301))]
    for row in rows[:300]:
        row["ts"] = "2026-04-15T19:30:00"  # naive: rejected by the builder, accepted by the store
    report, skipped = tray_messages.changes_report(rows)
    assert report.items == [ipc.AuditItemView.model_validate(rows[300])]
    assert skipped == 300


def test_nt5_changes_stops_validating_after_100_valid_rows(monkeypatch: pytest.MonkeyPatch) -> None:
    rows = [_audit_view(index % 1000) for index in range(5000)]
    seen: list[int] = []
    real = tray_messages._changes_item

    def counting(view: RuleChangeView) -> ipc.AuditItemView:
        seen.append(1)
        return real(view)

    monkeypatch.setattr(tray_messages, "_changes_item", counting)
    report, skipped = tray_messages.changes_report(rows)
    assert len(report.items) == 100 and skipped == 0
    assert len(seen) == 100  # the other 4900 rows were never examined


def test_nt5_mixed_log_99_valid_1_naive_ts() -> None:
    rows = [_audit_view(index) for index in reversed(range(100))]
    rows[0]["ts"] = "2026-04-15T19:30:00"
    report, skipped = tray_messages.changes_report(rows, total_rejected=2)
    assert report.items == [ipc.AuditItemView.model_validate(row) for row in rows[1:]]
    assert skipped == 3


@pytest.mark.parametrize("bad_index", [0, 2, 4], ids=["newest", "middle", "oldest"])
def test_nt5_mixed_log_skips_invalid_ts_at_any_position(bad_index: int) -> None:
    rows = [_audit_view(index) for index in reversed(range(5))]
    rows[bad_index]["ts"] = "not a date"
    report, skipped = tray_messages.changes_report(rows)
    assert report.items == [ipc.AuditItemView.model_validate(row) for row in rows if row["ts"] != "not a date"]
    assert skipped == 1


@pytest.mark.parametrize("numeric_ts", ["0", "1776281400", "1776281400.0"])
def test_nt5_changes_numeric_ts_string_is_skipped(numeric_ts: str) -> None:
    row = _audit_view(1)
    row["ts"] = numeric_ts
    assert ipc.AuditItemView.model_validate(row).ts.utcoffset() == timedelta()
    report, skipped = tray_messages.changes_report([row])
    assert report.items == []
    assert skipped == 1


@pytest.mark.parametrize(
    ("code", "target", "params", "expected_target", "expected_params"),
    [
        (
            "policy.budget_updated",
            "game.exe",
            {"ip": "192.0.2.1", "category": "parent@example.test", "from_min": "30", "to_min": True, "merged": True},
            "",
            {"merged": True},
        ),
        (
            "policy.quota_updated",
            "irrelevant",
            {"category": "games", "day_type": "weekday", "from_min": None, "to_min": 1440},
            "",
            {"day_type": "weekday", "to_min": 1440},
        ),
        (
            "policy.schedule_updated",
            "",
            {"day": 6, "slots_opened": 48, "slots_closed": 49, "from_version": 0, "to_version": 4, "merged": 1},
            "",
            {"day": 6, "slots_opened": 48, "to_version": 4},
        ),
        (
            "policy.safesearch_updated",
            "",
            {"from_level": "off", "to_level": "strict", "count": -1},
            "",
            {"from_level": "off", "to_level": "strict"},
        ),
        ("policy.domain_blocked", "school.test", {}, "school.test", {}),
        ("policy.domain_blocked", "https://school.test/private", {}, "", {}),
        ("policy.app_unblocked", "folder/game.exe", {}, "", {}),
        ("policy.category_blocked", "parent@example.test", {}, "", {}),
        ("policy.category_unblocked", "web_games2", {}, "web_games2", {}),
        (
            "command.unlock",
            "device",
            {"minutes": 0, "actor_assumed": False},
            "device",
            {"minutes": 0, "actor_assumed": False},
        ),
        (
            "command.add_minutes",
            "",
            {"minutes": 1441, "merged": True, "actor_assumed": True},
            "",
            {"actor_assumed": True},
        ),
        ("command.future", "", {"minutes": 10, "actor_assumed": True}, "", {"actor_assumed": True}),
    ],
)
def test_nt5_changes_params_are_validated_per_code(
    code: str,
    target: str,
    params: dict[str, RuleParam],
    expected_target: str,
    expected_params: dict[str, RuleParam],
) -> None:
    row = _audit_view(1, code=code, target=target, params=params)
    report, skipped = tray_messages.changes_report([row])
    (item,) = report.items
    assert item.target == expected_target
    assert item.params == expected_params
    assert skipped == 0


def test_nt5_changes_keeps_explicit_null_budget() -> None:
    params: dict[str, RuleParam] = {"category": "games", "from_min": 0, "to_min": None}
    row = _audit_view(1, code="policy.budget_updated", target="", params=params)
    report, skipped = tray_messages.changes_report([row])
    assert report.items[0].params == params
    assert skipped == 0


def _changes_size(items: list[ipc.AuditItemView]) -> int:
    return len(ipc.PolicyChanges(items=items).model_dump_json().encode("utf-8"))


def test_nt5_changes_reply_fits_frame_worst_case() -> None:
    rows = [_audit_view(index, target="🙂" * 253) for index in reversed(range(100))]
    for row in rows:
        row["actor_display"] = "🙂" * 64
    report, skipped = tray_messages.changes_report(rows)
    framed = ipc.frame(report)
    assert 0 < len(report.items) < len(rows)
    assert _changes_size(report.items) == len(framed) - 4 <= ipc.MAX_FRAME
    items = [ipc.AuditItemView.model_validate(row) for row in rows]
    assert report.items == items[: len(report.items)]
    assert _changes_size(items[: len(report.items) + 1]) > ipc.MAX_FRAME
    assert skipped == 0


@pytest.mark.parametrize(("prefix_count", "bytes_less", "kept"), [(2, 0, 2), (2, 1, 1), (1, 0, 1)])
def test_nt5_changes_trim_keeps_longest_newest_prefix(
    monkeypatch: pytest.MonkeyPatch, prefix_count: int, bytes_less: int, kept: int
) -> None:
    rows = [_audit_view(index) for index in (3, 2, 1)]
    items = [ipc.AuditItemView.model_validate(row) for row in rows]
    monkeypatch.setattr(ipc, "MAX_FRAME", _changes_size(items[:prefix_count]) - bytes_less)
    report, skipped = tray_messages.changes_report(rows)
    assert report.items == items[:kept]
    assert len(ipc.frame(report)) - 4 == _changes_size(report.items)
    assert skipped == 0


def test_nt5_changes_report_refuses_when_even_the_newest_item_does_not_fit(monkeypatch: pytest.MonkeyPatch) -> None:
    # An empty list would tell the child "nothing changed" about a log that has rows (NT5).
    rows = [_audit_view(1)]
    monkeypatch.setattr(ipc, "MAX_FRAME", _changes_size([ipc.AuditItemView.model_validate(rows[0])]) - 1)
    with pytest.raises(ValueError, match="too large"):
        tray_messages.changes_report(rows)


@pytest.mark.parametrize("value", [2**31, 10**40])
@pytest.mark.parametrize("key", ["from_version", "to_version", "count"])
def test_nt5_changes_huge_integers_are_dropped(key: str, value: int) -> None:
    row = _audit_view(1)
    row["action_code"] = "policy.quota_updated"
    row["target"] = ""
    row["params"] = {"day_type": "weekday", "from_min": 60, "to_min": 30, key: value}
    report, skipped = tray_messages.changes_report([row])
    assert skipped == 0
    assert key not in report.items[0].params
    assert report.items[0].params["from_min"] == 60


@pytest.mark.parametrize("ts", ["0001-01-01T00:00:00+02:00", "9999-12-31T23:59:59-02:00"])
def test_nt5_changes_extreme_ts_that_cannot_become_utc_is_skipped(ts: str) -> None:
    # A later `astimezone(UTC)` (sorting in the tray, or the merge of server notices) would overflow.
    row = _audit_view(1)
    row["ts"] = ts
    report, skipped = tray_messages.changes_report([row])
    assert report.items == []
    assert skipped == 1


def test_nt5_changes_report_examines_at_most_500_rows() -> None:
    # A forged log of tens of thousands of bad rows must not keep the event loop busy for long.
    bad = _audit_view(1)
    bad["ts"] = "2026-04-15T19:30:00"  # no offset
    good = _audit_view(2)
    report, skipped = tray_messages.changes_report([bad] * 600 + [good])
    assert report.items == []  # the one valid row sits behind the examination limit
    assert skipped == 500


@pytest.mark.parametrize(
    "name", ["Mom\u202eevil", "Mom\x00", "Mom\nCancel", "Mom\u200b", "Mom\u2028Admin", "Mom\u2029"]
)
def test_nt5_changes_actor_display_with_control_or_bidi_characters_is_skipped(name: str) -> None:
    row = _audit_view(1)
    row["actor_display"] = name
    report, skipped = tray_messages.changes_report([row])
    assert report.items == []
    assert skipped == 1


@pytest.mark.parametrize("target", ["game\x07.exe", "calc\u202eexe.scr", "game\x85.exe", "game\u2028.exe"])
def test_nt5_changes_app_target_with_control_characters_is_cleared(target: str) -> None:
    row = _audit_view(1, target=target)
    report, _ = tray_messages.changes_report([row])
    assert report.items[0].target == ""


def test_nt5_changes_command_target_rejects_control_characters() -> None:
    row = _audit_view(1)
    row["action_code"] = "command.unlock"
    row["target"] = "lock\nscreen"
    row["params"] = {}
    report, _ = tray_messages.changes_report([row])
    assert report.items[0].target == ""


def test_nt5_allowlist_covers_every_rule_change_code() -> None:
    assert set(RuleChangeCode) <= tray_messages._CHANGE_ALLOWLIST.keys()


async def test_nt5_changes_reply_carries_real_rule_diff_params(tmp_path: Path) -> None:
    engine = EngineSetup(tmp_path / "policy.json")
    store = RuleChangeStore(tmp_path / "rule_changes.jsonl")
    RuleChangeRecorder(engine.bus, engine.ctx, store=store)
    baseline = replace(safe_default_policy(child_id="child", now=_AUDIT_TIME), version=3)
    suffixes = [f"site-{index}.test" for index in range(MAX_PER_CODE + 1)]
    changed = replace(
        safe_default_policy(child_id="child", now=_AUDIT_TIME, block_suffixes=suffixes),
        version=7,
        schedule_weekday=Schedule.all_closed(),
    )
    # The recorder runs the real diff and adds the version range before writing it.
    await engine.bus.publish(PolicyActivated(baseline))
    await engine.bus.publish(PolicyActivated(changed))
    report, skipped = tray_messages.changes_report(store.read())
    decoded = ipc.parse_from_service(ipc.frame(report)[4:])
    assert isinstance(decoded, ipc.PolicyChanges)
    assert decoded == report
    merged = {"merged": True, "from_version": 3, "to_version": 7}
    collapsed, *schedule, first = decoded.items
    assert collapsed.action_code == "policy.domain_blocked"
    assert collapsed.target == ""
    assert collapsed.params == {"count": len(suffixes), **merged}
    assert [item.params for item in schedule] == [
        {"day": day, "slots_opened": 0, "slots_closed": 48, **merged} for day in (4, 3, 2, 1, 0)
    ]
    assert first.action_code == "policy.first_applied" and skipped == 0


async def test_nt5_reply_never_contains_snapshot_or_hashes(tmp_path: Path) -> None:
    engine = EngineSetup(tmp_path / "policy.json")
    path = tmp_path / "rule_changes.jsonl"
    store = RuleChangeStore(path)
    RuleChangeRecorder(engine.bus, engine.ctx, store=store)
    baseline = replace(safe_default_policy(child_id="child", now=_AUDIT_TIME), version=1)
    digest = "ab" * 32
    app_rule = AppRule("app:game", "games", Verdict.BLOCK, "Parent", digest, "game.exe")
    await engine.bus.publish(PolicyActivated(baseline))
    await engine.bus.publish(PolicyActivated(replace(baseline, version=2, app_rules=(app_rule,))))
    assert digest.encode() in path.read_bytes()
    rows = store.read()
    rows[0]["params"].update({"sha256": digest, "snapshot": "private"})
    report, skipped = tray_messages.changes_report(rows)
    body = ipc.frame(report)[4:]
    assert b"snapshot" not in body and b"sha256" not in body and digest.encode() not in body
    assert report.items[0].target == "game.exe" and skipped == 0
