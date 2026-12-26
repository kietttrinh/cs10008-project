"""Owner: SV-UI · Task: T-077 — Pure-Python tests for ChangesPresenter (NT5, F4.4, F6.2, F6.4)."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone

from ogk_core.domain.policy import AppRule, DomainRule, Verdict, safe_default_policy
from ogk_core.domain.rule_diff import RuleChangeCode, RulesSnapshot, diff_rules
from ogk_core.domain.schedule import Schedule
from ogk_core.i18n.translator import Translator
from ogk_core.protocol import ipc
from tray.windows.changes_presenter import ChangesPresenter

_TS = datetime(2026, 10, 27, 19, 30, tzinfo=UTC)


def _item(
    action_code: str,
    *,
    actor: str = "Mẹ",
    target: str = "",
    params: dict[str, str | int | bool | None] | None = None,
) -> ipc.AuditItemView:
    return ipc.AuditItemView(
        ts=_TS,
        actor_display=actor,
        action_code=action_code,
        target=target,
        params=params or {},
    )


def test_nt5_changes_presenter_renders_all_rule_diff_codes() -> None:
    items = [
        _item(RuleChangeCode.FIRST_APPLIED),
        _item(RuleChangeCode.QUOTA_UPDATED, params={"day_type": "weekday", "from_min": 60, "to_min": 90}),
        _item(RuleChangeCode.SCHEDULE_UPDATED, params={"day": 0, "slots_opened": 2, "slots_closed": 0}),
        _item(RuleChangeCode.BUDGET_UPDATED, params={"category": "games", "from_min": 30, "to_min": 45}),
        _item(RuleChangeCode.BUDGET_UPDATED, params={"category": "social", "from_min": None, "to_min": 20}),
        _item(RuleChangeCode.BUDGET_UPDATED, params={"category": "games", "from_min": 45, "to_min": None}),
        _item(RuleChangeCode.DOMAIN_BLOCKED, target="game.example"),
        _item(RuleChangeCode.DOMAIN_UNBLOCKED, target="study.example"),
        _item(RuleChangeCode.APP_BLOCKED, target="minecraft.exe"),
        _item(RuleChangeCode.APP_UNBLOCKED, target="calc.exe"),
        _item(RuleChangeCode.CATEGORY_BLOCKED, target="social"),
        _item(RuleChangeCode.CATEGORY_UNBLOCKED, target="entertainment"),
        _item(RuleChangeCode.SAFESEARCH_UPDATED, params={"from_level": "moderate", "to_level": "strict"}),
        _item("command.add_minutes", params={"minutes": 1}),
        _item("command.add_minutes", params={"minutes": 15}),
        _item("command.lock"),
        _item("command.unlock"),
    ]
    msg = ipc.PolicyChanges(items=items)

    for loc in ("vi", "en"):
        tr = Translator(locale=loc)
        snap = ChangesPresenter(tr).update(msg)
        assert snap.has_items
        assert len(snap.rows) == len(items)
        for row in snap.rows:
            assert row.summary_text and not row.summary_text.startswith("changes.")
            assert row.actor_text == "Mẹ"
            assert row.time_text
        if loc == "en":
            assert "Monday" in snap.rows[2].summary_text
            assert "weekday limit" in snap.rows[1].summary_text
            assert "Added 1 extra minute." == snap.rows[13].summary_text
            assert "Added 15 extra minutes." == snap.rows[14].summary_text
        else:
            assert "Thứ Hai" in snap.rows[2].summary_text
        assert not tr.missing, (loc, tr.missing)


def test_nt5_changes_presenter_handles_unknown_code_and_missing_params() -> None:
    msg = ipc.PolicyChanges(
        items=[
            _item("policy.future_code", actor="", target="secret-target.example"),
            _item(RuleChangeCode.QUOTA_UPDATED, params={}),
            _item(RuleChangeCode.DOMAIN_BLOCKED, target=""),
            _item("command.add_minutes", params={}),
            _item(RuleChangeCode.CATEGORY_BLOCKED, target="custom_cat"),
            _item("command.add_minutes", params={"minutes": True}),
            _item(RuleChangeCode.BUDGET_UPDATED, params={"category": "games", "to_min": 30}),  # missing from_min
            _item(RuleChangeCode.DOMAIN_BLOCKED, target="", params={"count": 25}),
            _item(RuleChangeCode.APP_UNBLOCKED, target="", params={"count": 21}),
            _item(RuleChangeCode.CATEGORY_BLOCKED, target="", params={"count": 22}),
            _item(RuleChangeCode.BUDGET_UPDATED, target="", params={"count": 23}),
        ]
    )
    for loc, expected_sys, expected_unknown, dom_25, app_21, cat_22, bdg_23 in (
        (
            "vi",
            "Hệ thống",
            "Đã cập nhật luật.",
            "Đã chặn 25 trang web.",
            "Đã bỏ chặn 21 ứng dụng.",
            "Đã chặn 22 nhóm.",
            "Đã cập nhật giới hạn cho 23 nhóm.",
        ),
        (
            "en",
            "System",
            "Updated a rule.",
            "Blocked 25 sites.",
            "Unblocked 21 apps.",
            "Blocked 22 categories.",
            "Updated budgets for 23 categories.",
        ),
    ):
        tr = Translator(locale=loc)
        snap = ChangesPresenter(tr).update(msg)
        assert len(snap.rows) == 11
        assert snap.rows[0].actor_text == expected_sys
        assert snap.rows[0].summary_text == expected_unknown
        assert snap.rows[0].detail_lines == ()  # unknown code must not leak target in details
        assert snap.rows[1].summary_text == expected_unknown
        assert snap.rows[2].summary_text == expected_unknown
        assert snap.rows[3].summary_text == expected_unknown
        assert "custom_cat" in snap.rows[4].summary_text
        assert snap.rows[5].summary_text == expected_unknown
        assert snap.rows[6].summary_text == expected_unknown
        assert snap.rows[7].summary_text == dom_25
        assert snap.rows[8].summary_text == app_21
        assert snap.rows[9].summary_text == cat_22
        assert snap.rows[10].summary_text == bdg_23
        assert not tr.missing, (loc, tr.missing)


def test_nt5_changes_presenter_from_real_diff_rules_with_merged_day_and_collapse() -> None:
    base = safe_default_policy(child_id="child-1", now=_TS)
    old_p = replace(
        base,
        version=1,
        quota_min_weekday=60,
        quota_min_weekend=120,
        schedule_weekday=Schedule.all_open(),
        schedule_weekend=Schedule.all_open(),
        budgets={"games": 30},
        category_verdicts={"games": Verdict.LIMIT},
        domain_rules=(),
        app_rules=(AppRule("app:calc", "education", Verdict.ALLOW, "Mẹ", None, "calc.exe"),),
        safesearch="moderate",
        set_by_display="Mẹ",
    )
    many_domains = tuple(DomainRule(f"dom:{i}", "games", Verdict.BLOCK, "Mẹ", f"site-{i}.example") for i in range(25))
    new_p = replace(
        old_p,
        version=5,
        quota_min_weekday=90,
        schedule_weekday=Schedule.all_open().with_range(2, 0, 120, False),  # Wednesday
        budgets={"games": None},
        category_verdicts={"games": Verdict.BLOCK},
        domain_rules=many_domains,
        safesearch="strict",
    )
    raw_changes = diff_rules(
        RulesSnapshot.from_policy(old_p),
        RulesSnapshot.from_policy(new_p),
        set_by="Mẹ",
        ts=_TS,
        version=5,
    )
    merged_views = [
        ipc.AuditItemView(
            **c.model_copy(update={"params": c.params | {"merged": True, "from_version": 1, "to_version": 5}}).as_view()
        )
        for c in raw_changes
    ]
    tr = Translator(locale="en")
    snap = ChangesPresenter(tr, display_tz=UTC).update(ipc.PolicyChanges(items=merged_views))
    summaries = [r.summary_text for r in snap.rows]
    assert "Updated weekday limit: 60 → 90 min." in summaries
    assert "Updated Wednesday's schedule." in summaries
    assert "Blocked 25 sites." in summaries
    assert "Removed the Games budget." in summaries
    assert "Blocked Games." in summaries
    assert "Changed SafeSearch: moderate → strict." in summaries
    assert all(any("Summary of several changes (version 1 → 5)." in line for line in r.detail_lines) for r in snap.rows)
    assert not tr.missing


def test_f6_2_changes_presenter_retranslates_live() -> None:
    tr = Translator(locale="vi")
    presenter = ChangesPresenter(tr)
    presenter.update(
        ipc.PolicyChanges(
            items=[
                _item(RuleChangeCode.QUOTA_UPDATED, params={"day_type": "weekend", "from_min": 90, "to_min": 120}),
                _item("command.add_minutes", actor="Bố", params={"minutes": 15}),
            ]
        )
    )
    vi_snap = presenter.snapshot()
    assert vi_snap.title == "Bố mẹ đã thay đổi gì"
    assert vi_snap.rows[0].summary_text == "Đổi hạn mức cuối tuần: 90 → 120 phút."
    assert vi_snap.rows[1].summary_text == "Đã cộng thêm 15 phút."

    tr.set_locale("en")
    en_snap = presenter.snapshot()
    assert en_snap.title == "What my parents changed"
    assert en_snap.rows[0].summary_text == "Updated weekend limit: 90 → 120 min."
    assert en_snap.rows[1].summary_text == "Added 15 extra minutes."
    assert not tr.missing


def test_nt5_changes_presenter_loading_vs_empty_and_bad_timestamp() -> None:
    tr = Translator(locale="en")
    presenter = ChangesPresenter(tr, display_tz=UTC)
    before = presenter.snapshot()
    assert not before.has_items
    assert before.empty_text == "Loading…"

    after_empty = presenter.update(ipc.PolicyChanges(items=[]))
    assert not after_empty.has_items
    assert after_empty.empty_text == "No rule changes recorded yet."

    # Extreme year 1 (+05:00) and year 9999 (-05:00) overflow even UTC conversion; must format original ts safely
    extreme = presenter.update(
        ipc.PolicyChanges(
            items=[
                ipc.AuditItemView(
                    ts=datetime(1, 1, 1, 0, 0, tzinfo=timezone(timedelta(hours=5))),
                    actor_display="Mom",
                    action_code="command.lock",
                    target="",
                    params={"actor_assumed": True},
                ),
                ipc.AuditItemView(
                    ts=datetime(9999, 12, 31, 23, 59, tzinfo=timezone(timedelta(hours=-5))),
                    actor_display="Dad",
                    action_code="command.unlock",
                    target="",
                    params={},
                ),
            ]
        )
    )
    assert extreme.rows[0].time_text == "0001-01-01 00:00"
    assert extreme.rows[1].time_text == "9999-12-31 23:59"
    assert any("assumed" in line.lower() for line in extreme.rows[0].detail_lines)
    assert not tr.missing


def test_nt5_changes_presenter_uniform_time_format_and_adjacent_grouping() -> None:
    tz_vn = timezone(timedelta(hours=7))
    t1 = datetime(2026, 4, 15, 12, 30, tzinfo=UTC)  # 19:30 UTC+7
    t2 = datetime(2026, 4, 14, 1, 5, tzinfo=UTC)  # 08:05 UTC+7
    long_domain = "a" * 240 + ".example"
    msg = ipc.PolicyChanges(
        items=[
            ipc.AuditItemView(
                ts=t1,
                actor_display="Mẹ",
                action_code=RuleChangeCode.QUOTA_UPDATED,
                target="",
                params={"day_type": "weekday", "from_min": 60, "to_min": 90},
            ),
            ipc.AuditItemView(
                ts=t1,
                actor_display="Mẹ",
                action_code=RuleChangeCode.SCHEDULE_UPDATED,
                target="",
                params={"day": 0, "slots_opened": 2, "slots_closed": 1},
            ),
            ipc.AuditItemView(
                ts=t2,
                actor_display="Bố",
                action_code=RuleChangeCode.DOMAIN_BLOCKED,
                target=long_domain,
                params={},
            ),
            # Non-adjacent same (t1, "Mẹ") must remain separate to preserve newest-first order
            ipc.AuditItemView(
                ts=t1,
                actor_display="Mẹ",
                action_code="command.unlock",
                target="",
                params={},
            ),
        ]
    )
    vi_tr, en_tr = Translator(locale="vi"), Translator(locale="en")
    vi_snap = ChangesPresenter(vi_tr, display_tz=tz_vn).update(msg)
    en_snap = ChangesPresenter(en_tr, display_tz=tz_vn).update(msg)

    assert vi_snap.groups[0].time_text == "2026-04-15 19:30"
    assert en_snap.groups[0].time_text == "2026-04-15 19:30"
    assert vi_snap.groups[1].time_text == "2026-04-14 08:05"
    assert len(vi_snap.groups) == 3  # adjacent batch + Dad + non-adjacent Mom
    assert vi_snap.groups[0].title_text == "2 thay đổi"
    assert en_snap.groups[0].title_text == "2 changes"
    assert vi_snap.groups[0].items[1].detail_lines == ("Chi tiết lịch: mở thêm 2, đóng bớt 1",)
    assert len(vi_snap.groups[1].title_text) < 80 and "…" in vi_snap.groups[1].title_text
    assert not vi_tr.missing and not en_tr.missing
