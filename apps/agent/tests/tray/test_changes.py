"""Owner: SV-UI · Task: T-077 — Pure-Python tests for ChangesPresenter (NT5, F4.4, F6.2, F6.4)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

from ogk_core.domain.rule_diff import RuleChangeCode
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
        assert not tr.missing, (loc, tr.missing)


def test_nt5_changes_presenter_handles_unknown_code_and_missing_params() -> None:
    msg = ipc.PolicyChanges(
        items=[
            _item("policy.future_code", actor=""),
            _item(RuleChangeCode.QUOTA_UPDATED, params={}),  # missing day_type/from_min/to_min
            _item(RuleChangeCode.DOMAIN_BLOCKED, target=""),  # empty target
            _item("command.add_minutes", params={}),  # missing minutes
            _item(RuleChangeCode.CATEGORY_BLOCKED, target="custom_cat"),  # unknown category
            _item("command.add_minutes", params={"minutes": True}),  # bool must not match int
            _item(RuleChangeCode.DOMAIN_BLOCKED, target="", params={"count": 25}),  # rule_diff._collapse
            _item(RuleChangeCode.CATEGORY_BLOCKED, target="", params={"count": 22}),  # rule_diff._collapse
        ]
    )
    for loc, expected_sys, expected_unknown, expected_25, expected_22 in (
        ("vi", "Hệ thống", "Đã cập nhật luật.", "Đã cập nhật 25 thay đổi", "Đã cập nhật 22 thay đổi"),
        ("en", "System", "Updated a rule.", "Updated 25 rules", "Updated 22 rules"),
    ):
        tr = Translator(locale=loc)
        snap = ChangesPresenter(tr).update(msg)
        assert len(snap.rows) == 8
        assert snap.rows[0].actor_text == expected_sys
        assert snap.rows[0].summary_text == expected_unknown
        assert snap.rows[1].summary_text == expected_unknown
        assert snap.rows[2].summary_text == expected_unknown
        assert snap.rows[3].summary_text == expected_unknown
        assert "custom_cat" in snap.rows[4].summary_text
        assert snap.rows[5].summary_text == expected_unknown
        assert snap.rows[6].summary_text == expected_25
        assert snap.rows[7].summary_text == expected_22
        assert not tr.missing, (loc, tr.missing)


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
    assert en_snap.rows[0].summary_text == "Updated weekends limit: 90 → 120 min."
    assert en_snap.rows[1].summary_text == "Added 15 extra minutes."
    assert not tr.missing


def test_nt5_changes_presenter_empty_state() -> None:
    tr = Translator(locale="vi")
    snap = ChangesPresenter(tr).snapshot()
    assert not snap.has_items
    assert snap.rows == ()
    assert snap.groups == ()
    assert snap.empty_text == "Chưa có thay đổi luật nào được ghi nhận."
    assert not tr.missing


def test_nt5_changes_presenter_uniform_time_format_and_batch_grouping() -> None:
    tz_vn = timezone(timedelta(hours=7))
    t1 = datetime(2026, 4, 15, 12, 30, tzinfo=UTC)  # 19:30 UTC+7
    t2 = datetime(2026, 4, 14, 1, 5, tzinfo=UTC)  # 08:05 UTC+7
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
                target="game.example",
                params={},
            ),
        ]
    )
    vi_tr, en_tr = Translator(locale="vi"), Translator(locale="en")
    vi_snap = ChangesPresenter(vi_tr, display_tz=tz_vn).update(msg)
    en_snap = ChangesPresenter(en_tr, display_tz=tz_vn).update(msg)

    assert vi_snap.groups[0].time_text == "15/04/2026 19:30"
    assert en_snap.groups[0].time_text == "15/04/2026 19:30"
    assert vi_snap.groups[1].time_text == "14/04/2026 08:05"
    assert en_snap.groups[1].time_text == "14/04/2026 08:05"
    assert any("15/04/2026 19:30 (UTC+7)" in line for line in vi_snap.groups[0].detail_lines)
    assert any("15/04/2026 19:30 (UTC+7)" in line for line in en_snap.groups[0].detail_lines)

    assert len(vi_snap.groups) == 2
    assert vi_snap.groups[0].title_text == "Đã cập nhật 2 thay đổi"
    assert en_snap.groups[0].title_text == "Updated 2 rules"
    assert len(vi_snap.groups[0].items) == 2
    assert any("2" in line and "1" in line for line in vi_snap.groups[0].items[1].detail_lines)
    assert any("game.example" in line for line in vi_snap.groups[1].detail_lines)
    assert not vi_tr.missing and not en_tr.missing
