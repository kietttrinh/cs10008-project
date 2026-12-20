"""Pure policy editing: the default body, the next version's body, the no-op test, the audit diff.

Owner: SV-Server · Task: T-020
"""

from __future__ import annotations

import base64
import copy
import json
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from ogk_core.domain.schedule import Schedule
from ogk_core.protocol.canonical import jcs
from ogk_core.protocol.messages import PolicyBody
from ogk_server.application.policy_changes import is_noop
from ogk_server.application.policy_edit import (
    POLICY_QUOTA_UPDATED,
    POLICY_SCHEDULE_UPDATED,
    PolicyEdit,
    audit_changes,
    default_policy_body,
    effective_rows,
    next_body,
    renewed_body,
)

CHILD = uuid.UUID("0192f0c4-7a1e-7c3b-9a55-1f2e3d4c5b6a")
ISSUED = datetime(2026, 12, 9, 8, 30, 15, tzinfo=UTC)
NIGHT = Schedule.night_lock()
OPEN = Schedule.all_open()


def _edit(weekday: int = 90, weekend: int = 150, sched: Schedule = NIGHT) -> PolicyEdit:
    return PolicyEdit(weekday, weekend, sched, sched)


def _rich_base() -> dict[str, Any]:
    """A v41 body with everything T-020 must NOT touch."""
    body = default_policy_body(CHILD)
    body.update(
        version=41,
        tz="Europe/Paris",
        budgets=[{"category": "games", "minutes": 45}],
        apps=[{"sha256": None, "name": "game.exe", "category": "games", "verdict": "limit"}],
        domains=[{"suffix": "games.example", "category": "games", "verdict": "limit"}],
        category_verdicts={"games": "limit", "uncategorized": "allow"},
        safesearch="moderate",
    )
    body["quota_min"] = {"weekday": 60, "weekend": 120}
    return PolicyBody.model_validate(body).model_dump(mode="json")


def _next(base: dict[str, Any], edit: PolicyEdit, version: int = 42, display: str = "Mẹ") -> dict[str, Any]:
    return next_body(base, edit, policy_id=uuid.uuid4(), version=version, issued_at=ISSUED, display=display)


def test_f1_1_default_body_is_a_valid_unrestricted_policy() -> None:
    body = default_policy_body(CHILD)
    parsed = PolicyBody.model_validate(body, strict=True)
    assert parsed.child_id == str(CHILD)
    assert parsed.schema_version == 1
    assert body["quota_min"] == {"weekday": 1440, "weekend": 1440}
    assert body["schedule"] == {"weekday": OPEN.to_b64(), "weekend": OPEN.to_b64()}
    assert (body["budgets"], body["apps"], body["domains"]) == ([], [], [])
    assert body["category_verdicts"] == {"uncategorized": "allow"}
    assert body["safesearch"] == "strict"
    assert body["tz"] == "Asia/Ho_Chi_Minh"


def test_f1_1_next_body_sets_the_edited_and_the_stamped_fields() -> None:
    policy_id = uuid.uuid4()
    body = next_body(_rich_base(), _edit(), policy_id=policy_id, version=42, issued_at=ISSUED, display="Mẹ")
    assert body["policy_id"] == str(policy_id)
    assert body["version"] == 42
    assert body["issued_at"] == "2026-12-09T08:30:15Z"
    assert body["expires_at"] == "2026-12-16T08:30:15Z"
    assert body["quota_min"] == {"weekday": 90, "weekend": 150}
    assert body["schedule"] == {"weekday": NIGHT.to_b64(), "weekend": NIGHT.to_b64()}
    assert body["set_by"] == {"display": "Mẹ", "at": "2026-12-09T08:30:15Z"}
    assert body["schema_version"] == 1
    PolicyBody.model_validate(body, strict=True)


def test_f1_1_next_body_carries_every_other_field_over_unchanged() -> None:
    base = _rich_base()
    before = copy.deepcopy(base)
    body = _next(base, _edit())
    assert base == before  # the stored body is never edited in place
    for name in ("tz", "budgets", "apps", "domains", "category_verdicts", "safesearch", "child_id"):
        assert body[name] == before[name]
        assert jcs(body[name]) == jcs(before[name])  # byte for byte under JCS


def test_f1_1_next_body_issued_at_uses_whole_seconds() -> None:
    body = next_body(
        _rich_base(),
        _edit(),
        policy_id=uuid.uuid4(),
        version=42,
        issued_at=ISSUED + timedelta(microseconds=999_999),
        display="Mẹ",
    )
    assert body["issued_at"] == "2026-12-09T08:30:15Z"


def test_f1_1_next_body_has_no_floats_and_is_json_signable() -> None:
    body = _next(_rich_base(), _edit())
    assert json.loads(jcs(body)) == body  # jcs raises TypeError on a float


def test_f1_1_next_body_refuses_a_blank_display_name() -> None:
    """NT4: a restriction without a visible author must not be signed."""
    import pytest
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        _next(_rich_base(), _edit(), display="   ")


def test_f1_1_same_settings_compares_quotas_and_both_grids() -> None:
    body = _next(_rich_base(), _edit())
    assert is_noop(_edit(), body)
    assert not is_noop(_edit(weekday=91), body)
    assert not is_noop(_edit(weekend=151), body)
    assert not is_noop(PolicyEdit(90, 150, OPEN, NIGHT), body)
    assert not is_noop(PolicyEdit(90, 150, NIGHT, OPEN), body)


FRI, SAT = 4, 5  # Monday is 0
MIDDAY = 20  # slot 20 = 10:00, open in the night lock


def _row(schedule: Schedule, day: int) -> bytes:
    return base64.b64decode(schedule.to_b64())[day * 6 : (day + 1) * 6]


def test_f1_2_only_seven_of_the_fourteen_rows_count() -> None:
    """Mon-Fri come from the weekday grid, Sat-Sun from the weekend grid, as the agent reads them."""
    closed_friday = NIGHT.with_slot(FRI, MIDDAY, open_=False)
    rows = effective_rows(closed_friday.to_b64(), OPEN.to_b64())
    assert len(rows) == 7
    assert rows[FRI] == _row(closed_friday, FRI) != _row(NIGHT, FRI)
    assert rows[SAT] == _row(OPEN, SAT) != _row(closed_friday, SAT)


def test_f1_2_a_change_in_an_ignored_row_is_no_change() -> None:
    """Saturday of the weekday grid and Friday of the weekend grid are never read by the agent."""
    base = _next(_rich_base(), PolicyEdit(90, 150, NIGHT, NIGHT))
    sat_in_weekday = PolicyEdit(90, 150, NIGHT.with_slot(SAT, MIDDAY, open_=False), NIGHT)
    fri_in_weekend = PolicyEdit(90, 150, NIGHT, NIGHT.with_slot(FRI, MIDDAY, open_=False))
    for ignored in (sat_in_weekday, fri_in_weekend):
        assert (ignored.schedule_weekday, ignored.schedule_weekend) != (NIGHT, NIGHT)  # the grids do differ
        assert is_noop(ignored, base)
        assert audit_changes(base, _next(_rich_base(), ignored, version=43)) == []


def test_f1_2_a_change_in_an_effective_row_is_a_change() -> None:
    """Friday in the weekday grid and Saturday in the weekend grid are read: each one counts."""
    base = _next(_rich_base(), PolicyEdit(90, 150, NIGHT, NIGHT))
    for edit in (
        PolicyEdit(90, 150, NIGHT.with_slot(FRI, MIDDAY, open_=False), NIGHT),
        PolicyEdit(90, 150, NIGHT, NIGHT.with_slot(SAT, MIDDAY, open_=False)),
    ):
        assert not is_noop(edit, base)
        changes = audit_changes(base, _next(_rich_base(), edit, version=43))
        assert [action for action, _, _ in changes] == [POLICY_SCHEDULE_UPDATED]


def test_f1_1_audit_quota_only() -> None:
    old = _next(_rich_base(), _edit(60, 120))
    new = _next(_rich_base(), _edit(90, 150), version=43)
    assert audit_changes(old, new) == [
        (
            POLICY_QUOTA_UPDATED,
            {"quota_weekday_min": 60, "quota_weekend_min": 120},
            {"quota_weekday_min": 90, "quota_weekend_min": 150, "policy_version": 43},
        )
    ]


def test_f1_2_audit_schedule_only() -> None:
    old = _next(_rich_base(), PolicyEdit(90, 150, NIGHT, NIGHT))
    new = _next(_rich_base(), PolicyEdit(90, 150, NIGHT, OPEN), version=43)
    assert audit_changes(old, new) == [
        (
            POLICY_SCHEDULE_UPDATED,
            {"weekday_b64": NIGHT.to_b64(), "weekend_b64": NIGHT.to_b64()},
            {"weekday_b64": NIGHT.to_b64(), "weekend_b64": OPEN.to_b64(), "policy_version": 43},
        )
    ]


def test_f1_1_audit_both_groups_quota_first() -> None:
    old = _next(_rich_base(), PolicyEdit(60, 120, OPEN, OPEN))
    new = _next(_rich_base(), PolicyEdit(90, 150, NIGHT, NIGHT), version=43)
    assert [action for action, _, _ in audit_changes(old, new)] == [POLICY_QUOTA_UPDATED, POLICY_SCHEDULE_UPDATED]


def test_f1_1_audit_first_policy_has_old_none_for_both_groups() -> None:
    new = _next(default_policy_body(CHILD), _edit(), version=1)
    changes = audit_changes(None, new)
    assert [(action, old) for action, old, _ in changes] == [
        (POLICY_QUOTA_UPDATED, None),
        (POLICY_SCHEDULE_UPDATED, None),
    ]
    assert all(change[2]["policy_version"] == 1 for change in changes)


def test_f1_1_audit_nothing_when_nothing_in_the_groups_changed() -> None:
    body = _next(_rich_base(), _edit())
    assert audit_changes(body, _next(_rich_base(), _edit(), version=43)) == []


def test_f1_1_audit_values_are_json_without_floats() -> None:
    old = _next(_rich_base(), PolicyEdit(60, 120, OPEN, OPEN))
    new = _next(_rich_base(), PolicyEdit(90, 150, NIGHT, NIGHT), version=43)
    for _, old_value, new_value in audit_changes(old, new):
        jcs(old_value)  # TypeError on a float: the audit hash uses JCS
        jcs(new_value)


def test_f4_7_renewed_body_changes_only_identity_version_and_lifetime() -> None:
    base = _next(_rich_base(), _edit())
    later = ISSUED + timedelta(days=5)
    renewed = renewed_body(base, policy_id=uuid.uuid4(), version=43, issued_at=later.replace(microsecond=7))
    assert {key for key in base if base[key] != renewed[key]} == {"policy_id", "version", "issued_at", "expires_at"}
    assert renewed["issued_at"] == "2026-12-14T08:30:15Z"  # whole seconds, like next_body
    assert renewed["expires_at"] == "2026-12-21T08:30:15Z"
    assert renewed["set_by"] == base["set_by"]  # the parent who set the rules, and when
    PolicyBody.model_validate(renewed, strict=True)
    assert base["version"] == 42  # the input is not changed


def test_f1_1_policy_edit_apply_replaces_only_quotas_and_grids() -> None:
    base = _rich_base()
    before = copy.deepcopy(base)
    out = _edit(weekday=91).apply(base)
    assert base == before  # never mutates its input
    assert out["quota_min"] == {"weekday": 91, "weekend": 150}
    assert {k: v for k, v in out.items() if k not in ("quota_min", "schedule")} == {
        k: v for k, v in base.items() if k not in ("quota_min", "schedule")
    }


def test_f1_1_policy_edit_same_as_matches_is_noop() -> None:
    body = _rich_base()
    assert _edit().same_as(body) == is_noop(_edit(), body)
    assert not _edit(weekday=91).same_as(body)
