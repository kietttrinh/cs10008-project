"""Contract B (server ↔ dashboard). Owner: SV-Server + SV-UI."""

import pytest
from fastapi.testclient import TestClient
from ogk_core.domain.schedule import Schedule
from ogk_server.main import create_app
from ogk_server.web.viewmodels import (
    AuditPageVM,
    ChildSummaryVM,
    EnrollCodeVM,
    LayoutVM,
    LoginVM,
    ToastVM,
    load_audit,
    load_child_today,
    load_rules,
    load_schedule,
    load_week,
)


def test_fixture_matches_viewmodel():
    vm = load_child_today()
    assert vm.used_sec <= vm.quota_sec and vm.top_apps[0].category == "games"
    assert {i.category for i in vm.top_domains} <= {
        "education",
        "entertainment",
        "social",
        "games",
        "adult",
        "uncategorized",
    }


def test_all_dashboard_fixtures_and_vms():
    week = load_week()
    assert len(week.days) == 7 and len(week.seconds_per_day) == 7

    sched = load_schedule()
    s = Schedule.from_b64(sched.weekday_b64)
    assert not s.is_open(0, 0) and s.is_open(0, 24)  # closed at 00:00, open at 12:00
    assert sched.category_budgets["games"] == 45

    rules = load_rules()
    assert rules.safesearch == "strict" and len(rules.categories) == 6
    assert rules.apps[0].name == "minecraft.exe" and rules.apps[0].verdict == "limit"
    assert rules.apps[1].sha256 is None

    audit = load_audit()
    assert audit.chain_valid and audit.entries[0].action_code == "policy.quota_updated"
    commands = [e for e in audit.entries if e.action_code == "command.issued"]  # the real code (T-044 D9)
    assert {e.new_summary["kind"] for e in commands} == {"add_minutes", "unlock", "lock"}
    assert audit.entries[-1].actor_display is None and audit.entries[-1].new_summary == {}
    assert audit.next_before_seq is None  # the fixture is the last page (T-047 D4)

    nav = LayoutVM(
        children=[ChildSummaryVM(id=sched.child_id, name="An", age_preset="6-11")], active_child_id=sched.child_id
    )
    enroll = EnrollCodeVM(child_id=sched.child_id, code="K7QM-2XPA", expires_at="2026-10-27T20:00:00+07:00")
    login = LoginVM(error_code="invalid_credentials")
    toast = ToastVM(level="success", message_key="dash.lock_now")
    assert nav.locale == "vi" and len(enroll.code) == 9 and enroll.code[4] == "-"
    assert login.error_code and toast.level == "success"

    today = load_child_today()
    assert today.devices[0].phase is None and today.devices[0].policy_version is None
    assert today.pending_requests[0].subject is None


def test_healthz_and_demo_route(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OGK_ENV", "dev")  # the demo routes exist only in dev (T-104)
    c = TestClient(create_app())
    assert c.get("/healthz").json() == {"status": "ok"}
    assert c.get("/web/demo/child-today").json()["name"] == "An"


def test_f4_4_audit_page_next_before_seq_defaults_to_none_and_round_trips() -> None:
    """Contract B (T-047 D4): an older consumer that never sets the field still builds the view model."""
    assert AuditPageVM(child_id="c").next_before_seq is None
    assert AuditPageVM(child_id="c", next_before_seq=41).next_before_seq == 41


def test_f3_2_new_data_flags_default_to_true_so_fixtures_still_load():
    """T-041 contract change: the flags have defaults, the fixtures need no edit."""
    today, week = load_child_today(), load_week()
    assert (today.has_app_data, today.has_web_data, week.has_app_data) == (True, True, True)
