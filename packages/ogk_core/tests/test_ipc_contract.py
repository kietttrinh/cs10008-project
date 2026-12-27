"""Contract A (tray ↔ service). Owner: SV-Client + SV-UI."""

import pytest
from ogk_core.protocol import ipc
from pydantic import ValidationError


def test_roundtrip_service_to_tray():
    msg = ipc.ShowBlocked(
        decision=ipc.DecisionView(
            kind="domain", subject="example-game.test", reason_code="category_blocked", category="games", set_by="Mẹ"
        )
    )
    raw = ipc.frame(msg)
    n = ipc.read_length(raw[:4])
    assert n == len(raw) - 4
    assert ipc.parse_from_service(raw[4:]) == msg


def test_tray_cannot_send_unlock_or_extra_fields():
    with pytest.raises(ValidationError):
        ipc.parse_from_tray(b'{"type": "unlock"}')  # the tray has no unlock command
    with pytest.raises(ValidationError):
        ipc.parse_from_tray(b'{"type": "input", "idle_sec": 3, "keys": "abc"}')  # extra field rejected


def test_foreground_only_exe_name_nt2():
    assert ipc.parse_from_tray(b'{"type": "foreground", "exe": "minecraft.exe"}').exe == "minecraft.exe"
    with pytest.raises(ValidationError):
        ipc.ForegroundApp(exe="C:\\Games\\minecraft.exe")  # never send the path
    with pytest.raises(ValidationError):
        ipc.ForegroundApp(exe="Minecraft - World 1")  # never send the window title


def test_frame_size_limit():
    with pytest.raises(ValueError):
        ipc.read_length((ipc.MAX_FRAME + 1).to_bytes(4, "big"))


def test_rules_changes_and_query_roundtrip():
    b64 = "AA/////w" * 7
    rules = ipc.RulesSummary(
        quota_weekday_min=90,
        quota_weekend_min=150,
        weekday_b64=b64,
        weekend_b64=b64,
        category_budgets={"games": 45, "education": None},
        category_verdicts={"games": "limit", "social": "block"},
        set_by="Mẹ",
        updated_at="2026-10-27T19:42:00+07:00",
    )
    changes = ipc.PolicyChanges(
        items=[
            ipc.AuditItemView(
                ts="2026-10-27T19:42:00+07:00",
                actor_display="Mẹ",
                action_code="policy.quota_updated",
                params={"quota_weekday_min": 90},
            )
        ]
    )
    upd = ipc.RequestUpdate(
        request_id="r1", status="approved", kind="wrong_block", subject="thuvien.example.edu.vn", minutes=None
    )
    upd_rej = ipc.RequestUpdate(request_id="r2", status="rejected", kind="more_time", minutes=15)
    for s2t in (rules, changes, upd, upd_rej):
        assert ipc.parse_from_service(ipc.frame(s2t)[4:]) == s2t

    t2s = ipc.QueryView(view="rules")
    assert ipc.parse_from_tray(ipc.frame(t2s)[4:]) == t2s

    req = ipc.ChildRequest(kind="more_time", minutes=15, reason="homework")
    assert ipc.parse_from_tray(ipc.frame(req)[4:]) == req

    with pytest.raises(ValidationError):
        ipc.ChildRequest(kind="wrong_block", subject="example.test", reason="homework")
    with pytest.raises(ValidationError):
        ipc.ChildRequest(kind="more_time", minutes=121, reason="homework")
    with pytest.raises(ValidationError):
        ipc.AuditItemView(
            ts="2026-10-27T19:42:00",  # missing timezone
            actor_display="Mẹ",
            action_code="policy.quota_updated",
        )
    with pytest.raises(ValidationError):
        ipc.RulesSummary(
            quota_weekday_min=90,
            quota_weekend_min=150,
            weekday_b64=b64,
            weekend_b64=b64,
            category_budgets={"Invalid-Key": 10},
            set_by="Mẹ",
            updated_at="2026-10-27T19:42:00",  # missing timezone
        )


def test_nt5_rules_summary_lists_are_optional_and_bounded():
    """Owner: SV-Client + SV-UI · Task: T-115"""
    base = {
        "quota_weekday_min": 90,
        "quota_weekend_min": 150,
        "weekday_b64": "AA/////w" * 7,
        "weekend_b64": "AA/////w" * 7,
        "set_by": "Mẹ",
        "updated_at": "2026-10-27T19:42:00+07:00",
    }
    old = ipc.RulesSummary(**base)  # the message as it was before the lists
    assert (old.apps, old.sites, old.apps_hidden, old.sites_hidden) == ([], [], 0, 0)
    row = ipc.RuleItemView(subject="blocked-1.example", category="games", verdict="block")
    full = ipc.RulesSummary(**base, apps=[row] * 100, sites=[row] * 200, sites_hidden=7)
    assert ipc.parse_from_service(ipc.frame(full)[4:]) == full
    for bad in ({"apps": [row] * 101}, {"sites": [row] * 201}, {"sites_hidden": -1}):
        with pytest.raises(ValidationError):
            ipc.RulesSummary(**base, **bad)
    with pytest.raises(ValidationError):
        ipc.RuleItemView(subject="x.example", category="games", verdict="maybe")
