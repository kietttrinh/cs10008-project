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


def test_nt5_policy_changes_server_notices_defaults_to_ok() -> None:
    assert ipc.PolicyChanges().server_notices == "ok"


def test_nt5_policy_changes_old_message_without_the_field_still_parses() -> None:
    changes = ipc.parse_from_service(b'{"type":"changes","items":[]}')

    assert isinstance(changes, ipc.PolicyChanges)
    assert changes.server_notices == "ok"
    assert changes.items == []


def test_nt5_policy_changes_unavailable_roundtrip() -> None:
    changes = ipc.PolicyChanges(server_notices="unavailable")
    raw = ipc.frame(changes)

    assert ipc.read_length(raw[:4]) == len(raw) - 4
    parsed = ipc.parse_from_service(raw[4:])
    assert isinstance(parsed, ipc.PolicyChanges)
    assert parsed.server_notices == "unavailable"
    assert parsed == changes


def test_nt5_policy_changes_rejects_unknown_server_notices_value() -> None:
    with pytest.raises(ValidationError, match="literal_error"):
        ipc.parse_from_service(b'{"type":"changes","items":[],"server_notices":"pending"}')


def test_nt5_policy_changes_still_rejects_unknown_fields() -> None:
    with pytest.raises(ValidationError, match="extra_forbidden"):
        ipc.parse_from_service(b'{"type":"changes","items":[],"server_notices":"ok","seq":7}')
