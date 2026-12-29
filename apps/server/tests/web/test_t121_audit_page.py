"""T-121: the audit page shows words, never codes, internal ids or stored encodings (F4.4, F6).

Owner: SV-UI · Task: T-121
"""

from __future__ import annotations

import html as html_lib
import re
from pathlib import Path
from typing import Any

import pytest
from jinja2 import Environment, FileSystemLoader
from ogk_core.domain.schedule import Schedule
from ogk_core.i18n.translator import Translator
from ogk_server.web.audit_presenter import ACTION_KEYS, COMMAND_KEYS, present_audit
from ogk_server.web.viewmodels import AuditEntryVM, AuditPageVM, LayoutVM, load_audit

SERVER = Path(__file__).resolve().parents[2] / "ogk_server"
CODE = re.compile(r'"((?:policy|command|request|device|child)\.[a-z_]+|consent_recorded|token_reuse_detected)"')
NOT_AUDIT_CODES = {"child.id", "device.id", "command.id"}  # foreign keys and log fields
LOCALES = pytest.mark.parametrize("locale", ["vi", "en"])
UUID = "0192f0c4-7a1e-7c3b-9a55-1f2e3d4c5b6a"


def _row(action: str, old: dict[str, Any] | None = None, new: dict[str, Any] | None = None, locale: str = "en") -> Any:
    entry = AuditEntryVM(1, "2026-10-27T19:42:00+07:00", "Mẹ", "parent", action, "An", None, old or {}, new or {})
    tr = Translator(locale=locale)
    row = present_audit(AuditPageVM(child_id=UUID, entries=[entry]), tr)[0]
    assert not tr.missing
    return row


def _render(vm: AuditPageVM, locale: str) -> str:
    tr = Translator(locale=locale)
    env = Environment(loader=FileSystemLoader(str(SERVER / "web" / "templates")), autoescape=True)
    env.globals.update(
        t=tr.t, lang=locale, layout=LayoutVM(locale=locale), csrf_token="", signed_in=False, parent_name="",
        next_url="/", active_nav="", urls={}, demo_mode=False,
    )  # fmt: skip
    html = env.get_template("audit.html").render(vm=vm, rows=present_audit(vm, tr))
    assert not tr.missing
    return html


def test_f4_4_every_code_the_server_writes_about_a_child_or_pc_has_a_text() -> None:
    sources = [p.read_text(encoding="utf-8") for p in (SERVER / "application").glob("*.py")]
    written = {code for text in sources for code in CODE.findall(text)} - NOT_AUDIT_CODES
    written |= {"request.approved", "request.rejected"}  # decide_request.py builds f"request.{decision}"
    assert len(written) > 20
    assert written <= ACTION_KEYS.keys()


@LOCALES
def test_f4_4_action_texts_are_translated_and_unknown_codes_get_a_general_text(locale: str) -> None:
    tr = Translator(locale=locale)
    for code in ACTION_KEYS:
        text = _row(code, locale=locale).action_text
        assert text and code not in text
    unknown = _row("policy.something_new", {"x": 1}, {"secret_key": "raw"}, locale)
    assert unknown.action_text == tr.t("dash.audit.action.unknown")
    assert unknown.details == ()


@pytest.mark.parametrize("kind", ["lock", "unlock", "add_minutes"])
def test_f4_4_command_issued_is_named_by_its_kind(kind: str) -> None:
    row = _row("command.issued", new={"kind": kind, "device_id": UUID, "cmd_id": UUID, "minutes": 15})
    assert row.action_text == Translator(locale="en").t(COMMAND_KEYS[kind])
    assert [(d.label, d.text) for d in row.details] == [("Duration", "15 min")]


def test_f4_4_unknown_command_kind_falls_back() -> None:
    assert _row("command.issued", new={"kind": "reboot"}).action_text == "Sent a command to the PC"


@pytest.mark.parametrize(
    ("action", "old", "new", "expected"),
    [
        (
            "policy.quota_updated",
            {"quota_weekday_min": 60, "quota_weekend_min": 120},
            {"quota_weekday_min": 90, "quota_weekend_min": 120, "policy_version": 4},
            [("Weekday limit", "60 min → 90 min")],
        ),
        (
            "policy.quota_updated",
            None,
            {"quota_weekday_min": 1, "quota_weekend_min": 120, "policy_version": 1},
            [("Weekday limit", "1 min"), ("Weekend limit", "120 min")],
        ),
        (
            "policy.budget_updated",
            {"category": "games", "budget_min": 45},
            {"category": "games", "policy_version": 5},
            [("Group", "Games"), ("Time limit", "45 min → none")],
        ),
        (
            "policy.domain_unblocked",
            {"suffix": "video.example", "category": "entertainment", "verdict": "block"},
            {"policy_version": 6},
            [("Site", "video.example"), ("Group", "Entertainment"), ("Rule", "Block → none")],
        ),
        (
            "policy.app_blocked",
            None,
            {"name": "game.exe", "sha256": "ab" * 32, "category": "games", "verdict": "block", "policy_version": 7},
            [("App", "game.exe (this exact version only)"), ("Group", "Games"), ("Rule", "Block")],
        ),
        (
            "policy.safesearch_updated",
            {"safesearch": "strict"},
            {"safesearch": "off", "policy_version": 8},
            [("SafeSearch", "strict → off")],
        ),
        (
            "policy.preset_applied",
            None,
            {"preset": "6-11", "domains_added": 3, "apps_added": 0, "skipped_nt6": 1, "policy_version": 1},
            [("Age preset", "6-11"), ("Sites added", "3"), ("Apps added", "0"), ("Help sites left open", "1")],
        ),
        (
            "request.approved",
            None,
            {"kind": "more_time", "request_id": UUID, "device_id": UUID, "cmd_id": UUID, "minutes": 30},
            [("Request", "More time"), ("Duration", "30 min")],
        ),
        ("device.revoked", None, {"via": "cli"}, [("Done by", "The organization that runs OGK")]),
        ("consent_recorded", None, {"device_id": UUID, "replaces_device_id": UUID}, []),
        ("device.idle_expired", None, {"idle_since_days": 60}, [("Days without contact", "60")]),
    ],
)
def test_f4_4_details_are_readable(action: str, old: Any, new: Any, expected: list[tuple[str, str]]) -> None:
    assert [(d.label, d.text) for d in _row(action, old, new).details] == expected


def test_f4_4_schedule_detail_names_the_changed_days() -> None:
    open_all = Schedule()
    closed = Schedule(b"\x00" * 42)
    old = {"weekday_b64": open_all.to_b64(), "weekend_b64": open_all.to_b64()}
    new = {"weekday_b64": open_all.to_b64(), "weekend_b64": closed.to_b64(), "policy_version": 3}
    details = _row("policy.schedule_updated", old, new).details
    assert [(d.label, d.text) for d in details] == [("Days changed", "Sat, Sun")]
    assert _row("policy.schedule_updated", None, new).details == ()  # a first policy: nothing to compare with
    assert _row("policy.schedule_updated", old, {"weekday_b64": "broken", "weekend_b64": None}).details == ()


def test_f4_4_code_expiry_is_shown_in_the_childs_local_time() -> None:
    row = _row("device.enroll_code_issued", new={"expires_at": "2026-10-27T12:52:00+00:00", "consent_version": "ab12"})
    assert len(row.details) == 1 and "7:52" in row.details[0].text


@pytest.mark.parametrize("bad", [None, [], {"a": 1}, True, "x"])
def test_f4_4_odd_stored_values_never_break_the_page(bad: Any) -> None:
    for code in ACTION_KEYS:
        keys = ("quota_weekday_min", "budget_min", "category", "verdict", "suffix", "name", "safesearch", "kind")
        _row(code, dict.fromkeys(keys, bad), dict.fromkeys((*keys, "minutes", "expires_at", "preset", "via"), bad))


@LOCALES
def test_f6_audit_page_shows_no_code_and_escapes_values(locale: str) -> None:
    vm = load_audit("audit.json")
    html = _render(vm, locale)
    for entry in vm.entries:
        assert entry.action_code not in html
    assert not re.search(r"quota_weekday_min|cmd_id|device_id|policy_version|minutes=", html)
    assert html_lib.escape(Translator(locale=locale).t("dash.audit.action.policy_quota_updated")) in html

    evil = AuditEntryVM(
        1, "2026-10-27T19:42:00+07:00", None, "system", "policy.app_blocked", "", None, {}, {"name": "<b>x</b>.exe"}
    )
    page = _render(AuditPageVM(child_id=UUID, entries=[evil]), locale)
    assert "<b>x</b>" not in page and "&lt;b&gt;x&lt;/b&gt;.exe" in page


def test_f4_4_fixture_uses_the_codes_the_server_writes() -> None:
    assert {e.action_code for e in load_audit("audit.json").entries} <= ACTION_KEYS.keys()
