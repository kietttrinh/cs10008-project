"""T-121 legal compliance (MIT + OSS notices + Decree 13/2023) and SV-UI fixes tests.

Owner: SV-UI · Task: T-121
"""

from __future__ import annotations

import html as html_lib
import re
import tomllib
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
from jinja2 import Environment, FileSystemLoader
from ogk_core.i18n.translator import Translator
from ogk_server.web.audit_presenter import present_audit
from ogk_server.web.report_presenter import present_today
from ogk_server.web.viewmodels import (
    AnonymousFormVM,
    AuditPageVM,
    ChildTodayVM,
    DeviceVM,
    LayoutVM,
    load_audit,
)

REPO_ROOT = Path(__file__).resolve().parents[4]
TEMPLATES_DIR = REPO_ROOT / "apps" / "server" / "ogk_server" / "web" / "templates"


def _jinja_env(locale: str) -> tuple[Environment, Translator]:
    tr = Translator(locale=locale)
    env = Environment(loader=FileSystemLoader(str(TEMPLATES_DIR)), autoescape=True)
    env.globals["t"] = tr.t
    env.globals["lang"] = locale
    env.globals["layout"] = LayoutVM(locale=locale)
    env.globals["csrf_token"] = ""
    env.globals["signed_in"] = False
    env.globals["parent_name"] = ""
    env.globals["next_url"] = "/"
    env.globals["active_nav"] = ""
    env.globals["urls"] = {}
    env.globals["demo_mode"] = False
    return env, tr


def test_t121_root_mit_license_and_pyproject_metadata() -> None:
    license_text = (REPO_ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "MIT License" in license_text
    for rel in (
        "pyproject.toml",
        "packages/ogk_core/pyproject.toml",
        "apps/agent/pyproject.toml",
        "apps/server/pyproject.toml",
    ):
        data = tomllib.loads((REPO_ROOT / rel).read_text(encoding="utf-8"))
        assert data["project"]["license"] == {"text": "MIT"}, rel


def test_t121_third_party_licenses_bundle_and_no_webengine() -> None:
    licenses_dir = REPO_ROOT / "licenses"
    for name in (
        "THIRD_PARTY_LICENSES.txt",
        "LGPL-3.0.txt",
        "GPL-3.0.txt",
        "MPL-2.0.txt",
        "Apache-2.0.txt",
        "PyInstaller-COPYING.txt",
    ):
        path = licenses_dir / name
        assert path.is_file() and path.stat().st_size > 500, name

    notice = (licenses_dir / "THIRD_PARTY_LICENSES.txt").read_text(encoding="utf-8")
    assert "pyside-setup.git" in notice
    assert "PySide6_WebEngine" in notice

    lock_src = (REPO_ROOT / "apps" / "agent" / "tray" / "windows" / "lock_window.py").read_text(encoding="utf-8")
    assert "QtWebEngine" not in lock_src

    # The `PySide6` meta-package installs Qt WebEngine (Chromium); Essentials has every module the tray uses.
    agent = tomllib.loads((REPO_ROOT / "apps" / "agent" / "pyproject.toml").read_text(encoding="utf-8"))
    assert agent["project"]["optional-dependencies"]["tray"] == ["PySide6-Essentials>=6.7"]
    locked = {p["name"] for p in tomllib.loads((REPO_ROOT / "uv.lock").read_text(encoding="utf-8"))["package"]}
    assert "pyside6-essentials" in locked
    assert not locked & {"pyside6", "pyside6-addons", "pyside6-webengine"}
    used = set()
    for path in (REPO_ROOT / "apps" / "agent" / "tray").rglob("*.py"):
        used |= set(re.findall(r"PySide6\.(Qt\w+)", path.read_text(encoding="utf-8")))
    assert used == {"QtCore", "QtGui", "QtSvg", "QtWidgets"}


@pytest.mark.parametrize("locale", ["vi", "en"])
def test_t121_register_needs_consent_and_shows_both_texts_in_dialogs(locale: str) -> None:
    env, tr = _jinja_env(locale)
    html = env.get_template("register.html").render(vm=AnonymousFormVM(csrf_token="tok"))

    assert html.count('type="checkbox"') == 1
    assert 'name="consent"' in html
    submit = html[html.index("data-consent-submit") - 120 : html.index("data-consent-submit") + 40]
    assert "disabled" in submit  # locked by the server's HTML; auth_request.js unlocks it with the tick

    for name in ("terms", "privacy"):
        assert f'data-dialog-open="{name}-dialog"' in html
        dialog = html[html.index(f'id="{name}-dialog"') :]
        dialog = dialog[: dialog.index("</dialog>")]
        assert html_lib.escape(tr.t(f"legal.{name}.title"), quote=False) in dialog
        assert dialog.count("<h3>") == 8
    assert "/web/static/legal_dialog.js" in html
    assert "PRIVACY.md" not in html  # never ask to accept a file the page does not show
    assert not tr.missing


@pytest.mark.parametrize("locale", ["vi", "en"])
def test_t121_documentation_privacy_section(locale: str) -> None:
    env, tr = _jinja_env(locale)
    docs_html = env.get_template("documentation.html").render()
    assert 'id="privacy"' in docs_html
    assert html_lib.escape(tr.t("dash.docs.privacy_heading")) in docs_html
    assert not tr.missing


@pytest.mark.parametrize("locale", ["vi", "en"])
def test_t121_nt6_help_panel_text_is_help_not_an_error(locale: str) -> None:
    text = Translator(locale=locale).t("lock.help.panel_body", domain="111.gov.vn")
    assert "111.gov.vn" in text
    for number in ("111", "113", "114", "115"):
        assert number in text.replace("111.gov.vn", "")
    for leftover in ("không khả dụng", "not available", "Trình xem web", "web viewer"):
        assert leftover not in text


@pytest.mark.parametrize("locale", ["vi", "en"])
def test_t121_device_flags_in_today_and_profiles(locale: str) -> None:
    env, tr = _jinja_env(locale)
    today_vm = ChildTodayVM(
        child_id="c1",
        name="An",
        used_sec=600,
        quota_sec=3600,
        devices=[
            DeviceVM(
                id="d1",
                hostname="PC-1",
                online=True,
                last_seen="2026-12-29T08:00:00+07:00",
                flags=["clock_tamper", "tray_unavailable", "unknown_ignored"],
            )
        ],
    )
    display = present_today(today_vm, tr)
    assert display.devices[0].flags == ("clock_tamper", "tray_unavailable")

    today_html = env.get_template("_today.html").render(display=display, api_mode=False)
    assert 'data-device-flag="clock_tamper"' in today_html
    assert 'data-device-flag="tray_unavailable"' in today_html
    assert "unknown_ignored" not in today_html

    profiles_display = SimpleNamespace(
        children=[
            SimpleNamespace(
                id="c1",
                name="An",
                age_preset="6-11",
                pcs=[
                    SimpleNamespace(
                        device_id="d1",
                        pc_name="An's PC 1",
                        online=True,
                        last_seen_text="08:00",
                        only_child=True,
                        flags=["clock_tamper", "tray_unavailable"],
                    )
                ],
            )
        ],
        cleanups=[],
        at_limit=False,
    )
    profiles_vm = SimpleNamespace(child_limit=5, birth_years=[2020, 2015])
    profiles_html = env.get_template("_profiles.html").render(display=profiles_display, vm=profiles_vm)
    assert 'data-device-flag="clock_tamper"' in profiles_html
    assert 'data-device-flag="tray_unavailable"' in profiles_html
    assert "data-child-consent-7plus" in profiles_html
    assert "data-pair-child-consent" in profiles_html
    assert not tr.missing


@pytest.mark.parametrize("locale", ["vi", "en"])
def test_t121_audit_html_renders_fixture_and_pagination(locale: str) -> None:
    env, tr = _jinja_env(locale)
    vm = load_audit("audit.json")
    vm_with_more = AuditPageVM(
        child_id=vm.child_id,
        entries=vm.entries,
        chain_valid=vm.chain_valid,
        next_before_seq=8,
    )
    html = env.get_template("audit.html").render(vm=vm_with_more, rows=present_audit(vm_with_more, tr))
    assert html_lib.escape(tr.t("dash.audit.title")) in html
    assert tr.t("dash.audit.chain_ok") in html
    assert html_lib.escape(tr.t("dash.audit.action.device_clock_tamper_detected")) in html
    assert tr.t("dash.audit.actor_system") in html
    assert "?before_seq=8" in html
    # F6.5: the local time in the reader's format, never the raw ISO text.
    assert tr.dt(datetime.fromisoformat("2026-10-27T19:42:00+07:00")) in html
    assert "2026-10-27T19:42:00" not in html
    assert not tr.missing

    audit_src = (TEMPLATES_DIR / "audit.html").read_text(encoding="utf-8")
    assert "|safe" not in audit_src


@pytest.mark.parametrize("locale", ["vi", "en"])
def test_t121_rules_app_name_is_typed_and_the_file_picker_is_optional(locale: str) -> None:
    from ogk_server.web.viewmodels import load_rules

    env, tr = _jinja_env(locale)
    html = env.get_template("_rules.html").render(
        vm=load_rules("rules.json"),
        urls={"rules": "/web/demo/rules"},
        use_api_rules=False,
        partial_toast=None,
    )
    # A parent on a phone has no .exe to pick, so the name stays a normal required field.
    assert '<input name="exe" type="text" maxlength="255" required' in html
    assert 'type="file" accept=".exe" data-app-file-picker hidden' in html
    assert tr.t("dash.rules.app_choose_btn") in html
    # A by-hash rule stops matching when the app updates, so it is an opt-in, off by default.
    exact = html[html.index("data-app-exact-wrap") :]
    exact = exact[: exact.index("</label>")]
    assert "hidden" in exact and "checked" not in exact
    assert html_lib.escape(tr.t("dash.rules.app_exact"), quote=False) in exact
    assert not tr.missing

    js_src = (REPO_ROOT / "apps" / "server" / "ogk_server" / "web" / "static" / "rules_page.js").read_text(
        encoding="utf-8"
    )
    assert "/apps/by-hash/" in js_src and "/apps/by-name/" in js_src


@pytest.mark.parametrize("locale", ["vi", "en"])
def test_t121_rules_exact_version_refuses_files_the_agent_never_hashes(locale: str) -> None:
    from ogk_server.web.viewmodels import load_rules

    agent_src = (REPO_ROOT / "apps" / "agent" / "ogk_agent" / "modules" / "app_guard.py").read_text(encoding="utf-8")
    js_src = (REPO_ROOT / "apps" / "server" / "ogk_server" / "web" / "static" / "rules_page.js").read_text(
        encoding="utf-8"
    )
    # Same limit on both sides: AppGuard skips a bigger file, so its by-hash rule would never match.
    assert "_MAX_HASH_BYTES = 512 * 1024**2" in agent_src
    assert "MAX_HASH_BYTES = 512 * 1024 ** 2" in js_src
    # The size is checked before the file is read into memory.
    assert js_src.index("file.size > MAX_HASH_BYTES") < js_src.index("await computeSha256Hex(file)")

    env, tr = _jinja_env(locale)
    html = env.get_template("_rules.html").render(
        vm=load_rules("rules.json"), urls={"rules": "/web/demo/rules"}, use_api_rules=False, partial_toast=None
    )
    assert html_lib.escape(tr.t("dash.rules.err_app_too_large"), quote=False) in html
    assert "512" in tr.t("dash.rules.err_app_too_large")
    assert not tr.missing


@pytest.mark.parametrize(
    ("locale", "start"), [("vi", "Nếu trẻ từ đủ 7 tuổi"), ("en", "If the child is aged 7 or older")]
)
def test_t121_child_consent_text_is_true_for_younger_children_too(locale: str, start: str) -> None:
    # The pairing step shows it for every child, so a parent of a 5-year-old must be able to tick it honestly.
    assert Translator(locale=locale).t("dash.profiles.child_consent_7plus").startswith(start)


def test_nt6_lock_help_text_is_true_for_every_help_site() -> None:
    # The same sentence is shown for 111, the ministry, the school and OGK's own server (review of PR 227).
    assert (
        Translator(locale="vi")
        .t("lock.help.panel_body", domain="ogk.lan")
        .startswith("OGK không bao giờ chặn ogk.lan.")
    )
    assert Translator(locale="en").t("lock.help.panel_body", domain="ogk.lan").startswith("OGK never blocks ogk.lan.")
    assert "sites accessible" not in Translator(locale="en").t("dash.docs.tray_lock_body")


def test_t123_scripts_send_the_consent_and_use_the_servers_year() -> None:
    """``extra="forbid"`` and required fields: script and server must agree (spec T-123 §3 A)."""
    static = REPO_ROOT / "apps" / "server" / "ogk_server" / "web" / "static"
    profiles = (static / "profiles_page.js").read_text(encoding="utf-8")
    assert profiles.count("child_consent_confirmed") == 2  # add a child, create a code
    assert '"child_consent_required"' in profiles
    assert "getFullYear" not in profiles  # the browser's clock may be in another year
    assert "payload.consent_accepted = true" in (static / "auth_request.js").read_text(encoding="utf-8")
