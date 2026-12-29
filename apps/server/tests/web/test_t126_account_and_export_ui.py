"""Templates and scripts of the deletion dialog and the export button; no dead ``hx-*`` (spec T-126).

The scripts run in a browser only (no Node on the team's machines): these tests pin the contract they
speak, the spec's §6 browser check covers what they do.

Owner: SV-UI · Task: T-126
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from ogk_server.web.i18n import tr_for

WEB_DIR = Path(__file__).resolve().parents[2] / "ogk_server" / "web"
TEMPLATES = sorted((WEB_DIR / "templates").glob("*.html"))
SCRIPTS = sorted((WEB_DIR / "static").glob("*.js"))
NEW_KEYS = (
    *(f"dash.settings.delete_{name}" for name in (
        "title", "hint", "open", "before", "what", "kept", "final", "submit", "done", "to_login", "unknown",
    )),
    *(f"dash.profiles.{name}" for name in ("export", "export_aria", "export_running", "export_done", "export_failed")),
)  # fmt: skip


def _read(folder: str, name: str) -> str:
    return (WEB_DIR / folder / name).read_text(encoding="utf-8")


def test_f5_delete_dialog_sends_the_contract() -> None:
    script = _read("static", "delete_account.js")
    assert '"X-CSRF-Token"' in script
    assert '"Content-Type": "application/json"' in script
    codes = ("wrong_password", "mfa_code_invalid", "csrf_failed", "account_locked", "rate_limited", "server_busy")
    for code in codes:
        assert f'"{code}"' in script, code
    assert "Retry-After" in script
    assert "payload.code" in script  # added on its own: the strict model refuses an empty code


def test_f5_delete_dialog_has_every_error_text() -> None:
    page = _read("templates", "security.html")
    dialog = page[page.index("data-delete-root") :]
    for name in (
        "wrong-password", "mfa-code-invalid", "csrf-failed", "account-locked", "rate-limited", "server-busy", "unknown",
    ):  # fmt: skip
        assert f"data-err-{name}=" in dialog, name
    for key in ("before", "what", "kept", "final"):
        assert f"dash.settings.delete_{key}" in dialog, key


def test_f3_4_export_script_reports_and_saves_whole_files_only() -> None:
    script = _read("static", "profiles_page.js")
    assert ".blob()" in script
    assert "export-failed" in script
    assert "URL.revokeObjectURL" in script


@pytest.mark.parametrize("locale", ["vi", "en"])
def test_f6_2_t126_strings_exist(locale: str) -> None:
    tr = tr_for(locale)
    for key in NEW_KEYS:
        text = tr.t(key, name="An")
        assert text and text != key, key
        assert "{" not in text, key


@pytest.mark.parametrize("path", [*TEMPLATES, *SCRIPTS], ids=lambda p: p.name)
def test_no_htmx_leftovers(path: Path) -> None:
    """HTMX is not shipped, so nothing would read these attributes."""
    text = path.read_text(encoding="utf-8")
    assert not re.search(r"\bhx-[a-z]", text)
    assert "htmx" not in text.lower()


def test_t126_scripts_are_self_hosted_and_dom_safe() -> None:
    for name in ("delete_account.js", "profiles_page.js"):
        text = _read("static", name)
        assert "innerHTML" not in text, name
        assert not re.search(r"https?://|//cdn", text), name
