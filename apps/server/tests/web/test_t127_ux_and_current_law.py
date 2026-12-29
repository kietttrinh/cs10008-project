"""Phone schedule, dialogs, one voice for the child, and the law in force (spec T-127 D-G).

The scripts run in a browser only (no Node on the team's machines): these tests pin what they rely on,
the browser check of the spec's §6 covers what they do.

Owner: SV-UI · Task: T-127
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from ogk_server.web.i18n import tr_for

ROOT = Path(__file__).resolve().parents[4]
WEB_DIR = ROOT / "apps" / "server" / "ogk_server" / "web"
LOCALES = ROOT / "packages" / "ogk_core" / "ogk_core" / "locales"
SCRIPTS = sorted((WEB_DIR / "static").glob("*.js"))
CURRENT_DOCS = [
    ROOT / "PRIVACY.md",
    *sorted((ROOT / "docs").glob("*.md")),
    *sorted((ROOT / "docs" / "en").glob("*.md")),
]
OLD_LAW = re.compile(r"(?:Nghị định|NĐ|Decree)\s*13/2023")
# What the tray shows to the child; the rest of the catalogue speaks to a parent.
CHILD_PREFIXES = (
    "tray.", "warn.", "grace.", "blocked.", "reason.", "rule.", "request.", "today.", "rules.", "changes.", "lock.",
)  # fmt: skip


def _read(folder: str, name: str) -> str:
    return (WEB_DIR / folder / name).read_text(encoding="utf-8")


def _texts(locale: str) -> dict[str, str]:
    raw = json.loads((LOCALES / f"{locale}.json").read_text(encoding="utf-8"))
    return {key: " ".join(text.values()) if isinstance(text, dict) else str(text) for key, text in raw.items()}


# ---------- A: picker poll ----------
def test_f4_2_picker_poll_stops_when_the_session_ends() -> None:
    """Loading /login every 30 s would replace the nonce of a login form open in another window."""
    script = _read("static", "child_picker.js")
    assert 'redirect: "manual"' in script
    assert re.search(r'resp\.type === "opaqueredirect"[^;]*\) stopped = true;', script)
    assert "if (stopped" in script


# ---------- D: phone schedule ----------
def test_f1_2_schedule_has_day_buttons_and_cell_times() -> None:
    page = _read("templates", "_schedule_grid.html")
    assert "data-day-pick" in page
    assert "data-time=" in page
    assert 'role="row"' in page and 'role="gridcell"' in page
    assert "dash.schedule.pick_day" in page


# ---------- E: dialogs ----------
@pytest.mark.parametrize("script", SCRIPTS, ids=lambda path: path.name)
def test_f6_no_browser_dialogs(script: Path) -> None:
    assert not re.search(r"\b(?:confirm|alert|prompt)\(", script.read_text(encoding="utf-8"))


def test_f4_2_confirm_dialog_writes_text_only() -> None:
    script = _read("static", "confirm_dialog.js")
    assert "textContent" in script
    assert "innerHTML" not in script
    base = _read("templates", "base.html")
    assert "data-confirm-dialog" in base
    assert base.index("confirm_dialog.js") < base.index("{% block scripts %}")


# ---------- F: one voice ----------
def test_f3_3_tray_calls_the_child_con() -> None:
    wrong = {
        key: text
        for key, text in _texts("vi").items()
        if key.startswith(CHILD_PREFIXES) and re.search(r"\b(?:em|bạn|cháu)\b", text.lower().replace("trẻ em", ""))
    }
    assert wrong == {}


# ---------- G: the law in force ----------
@pytest.mark.parametrize("path", CURRENT_DOCS, ids=lambda path: path.relative_to(ROOT).as_posix())
def test_f5_current_documents_do_not_cite_the_repealed_decree(path: Path) -> None:
    assert not OLD_LAW.search(path.read_text(encoding="utf-8"))


@pytest.mark.parametrize("locale", ["vi", "en"])
def test_f5_texts_cite_the_law_in_force_and_say_sensitive(locale: str) -> None:
    texts = _texts(locale)
    assert [key for key, text in texts.items() if OLD_LAW.search(text)] == []
    word = "nhạy cảm" if locale == "vi" else "sensitive"
    for key in (
        "dash.profiles.child_consent_7plus", "dash.profiles.sensitive_note", "dash.docs.privacy_body",
        "legal.privacy.s8_body",
    ):  # fmt: skip
        assert word in texts[key], key
    for key in ("dash.docs.privacy_body", "legal.privacy.s8_body"):
        assert "91/2025/QH15" in texts[key] and "356/2025/NĐ-CP" in texts[key], key


def test_f5_server_code_does_not_cite_the_repealed_decree() -> None:
    code = (ROOT / "apps" / "server" / "ogk_server").rglob("*.py")
    assert [path.name for path in code if OLD_LAW.search(path.read_text(encoding="utf-8"))] == []


def test_f5_pairing_form_says_the_data_is_sensitive() -> None:
    assert "dash.profiles.sensitive_note" in _read("templates", "_profiles.html")


@pytest.mark.parametrize("locale", ["vi", "en"])
def test_f6_new_texts_exist(locale: str) -> None:
    tr = tr_for("en" if locale == "en" else "vi")
    for key in ("dash.schedule.pick_day", "dash.confirm.title", "dash.profiles.sensitive_note"):
        assert tr.t(key) != key
    assert "2" in tr.t("dash.nav.pending_requests", count=2)
