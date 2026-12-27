"""TDD tests for `setup texts` and provisioning bundle handling (T-060, T-116).

Owner: SV-Client · Task: T-060, T-116
"""

from __future__ import annotations

import json
import re
import tomllib
import unicodedata
from collections.abc import Callable
from pathlib import Path

import pytest
import structlog
from ogk_agent.platform.fake.secrets import FakeSecretStore
from ogk_agent.setup.bundle import BundleError, apply_bundle, validate_bundle
from ogk_agent.setup.texts import (
    PARAGRAPH_UI_MESSAGES,
    WIZARD_UI_MESSAGES,
    bilingual_message,
    render_setup_texts,
    rtf_escape,
)
from ogk_core.i18n import Translator

REPO = Path(__file__).resolve().parents[4]
SECTIONS = range(1, 10)


def _rtf_to_text(rtf: str) -> str:
    """Decode what `setup texts` writes: escapes, `\\uN?` units, `\\par`, bullets; other control words go."""
    body = rtf[rtf.index("\\pard") :].rstrip().removesuffix("}")
    units: list[int] = []
    token = re.compile(r"\\u(-?\d+)\?|\\([\\{}])|\\([a-z]+)(-?\d+)? ?|[\r\n]|(.)", re.S)
    words = {"par": "\n", "tab": "\t"}
    for code, escaped, word, _number, plain in token.findall(body):
        if code:
            units.append(int(code) & 0xFFFF)
        else:
            units.extend(ord(char) for char in escaped or plain or words.get(word, ""))
    return b"".join(unit.to_bytes(2, "little") for unit in units).decode("utf-16-le")


def _agreement(tmp_path: Path) -> str:
    consent_path, _messages = render_setup_texts(tmp_path / "out")
    return _rtf_to_text(consent_path.read_bytes().decode("ascii"))


def _messages(tmp_path: Path) -> dict[str, str]:
    _consent, messages_path = render_setup_texts(tmp_path / "out")
    lines = messages_path.read_text(encoding="utf-8-sig").splitlines()
    return dict(line.split("=", 1) for line in lines if "=" in line and not line.startswith(";"))


def test_t060_install_texts_uses_catalog(tmp_path: Path) -> None:
    out_dir = tmp_path / "out"
    consent_path, messages_path = render_setup_texts(out_dir)

    assert consent_path == out_dir / "consent.rtf"
    assert messages_path == out_dir / "messages.iss"
    # UTF-8 with BOM is required by Inno Setup for Vietnamese diacritics.
    messages_raw = messages_path.read_bytes()
    assert messages_raw.startswith(b"\xef\xbb\xbf")

    messages_text = messages_raw.decode("utf-8-sig")
    assert "[CustomMessages]" in messages_text
    assert "OgkServiceDisplayName=" in messages_text
    assert "OgkConsentAccept=Tôi là cha mẹ hoặc người giám hộ và tôi đồng ý / " in messages_text
    assert "I am the parent or legal guardian and I agree" in messages_text
    assert "OgkDoneText=" in messages_text


def test_t116_agreement_is_ascii_rtf_without_bom(tmp_path: Path) -> None:
    consent_path, _messages = render_setup_texts(tmp_path / "out")
    raw = consent_path.read_bytes()

    assert raw.startswith(b"{\\rtf1\\ansi\\ansicpg1252\\deff0\\uc1")
    assert raw.isascii()
    assert b"Segoe UI" in raw
    assert raw.rstrip().endswith(b"}")
    assert (raw.count(b"\\b\\fs28 "), raw.count(b"\\b ")) == (2, 18)  # bold titles, bold section titles
    assert b"\\fi-" in raw and b"\\u8226?\\tab " in raw  # real bullets with a hanging indent


@pytest.mark.parametrize(
    "text",
    [
        "a\\b {c} d",
        "C:\\Program Files\\OGK\\ogk-service",
        "Tiếng Việt: đường, ữ",
        "high BMP \ufb01 and \uffe5",
        "emoji \U0001f600",
        "“quoted” …",
    ],
)
def test_t116_rtf_escape_round_trips(text: str) -> None:
    escaped = rtf_escape(text)

    assert escaped.isascii()
    assert _rtf_to_text("\\pard " + escaped + "}") == text


def test_t116_rtf_escape_units_are_signed_and_composed() -> None:
    assert rtf_escape("\uffe5") == "\\u-27?"
    assert rtf_escape("\U0001f600") == "\\u-10179?\\u-8704?"
    assert rtf_escape(unicodedata.normalize("NFD", "ệ")) == "\\u7879?"
    assert rtf_escape("a\r\nb\nc") == "a\\par\nb\\par\nc"
    assert rtf_escape("\\{}") == "\\\\\\{\\}"


def test_t116_agreement_has_every_section_in_vietnamese_then_english(tmp_path: Path) -> None:
    text = _agreement(tmp_path)
    positions: list[int] = []
    for locale in ("vi", "en"):
        tr = Translator(locale=locale)
        expected = [tr.t("installer.agreement.title")]
        for number in SECTIONS:
            title = tr.t(f"installer.agreement.s{number}_title")
            assert title.startswith(f"{number}. ")
            expected.append(title)
            expected += tr.t(f"installer.agreement.s{number}_body").split("\n")
        for part in expected:
            positions.append(text.index(part, positions[-1] if positions else 0))
    assert positions == sorted(positions)
    assert "C:\\Program Files\\OGK\\ogk-service" in text


def test_t116_retention_periods_match_the_privacy_notices(tmp_path: Path) -> None:
    text = _agreement(tmp_path)
    cases = (
        ("PRIVACY.md", r"\d+ (?:ngày|năm)", {"90 ngày", "30 ngày", "1 năm"}),
        ("docs/en/PRIVACY.md", r"\d+ (?:days?|years?)\b", {"90 days", "30 days", "1 year"}),
    )
    for notice, pattern, periods in cases:
        assert set(re.findall(pattern, text)) == periods
        content = (REPO / notice).read_text(encoding="utf-8")
        for period in periods:
            assert period in content, f"{period!r} is not in {notice}"


def test_t116_rendering_the_texts_logs_nothing(tmp_path: Path) -> None:
    with structlog.testing.capture_logs() as logs:
        render_setup_texts(tmp_path / "out")
    assert logs == []


ONE_LINE_UI = """agreement_title agreement_intro full_notice child_title child_description account_admin account_mapped
account_other account_create account_refresh bundle_title bundle_description bundle_browse please_wait ready_program
ready_data ready_account ready_server ready_no_server ready_unchanged""".split()
PARAGRAPH_UI = """child_label child_required child_invalid account_steps account_empty account_unreadable bundle_label
bundle_missing bundle_invalid bundle_found bundle_not_found bundle_needed no_server_question""".split()


def _ui_name(key: str) -> str:
    return "Ui" + "".join(word.capitalize() for word in key.split("_"))


@pytest.mark.parametrize("key", ONE_LINE_UI + PARAGRAPH_UI)
def test_t116_wizard_string_layout(tmp_path: Path, key: str) -> None:
    name = _ui_name(key)
    vi, en = (Translator(locale=loc).t(f"installer.ui.{key}").replace("\n", "%n") for loc in ("vi", "en"))

    assert (name, f"installer.ui.{key}") in WIZARD_UI_MESSAGES
    assert (name in PARAGRAPH_UI_MESSAGES) == (key in PARAGRAPH_UI)
    joiner = "%n%n" if key in PARAGRAPH_UI else " / "
    assert _messages(tmp_path)[name] == f"{vi}{joiner}{en}"
    assert vi != en


def test_t116_new_step_messages_exist_and_old_consent_keys_are_gone() -> None:
    for key in ("installer.child_disabled", "installer.child_builtin", "installer.accounts_failed"):
        vi, en = bilingual_message(key)
        assert key not in (vi, en)
        assert vi != en
    for locale in ("vi", "en"):
        path = REPO / "packages" / "ogk_core" / "ogk_core" / "locales" / f"{locale}.json"
        catalog = json.loads(path.read_text(encoding="utf-8"))
        assert not {"installer.consent.title", "installer.consent.body"} & catalog.keys()


def test_t060_bilingual_message_returns_vi_and_en() -> None:
    lines = bilingual_message("installer.conflict", reason="service_conflict")
    assert len(lines) == 2
    assert "service_conflict" in lines[0]
    assert "service_conflict" in lines[1]
    assert lines[0] != lines[1]


def test_t060_provision_seals_with_target_store(tmp_path: Path, make_bundle: Callable[..., Path]) -> None:
    bundle = make_bundle(refresh_token="secret-rt-123")
    data_dir = tmp_path / "ProgramData" / "OGK"
    data_dir.mkdir(parents=True)
    secrets = FakeSecretStore()

    validated = validate_bundle(bundle, data_dir=data_dir)
    apply_bundle(validated, data_dir=data_dir, secret_store=secrets)

    assert (data_dir / "config.toml").is_file()
    assert (data_dir / "keys.json").is_file()
    assert (data_dir / "ogk-ca.pem").is_file()
    assert secrets.load("refresh_token") == b"secret-rt-123"
    # Plaintext token must never exist in data_dir.
    assert not (data_dir / "refresh_token").exists()
    assert not (data_dir / "secrets" / "refresh_token").exists()
    # Copied config.toml must point ca_file at the installed copy inside data_dir.
    installed = tomllib.loads((data_dir / "config.toml").read_text(encoding="utf-8"))
    assert installed["ca_file"] == str(data_dir / "ogk-ca.pem")


def test_t060_bundle_rejects_missing_files(tmp_path: Path) -> None:
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    with pytest.raises(BundleError) as exc:
        validate_bundle(empty_dir, data_dir=tmp_path)
    assert exc.value.code == "bundle_missing_config"


def test_t060_setup_texts_emits_all_wizard_ui_messages(tmp_path: Path) -> None:
    """Item 22: `setup texts` emits every wizard `Ui*` string from the VI/EN catalogs."""
    _consent_path, messages_path = render_setup_texts(tmp_path / "out")
    messages_text = messages_path.read_text(encoding="utf-8-sig")
    expected_ui = (
        "UiChildTitle",
        "UiChildDescription",
        "UiChildLabel",
        "UiChildRequired",
        "UiChildInvalid",
        "UiBundleTitle",
        "UiBundleDescription",
        "UiBundleLabel",
        "UiBundleMissing",
        "UiConsentDecline",
        "UiWrongDir",
        "UiStageMissing",
        "UiStepNotRun",
        "UiStepNoResult",
        "UiStepFailedGeneric",
        "UiApplyFailedFresh",
        "UiApplyFailedUpgrade",
        "UiRollbackFailed",
        "UiFinishFailed",
        "UiRemoveAborted",
    )
    for name in expected_ui:
        assert f"\n{name}=" in messages_text, f"missing {name} in messages.iss"


def test_t060_setup_texts_emits_the_silent_install_refusal_from_the_catalogs(tmp_path: Path) -> None:
    """Review round 2, item 13: the wizard's silent-install refusal comes from the catalogs, not from ogk.iss."""
    _consent_path, messages_path = render_setup_texts(tmp_path / "out")
    lines = messages_path.read_text(encoding="utf-8-sig").splitlines()
    line = next(entry for entry in lines if entry.startswith("UiSilentRefused="))
    assert "chế độ im lặng" in line  # Vietnamese first
    assert "silent install" in line  # then English


def test_t060_consent_and_finish_texts_state_nt1_tray_suspension(tmp_path: Path) -> None:
    """Item 23: consent and finish texts must not promise an always-visible tray; state NT1 suspension."""
    consent_text = _agreement(tmp_path)
    done_line = _messages(tmp_path)["OgkDoneText"]

    assert "always visible" not in consent_text.lower()
    assert "luôn hiển thị" not in consent_text.lower()
    assert "No tray icon, no enforcement." in consent_text
    assert "Không có biểu tượng khay thì không áp dụng luật." in consent_text
    assert "suspended" in done_line.lower()
    assert "tạm ngưng" in done_line.lower()
    assert "NT1" in done_line


def test_t060_a_validated_bundle_never_prints_the_refresh_token(
    tmp_path: Path, make_bundle: Callable[..., Path]
) -> None:
    """A debug print, a pytest failure or a traceback shows `repr(...)`: the token must not be in it."""
    validated = validate_bundle(make_bundle(refresh_token="secret-token-123"), data_dir=tmp_path / "ProgramData")

    assert "secret-token-123" not in repr(validated)
    assert "secret-token-123" not in str(validated)


def test_t109_setup_texts_emits_pairing_wizard_ui_messages(tmp_path: Path) -> None:
    """T-109: `setup texts` emits the pairing wizard `Ui*` strings from both catalogs."""
    _consent_path, messages_path = render_setup_texts(tmp_path / "out")
    messages_text = messages_path.read_text(encoding="utf-8-sig")
    expected_ui = (
        "UiModeTitle",
        "UiModeDescription",
        "UiModeUpdate",
        "UiPairAgain",
        "UiAddChild",
        "UiCodeTitle",
        "UiCodeDescription",
        "UiCodeLabel",
        "UiCodeMalformed",
        "UiPairRetry",
        "UiPairGiveUp",
    )
    for name in expected_ui:
        assert f"\n{name}=" in messages_text, f"missing {name} in messages.iss"
