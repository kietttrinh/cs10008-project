"""TDD tests for `setup texts` and provisioning bundle handling (T-060, T-116).

Owner: SV-Client · Task: T-060, T-116
"""

from __future__ import annotations

import json
import re
import tomllib
import unicodedata
from collections import Counter
from collections.abc import Callable
from itertools import pairwise
from pathlib import Path

import pytest
import structlog
from ogk_agent.platform.fake.secrets import FakeSecretStore
from ogk_agent.setup.bundle import BundleError, apply_bundle, validate_bundle
from ogk_agent.setup.notice_rtf import notice_to_rtf, rtf_escape
from ogk_agent.setup.texts import (
    WIZARD_UI_MESSAGES,
    bilingual_message,
    render_setup_texts,
)
from ogk_core.i18n import Translator

REPO = Path(__file__).resolve().parents[4]
SECTIONS = range(1, 10)
LOCALES = ("vi", "en")


def _rtf_to_text(rtf: str) -> str:
    """Decode what `setup texts` writes: escapes, `\\uN?` units, `\\par`, bullets; other control words go."""
    body = rtf[rtf.index("\\pard") :].rstrip().removesuffix("}")
    units: list[int] = []
    token = re.compile(r"\\u(-?\d+)\?|\\([\\{}])|\\([a-z]+)(-?\d+)? ?|[\r\n{}]|(.)", re.S)
    words = {"par": "\n", "tab": "\t"}
    for code, escaped, word, _number, plain in token.findall(body):
        if code:
            units.append(int(code) & 0xFFFF)
        else:
            units.extend(ord(char) for char in escaped or plain or words.get(word, ""))
    return b"".join(unit.to_bytes(2, "little") for unit in units).decode("utf-16-le")


def _parts(tmp_path: Path, locale: str) -> list[str]:
    """The box of one language: the short agreement, then the full notice."""
    render_setup_texts(tmp_path / "out", REPO)
    rtf = (tmp_path / "out" / f"consent_{locale}.rtf").read_bytes().decode("ascii")
    return _rtf_to_text(rtf).split("_" * 40)


def _messages(tmp_path: Path, locale: str) -> dict[str, str]:
    render_setup_texts(tmp_path / "out", REPO)
    lines = (tmp_path / "out" / "messages.iss").read_text(encoding="utf-8-sig").splitlines()
    return dict(line.removeprefix(f"{locale}.").split("=", 1) for line in lines if line.startswith(f"{locale}."))


def test_t060_install_texts_uses_catalog(tmp_path: Path) -> None:
    out_dir = tmp_path / "out"
    render_setup_texts(out_dir, REPO)

    # UTF-8 with BOM is required by Inno Setup for Vietnamese diacritics.
    raw = (out_dir / "messages.iss").read_bytes()
    assert raw.startswith(b"\xef\xbb\xbf")
    text = raw.decode("utf-8-sig")
    assert text.index("[CustomMessages]") < text.index("[Messages]")
    vi, en = (_messages(tmp_path, locale) for locale in LOCALES)
    assert vi.keys() == en.keys()
    assert (vi["OgkLanguage"], en["OgkLanguage"]) == ("vi", "en")
    assert vi["OgkConsentAccept"] == "Tôi là cha mẹ hoặc người giám hộ và tôi đồng ý"
    assert en["OgkConsentAccept"] == "I am the parent or legal guardian and I agree"


def test_t116_setup_buttons_and_pages_follow_the_language(tmp_path: Path) -> None:
    vi, en = (_messages(tmp_path, locale) for locale in LOCALES)
    assert (vi["ButtonNext"], en["ButtonNext"]) == ("&Tiếp >", "&Next >")
    assert vi["ConfirmUninstall"] == "Bạn có chắc muốn gỡ hoàn toàn %1 khỏi máy này?"  # Inno fills in %1
    assert "%n%n" in vi["ExitSetupMessage"]


@pytest.mark.parametrize("locale", LOCALES)
def test_t116_agreement_is_ascii_rtf_without_bom(tmp_path: Path, locale: str) -> None:
    render_setup_texts(tmp_path / "out", REPO)
    raw = (tmp_path / "out" / f"consent_{locale}.rtf").read_bytes()

    assert raw.startswith(b"{\\rtf1\\ansi\\ansicpg1252\\deff0\\uc1")
    assert raw.isascii()
    assert b"Segoe UI" in raw
    assert raw.rstrip().endswith(b"}")
    assert raw.count(b"\\b\\fs28 ") == 2  # the titles of the agreement and of the notice
    assert raw.count(b"{") - raw.count(b"\\{") == raw.count(b"}") - raw.count(b"\\}")  # every group is closed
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


@pytest.mark.parametrize("locale", LOCALES)
def test_t116_agreement_has_every_section_in_order_and_one_language(tmp_path: Path, locale: str) -> None:
    text = _parts(tmp_path, locale)[0]
    tr = Translator(locale=locale)
    expected = [tr.t("installer.agreement.title")]
    for number in SECTIONS:
        title = tr.t(f"installer.agreement.s{number}_title")
        assert title.startswith(f"{number}. ")
        expected += [title, *tr.t(f"installer.agreement.s{number}_body").split("\n")]
    position = 0
    for part in expected:
        position = text.index(part, position)
    other = Translator(locale="en" if locale == "vi" else "vi")
    assert other.t("installer.agreement.title") not in text


def _words(text: str) -> list[str]:
    return re.findall(r"\w+", unicodedata.normalize("NFC", text))


@pytest.mark.parametrize(("locale", "notice"), [("vi", "PRIVACY.md"), ("en", "docs/en/PRIVACY.md")])
def test_t116_box_holds_every_word_of_the_full_notice(tmp_path: Path, locale: str, notice: str) -> None:
    """A parent agrees to the whole notice, so the renderer must not drop a cell or a line of it."""
    markdown = re.sub(r"<!--.*?-->|[*`]", "", (REPO / notice).read_text(encoding="utf-8"))
    shown = _parts(tmp_path, locale)[1]

    assert not Counter(_words(markdown)) - Counter(_words(shown)) - Counter(_header_words(markdown))
    assert "**" not in shown and "`" not in shown and "|" not in shown and "sha256:" not in shown


def _header_words(markdown: str) -> list[str]:
    """The name of a table's first column is not shown: its cells are the bullets."""
    lines = markdown.splitlines()
    return [
        word
        for line, following in pairwise(lines)
        if line.startswith("|") and following.startswith("|--")
        for word in _words(line.split("|")[1])
    ]


def test_t116_notice_markdown_becomes_readable_text() -> None:
    markdown = "# T\n> q\n>\n| A | B |\n|---|---|\n| `p\\<id>` | **x** 90\\* |\n- *(n)* item\n"

    assert _rtf_to_text(notice_to_rtf(markdown) + "}") == "T\nq\n•\tp\\<id>\nB: x 90*\n•\t(n) item\n"


def test_t116_notice_heading_stays_bold_to_its_end() -> None:
    assert "\\b0" not in notice_to_rtf("## What OGK **NEVER** collects")


def test_t116_texts_fail_without_the_notice(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        render_setup_texts(tmp_path / "out", tmp_path)


def test_t116_retention_periods_match_the_privacy_notices(tmp_path: Path) -> None:
    cases = (
        ("vi", "PRIVACY.md", r"\d+ (?:ngày|năm)", {"90 ngày", "30 ngày", "1 năm"}),
        ("en", "docs/en/PRIVACY.md", r"\d+ (?:days?|years?)\b", {"90 days", "30 days", "1 year"}),
    )
    for locale, notice, pattern, periods in cases:
        assert set(re.findall(pattern, _parts(tmp_path, locale)[0])) == periods
        content = (REPO / notice).read_text(encoding="utf-8")
        for period in periods:
            assert period in content, f"{period!r} is not in {notice}"


def test_t116_rendering_the_texts_logs_nothing(tmp_path: Path) -> None:
    with structlog.testing.capture_logs() as logs:
        render_setup_texts(tmp_path / "out", REPO)
    assert logs == []


def test_t116_wizard_strings_are_never_two_languages_in_one(tmp_path: Path) -> None:
    for locale in LOCALES:
        messages = _messages(tmp_path, locale)
        for name, key in WIZARD_UI_MESSAGES:
            assert messages[name] == Translator(locale=locale).t(key).replace("\n", "%n"), name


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
    messages = _messages(tmp_path, "vi")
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
        assert messages.get(name), f"missing {name} in messages.iss"


def test_t060_setup_texts_emits_the_silent_install_refusal_from_the_catalogs(tmp_path: Path) -> None:
    """Review round 2, item 13: the wizard's silent-install refusal comes from the catalogs, not from ogk.iss."""
    assert "chế độ im lặng" in _messages(tmp_path, "vi")["UiSilentRefused"]
    assert "silent install" in _messages(tmp_path, "en")["UiSilentRefused"]


def test_t060_consent_and_finish_texts_state_nt1_tray_suspension(tmp_path: Path) -> None:
    """Item 23: consent and finish texts must not promise an always-visible tray; state NT1 suspension."""
    vi, en = (_parts(tmp_path, locale)[0] for locale in LOCALES)
    done_vi, done_en = (_messages(tmp_path, locale)["OgkDoneText"] for locale in LOCALES)

    assert "always visible" not in en.lower()
    assert "luôn hiển thị" not in vi.lower()
    assert "No tray icon, no enforcement." in en
    assert "Không có biểu tượng khay thì không áp dụng luật." in vi
    assert "suspended" in done_en.lower() and "NT1" in done_en
    assert "tạm ngưng" in done_vi.lower() and "NT1" in done_vi


def test_t060_a_validated_bundle_never_prints_the_refresh_token(
    tmp_path: Path, make_bundle: Callable[..., Path]
) -> None:
    """A debug print, a pytest failure or a traceback shows `repr(...)`: the token must not be in it."""
    validated = validate_bundle(make_bundle(refresh_token="secret-token-123"), data_dir=tmp_path / "ProgramData")

    assert "secret-token-123" not in repr(validated)
    assert "secret-token-123" not in str(validated)


def test_t109_setup_texts_emits_pairing_wizard_ui_messages(tmp_path: Path) -> None:
    """T-109: `setup texts` emits the pairing wizard `Ui*` strings from both catalogs."""
    messages = _messages(tmp_path, "vi")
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
        assert messages.get(name), f"missing {name} in messages.iss"
