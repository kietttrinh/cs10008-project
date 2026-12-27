"""Catalog text rendering for `ogk-service.exe setup texts` and setup CLI output.

Generates `consent.rtf` and `messages.iss` (Inno Setup `[CustomMessages]`) from
the shared VI/EN catalogs in `ogk_core.locales`. Running this command from the
frozen executable at build time also proves that Babel and the locale files were
bundled correctly (spec §0b, §2.1).

Owner: SV-Client · Task: T-060, T-116
"""

from __future__ import annotations

import unicodedata
from pathlib import Path

from ogk_core.i18n import Translator

_AGREEMENT_SECTIONS = range(1, 10)
# `\uc1` says that one plain character (the "?") follows every `\uN` as its fallback.
_RTF_HEADER = "{\\rtf1\\ansi\\ansicpg1252\\deff0\\uc1{\\fonttbl{\\f0\\fnil\\fcharset0 Segoe UI;}}\n\\f0\\fs20\n"
_RTF_RULE = "\\pard\\qc\\sb120\\sa120 " + "_" * 40 + "\\par\n"


def bilingual_message(key: str, **params: object) -> list[str]:
    """Render `key` in Vietnamese first, then English, using named parameters.

    Owner: SV-Client · Task: T-060
    """
    tr_vi = Translator(locale="vi")
    tr_en = Translator(locale="en")
    return [tr_vi.t(key, **params), tr_en.t(key, **params)]


def _inno_escape(text: str) -> str:
    """Escape a string for an Inno Setup `[CustomMessages]` single-line value.

    Inno Setup interprets `%n` as a newline and `%%` as a literal percent sign.
    """
    return text.replace("%", "%%").replace("\r\n", "%n").replace("\n", "%n")


def rtf_escape(text: str) -> str:
    """Turn any text into pure-ASCII RTF, so no system code page can garble Vietnamese.

    RTF counts in signed 16-bit UTF-16 units, so a character above U+FFFF becomes a surrogate pair.

    Owner: SV-Client · Task: T-116
    """
    out: list[str] = []
    for char in unicodedata.normalize("NFC", text.replace("\r\n", "\n")):
        if char in "\\{}":
            out.append(f"\\{char}")
        elif char == "\n":
            out.append("\\par\n")
        elif " " <= char <= "~":
            out.append(char)
        else:
            raw = char.encode("utf-16-le")
            for start in range(0, len(raw), 2):
                out.append(f"\\u{int.from_bytes(raw[start : start + 2], 'little', signed=True)}?")
    return "".join(out)


def _rtf_agreement_part(tr: Translator) -> str:
    """One language of the agreement: bold titles, one bulleted paragraph per line with a hanging indent."""
    title = rtf_escape(tr.t("installer.agreement.title"))
    parts = [f"\\pard\\sa120\\b\\fs28 {title}\\b0\\fs20\\par\n"]
    for number in _AGREEMENT_SECTIONS:
        heading = rtf_escape(tr.t(f"installer.agreement.s{number}_title"))
        parts.append(f"\\pard\\keepn\\sb120\\sa60\\b {heading}\\b0\\par\n")
        for line in tr.t(f"installer.agreement.s{number}_body").split("\n"):
            parts.append(f"\\pard\\fi-240\\li360\\tx360\\sa40\\u8226?\\tab {rtf_escape(line)}\\par\n")
    return "".join(parts)


def _build_agreement_rtf(tr_vi: Translator, tr_en: Translator) -> str:
    """The parent agreement the wizard shows before anything changes: Vietnamese, a rule, then English."""
    return _RTF_HEADER + _rtf_agreement_part(tr_vi) + _RTF_RULE + _rtf_agreement_part(tr_en) + "}\n"


# Mapping from Inno Setup `[CustomMessages]` `Ui*` names to `installer.ui.*` catalog keys.
# `UiSilentRefused` is rendered here too: the `#include` of `messages.iss` is compiled into the installer before
# `InitializeSetup` (which shows it) runs, so no inline copy is needed in `ogk.iss`.
WIZARD_UI_MESSAGES: tuple[tuple[str, str], ...] = (
    ("UiAgreementTitle", "installer.ui.agreement_title"),
    ("UiAgreementIntro", "installer.ui.agreement_intro"),
    ("UiFullNotice", "installer.ui.full_notice"),
    ("UiChildTitle", "installer.ui.child_title"),
    ("UiChildDescription", "installer.ui.child_description"),
    ("UiChildLabel", "installer.ui.child_label"),
    ("UiChildRequired", "installer.ui.child_required"),
    ("UiChildInvalid", "installer.ui.child_invalid"),
    ("UiAccountAdmin", "installer.ui.account_admin"),
    ("UiAccountMapped", "installer.ui.account_mapped"),
    ("UiAccountOther", "installer.ui.account_other"),
    ("UiAccountCreate", "installer.ui.account_create"),
    ("UiAccountRefresh", "installer.ui.account_refresh"),
    ("UiAccountSteps", "installer.ui.account_steps"),
    ("UiAccountEmpty", "installer.ui.account_empty"),
    ("UiAccountUnreadable", "installer.ui.account_unreadable"),
    ("UiBundleTitle", "installer.ui.bundle_title"),
    ("UiBundleDescription", "installer.ui.bundle_description"),
    ("UiBundleLabel", "installer.ui.bundle_label"),
    ("UiBundleMissing", "installer.ui.bundle_missing"),
    ("UiBundleInvalid", "installer.ui.bundle_invalid"),
    ("UiBundleBrowse", "installer.ui.bundle_browse"),
    ("UiBundleFound", "installer.ui.bundle_found"),
    ("UiBundleNotFound", "installer.ui.bundle_not_found"),
    ("UiBundleNeeded", "installer.ui.bundle_needed"),
    ("UiNoServerQuestion", "installer.ui.no_server_question"),
    ("UiPleaseWait", "installer.ui.please_wait"),
    ("UiReadyProgram", "installer.ui.ready_program"),
    ("UiReadyData", "installer.ui.ready_data"),
    ("UiReadyAccount", "installer.ui.ready_account"),
    ("UiReadyServer", "installer.ui.ready_server"),
    ("UiReadyNoServer", "installer.ui.ready_no_server"),
    ("UiReadyUnchanged", "installer.ui.ready_unchanged"),
    ("UiModeTitle", "installer.ui.mode_title"),
    ("UiModeDescription", "installer.ui.mode_description"),
    ("UiModeUpdate", "installer.ui.mode_update"),
    ("UiPairAgain", "installer.ui.pair_again"),
    ("UiAddChild", "installer.ui.add_child"),
    ("UiAddChildFailed", "installer.ui.add_child_failed"),
    ("UiCodeTitle", "installer.ui.code_title"),
    ("UiCodeDescription", "installer.ui.code_description"),
    ("UiCodeLabel", "installer.ui.code_label"),
    ("UiCodeMalformed", "installer.pair.code_malformed"),
    ("UiPairRetry", "installer.ui.pair_retry"),
    ("UiPairGiveUp", "installer.ui.pair_give_up"),
    ("UiConsentDecline", "installer.ui.consent_decline"),
    ("UiWrongDir", "installer.ui.wrong_dir"),
    ("UiStageMissing", "installer.ui.stage_missing"),
    ("UiStepNotRun", "installer.ui.step_not_run"),
    ("UiStepNoResult", "installer.ui.step_no_result"),
    ("UiStepFailedGeneric", "installer.ui.step_failed_generic"),
    ("UiApplyFailedFresh", "installer.ui.apply_failed_fresh"),
    ("UiApplyFailedUpgrade", "installer.ui.apply_failed_upgrade"),
    ("UiRollbackFailed", "installer.ui.rollback_failed"),
    ("UiFinishFailed", "installer.ui.finish_failed"),
    ("UiRemoveAborted", "installer.ui.remove_aborted"),
    ("UiSilentRefused", "installer.ui.silent_refused"),
)

# Which of them are rendered as two paragraphs (Vietnamese, blank line, English). Labels, errors, questions and steps
# are too long for one "vi / en" line; page titles, page descriptions, buttons and row reasons have only one line.
PARAGRAPH_UI_MESSAGES: tuple[str, ...] = (
    "UiChildLabel",
    "UiChildRequired",
    "UiChildInvalid",
    "UiAccountSteps",
    "UiAccountEmpty",
    "UiAccountUnreadable",
    "UiBundleLabel",
    "UiBundleMissing",
    "UiBundleInvalid",
    "UiBundleFound",
    "UiBundleNotFound",
    "UiBundleNeeded",
    "UiNoServerQuestion",
)


def _ui_value(name: str, key: str, tr_vi: Translator, tr_en: Translator) -> str:
    """Join both languages of one wizard string in the layout its place on the page allows."""
    joiner = "\n\n" if name in PARAGRAPH_UI_MESSAGES else " / "
    return f"{tr_vi.t(key)}{joiner}{tr_en.t(key)}"


def _build_messages_iss(tr_vi: Translator, tr_en: Translator) -> str:
    """Build the Inno Setup `[CustomMessages]` include file from both catalogs."""
    pairs = [
        ("OgkServiceDisplayName", f"{tr_vi.t('service.display_name')} / {tr_en.t('service.display_name')}"),
        ("OgkServiceDescription", f"{tr_vi.t('service.description')} / {tr_en.t('service.description')}"),
        (
            "OgkConsentAccept",
            f"{tr_vi.t('installer.consent.confirm_prompt')} / {tr_en.t('installer.consent.confirm_prompt')}",
        ),
        ("OgkDoneText", f"{tr_vi.t('installer.done')}\n\n{tr_en.t('installer.done')}"),
        (
            "OgkUninstallDoneText",
            f"{tr_vi.t('installer.uninstall.done')}\n\n{tr_en.t('installer.uninstall.done')}",
        ),
        ("OgkPreflightOk", f"{tr_vi.t('installer.preflight_ok')} / {tr_en.t('installer.preflight_ok')}"),
        *((name, _ui_value(name, key, tr_vi, tr_en)) for name, key in WIZARD_UI_MESSAGES),
    ]
    lines = ["; Generated by ogk-service.exe setup texts — do not edit by hand.", "[CustomMessages]"]
    for name, value in pairs:
        lines.append(f"{name}={_inno_escape(value)}")
    return "\n".join(lines) + "\n"


def render_setup_texts(out_dir: Path) -> tuple[Path, Path]:
    """Write `consent.rtf` and `messages.iss` into `out_dir`.

    The agreement is pure ASCII without a BOM, because the licence page detects RTF by its first bytes.
    `messages.iss` needs UTF-8 with BOM (`utf-8-sig`) so Inno Setup 6 decodes Vietnamese diacritics
    regardless of the Windows system code page.

    Owner: SV-Client · Task: T-060, T-116
    """
    tr_vi = Translator(locale="vi")
    tr_en = Translator(locale="en")
    out_dir.mkdir(parents=True, exist_ok=True)

    consent_path = out_dir / "consent.rtf"
    messages_path = out_dir / "messages.iss"
    consent_path.write_bytes(_build_agreement_rtf(tr_vi, tr_en).encode("ascii"))
    messages_path.write_text(_build_messages_iss(tr_vi, tr_en), encoding="utf-8-sig")
    return consent_path, messages_path
