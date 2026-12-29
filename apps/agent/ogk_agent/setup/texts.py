"""Catalog text rendering for `ogk-service.exe setup texts` and setup CLI output.

Generates one agreement per language and `messages.iss` (Inno Setup `[CustomMessages]` and `[Messages]`) from
the shared VI/EN catalogs in `ogk_core.locales`. Running this command from the
frozen executable at build time also proves that Babel and the locale files were
bundled correctly (spec §0b, §2.1).

Owner: SV-Client · Task: T-060, T-116
"""

from __future__ import annotations

from pathlib import Path

from ogk_core.i18n import Translator

from ogk_agent.setup.notice_rtf import notice_to_rtf, rtf_escape

_AGREEMENT_SECTIONS = range(1, 10)
# `\uc1` says that one plain character (the "?") follows every `\uN` as its fallback.
_RTF_HEADER = "{\\rtf1\\ansi\\ansicpg1252\\deff0\\uc1{\\fonttbl{\\f0\\fnil\\fcharset0 Segoe UI;}}\n\\f0\\fs20\n"
# The languages of the wizard, each with its full notice.
_NOTICE_FILES = {"vi": "PRIVACY.md", "en": "docs/en/PRIVACY.md"}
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


def _build_agreement_rtf(tr: Translator, notice: str) -> str:
    """Everything the parent agrees to, in one box and one language: the short agreement, then the full notice."""
    return _RTF_HEADER + _rtf_agreement_part(tr) + _RTF_RULE + notice_to_rtf(notice) + "}\n"


# Mapping from Inno Setup `[CustomMessages]` `Ui*` names to `installer.ui.*` catalog keys.
# `UiSilentRefused` is rendered here too: the `#include` of `messages.iss` is compiled into the installer before
# `InitializeSetup` (which shows it) runs, so no inline copy is needed in `ogk.iss`.
WIZARD_UI_MESSAGES: tuple[tuple[str, str], ...] = (
    ("UiAgreementTitle", "installer.ui.agreement_title"),
    ("UiAgreementIntro", "installer.ui.agreement_intro"),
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
    ("UiAccountHelp", "installer.ui.account_help"),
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

# Inno Setup has no official Vietnamese file, so its own buttons and pages that a parent meets are in our catalogs too.
INNO_MESSAGES: tuple[tuple[str, str], ...] = (
    ("SetupAppTitle", "installer.inno.setup_app_title"),
    ("SetupWindowTitle", "installer.inno.setup_window_title"),
    ("UninstallAppTitle", "installer.inno.uninstall_app_title"),
    ("UninstallAppFullTitle", "installer.inno.uninstall_app_full_title"),
    ("InformationTitle", "installer.inno.information_title"),
    ("ConfirmTitle", "installer.inno.confirm_title"),
    ("ErrorTitle", "installer.inno.error_title"),
    ("SelectLanguageTitle", "installer.inno.select_language_title"),
    ("SelectLanguageLabel", "installer.inno.select_language_label"),
    ("ExitSetupTitle", "installer.inno.exit_setup_title"),
    ("ExitSetupMessage", "installer.inno.exit_setup_message"),
    ("ButtonBack", "installer.inno.button_back"),
    ("ButtonNext", "installer.inno.button_next"),
    ("ButtonInstall", "installer.inno.button_install"),
    ("ButtonOK", "installer.inno.button_ok"),
    ("ButtonCancel", "installer.inno.button_cancel"),
    ("ButtonYes", "installer.inno.button_yes"),
    ("ButtonNo", "installer.inno.button_no"),
    ("ButtonFinish", "installer.inno.button_finish"),
    ("ButtonNewFolder", "installer.inno.button_new_folder"),
    ("BrowseDialogTitle", "installer.inno.browse_dialog_title"),
    ("ClickNext", "installer.inno.click_next"),
    ("WizardReady", "installer.inno.wizard_ready"),
    ("ReadyLabel1", "installer.inno.ready_label1"),
    ("ReadyLabel2a", "installer.inno.ready_label2a"),
    ("ReadyLabel2b", "installer.inno.ready_label2b"),
    ("WizardPreparing", "installer.inno.wizard_preparing"),
    ("PreparingDesc", "installer.inno.preparing_desc"),
    ("CannotContinue", "installer.inno.cannot_continue"),
    ("WizardInstalling", "installer.inno.wizard_installing"),
    ("InstallingLabel", "installer.inno.installing_label"),
    ("StatusCreateDirs", "installer.inno.status_create_dirs"),
    ("StatusExtractFiles", "installer.inno.status_extract_files"),
    ("StatusSavingUninstall", "installer.inno.status_saving_uninstall"),
    ("StatusRunProgram", "installer.inno.status_run_program"),
    ("StatusRollback", "installer.inno.status_rollback"),
    ("FinishedHeadingLabel", "installer.inno.finished_heading_label"),
    ("ClickFinish", "installer.inno.click_finish"),
    ("ConfirmUninstall", "installer.inno.confirm_uninstall"),
    ("WizardUninstalling", "installer.inno.wizard_uninstalling"),
    ("UninstallStatusLabel", "installer.inno.uninstall_status_label"),
    ("StatusUninstalling", "installer.inno.status_uninstalling"),
    ("UninstalledAll", "installer.inno.uninstalled_all"),
    ("UninstalledMost", "installer.inno.uninstalled_most"),
)


def _message_lines(tr: Translator) -> tuple[list[str], list[str]]:
    """One language of the wizard: our `[CustomMessages]` and Inno's own `[Messages]`, as `vi.Name=text` lines."""
    pairs = [
        ("OgkLanguage", tr.locale),
        ("OgkConsentAccept", tr.t("installer.consent.confirm_prompt")),
        ("OgkDoneText", tr.t("installer.done")),
        *((name, tr.t(key)) for name, key in WIZARD_UI_MESSAGES),
    ]
    own = [f"{tr.locale}.{name}={_inno_escape(value)}" for name, value in pairs]
    # Inno writes the program name where the text has %1.
    inno = [
        f"{tr.locale}.{name}={_inno_escape(tr.t(key, name='<1>')).replace('<1>', '%1')}" for name, key in INNO_MESSAGES
    ]
    return own, inno


def _build_messages_iss() -> str:
    """Build the Inno Setup include file from both catalogs."""
    parts = [_message_lines(Translator(locale=locale)) for locale in _NOTICE_FILES]
    lines = ["; Generated by ogk-service.exe setup texts — do not edit by hand.", "[CustomMessages]"]
    lines += [line for own, _inno in parts for line in own]
    lines += ["", "[Messages]"]
    lines += [line for _own, inno in parts for line in inno]
    return "\n".join(lines) + "\n"


def render_setup_texts(out_dir: Path, notices: Path) -> None:
    """Write `consent_vi.rtf`, `consent_en.rtf` and `messages.iss` into `out_dir`.

    `notices` is the folder with `PRIVACY.md` and `docs/en/PRIVACY.md`; a missing file is an error, because the
    agreement promises the full text.
    The agreement is pure ASCII without a BOM, because the licence page detects RTF by its first bytes.
    `messages.iss` needs UTF-8 with BOM (`utf-8-sig`) so Inno Setup 6 decodes Vietnamese diacritics
    regardless of the Windows system code page.

    Owner: SV-Client · Task: T-060, T-116
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    for locale, notice in _NOTICE_FILES.items():
        agreement = _build_agreement_rtf(Translator(locale=locale), (notices / notice).read_text(encoding="utf-8"))
        (out_dir / f"consent_{locale}.rtf").write_bytes(agreement.encode("ascii"))
    (out_dir / "messages.iss").write_text(_build_messages_iss(), encoding="utf-8-sig")
