"""T-109 stage 1: text checks of the pairing wizard flow in `installer/ogk.iss`.

Inno Setup runs only on Windows, so these tests inspect the script text to verify
the pairing flow rules: connection-folder detection, installed-PC mode choice,
code-page validation matching `normalize_enroll_code`, the preflight of the folder,
file-based `setup pair` invocation with `finally` cleanup, and the retry loop.

Owner: SV-Client · Task: T-109
"""

from __future__ import annotations

import re
from pathlib import Path

from ogk_core.protocol.messages import CROCKFORD_ALPHABET

ISS = Path(__file__).resolve().parents[2] / "installer" / "ogk.iss"


def _text() -> str:
    return ISS.read_text(encoding="utf-8-sig")


def _code_lines() -> list[str]:
    """Return script lines with comments (`;` and `//`) stripped."""
    return [line for line in _text().splitlines() if not line.lstrip().startswith((";", "//"))]


def _body(name: str) -> str:
    """Return one Pascal procedure or function body up to the next top-level declaration."""
    code = "\n".join(_code_lines())
    match = re.search(rf"^(?:procedure|function) {name}\b.*?(?=^(?:procedure|function) |\Z)", code, re.S | re.M)
    assert match is not None, f"{name} not found in ogk.iss"
    return match.group(0)


def test_t109_iss_connection_folder_is_config_without_keys() -> None:
    """A connection folder has config.toml and no keys.json; a developer bundle has both."""
    assert r"FileExists(Folder + '\keys.json')" in _body("IsDeveloperBundle")
    # `setup describe-connection` reads config.toml; only a folder it accepts becomes a connection folder.
    leave = _body("LeaveFolderPage")
    assert leave.index("DescribeFolder(") < leave.index("ConnectionChosen := True")


def test_t109_iss_installed_pc_mode_page_has_update_default_and_pair_again() -> None:
    """Installed PCs see a mode choice before the folder page; fresh PCs skip it."""
    init = _body("InitializeWizard")
    assert "CreateInputOptionPage(wpLicense" in init
    assert "ModePage.Add(CustomMessage('UiModeUpdate'))" in init
    assert "ModePage.Add(CustomMessage('UiPairAgain'))" in init
    assert "ModePage.SelectedValueIndex := 0" in init
    # Page order: license -> ModePage -> ChildPage -> BundlePage -> CodePage.
    assert init.index("ModePage :=") < init.index("ChildPage :=")
    assert init.index("ChildPage :=") < init.index("BundlePage :=")
    assert init.index("BundlePage :=") < init.index("CodePage :=")


def test_t109_iss_skip_rules_hide_mode_on_fresh_and_folder_code_on_update() -> None:
    """Fresh PCs skip ModePage; Update skips BundlePage and CodePage; dev bundles skip CodePage."""
    skip = _body("ShouldSkipPage")
    assert "ModePage.ID" in skip
    assert "BundlePage.ID" in skip
    assert "CodePage.ID" in skip
    assert "WasInstalled" in skip
    assert "IsUpdateOnly" in skip
    assert "IsConnectionFolder" in skip

    update_only = _body("IsUpdateOnly")
    assert "WasInstalled" in update_only
    assert "ModePage.SelectedValueIndex = 0" in update_only


def test_t109_iss_code_page_validates_like_normalize_enroll_code() -> None:
    """The code page checks case, surrounding spaces, optional middle hyphen, and Crockford+look-alikes."""
    code = "\n".join(_code_lines())
    # Allowed characters = Crockford Base32 + look-alikes I, L, O (U is rejected).
    expected_chars = "".join(sorted(set(CROCKFORD_ALPHABET + "ILO")))
    assert f"ENROLL_CODE_CHARS = '{expected_chars}'" in code

    validator = _body("IsValidEnrollCode")
    assert "Uppercase(Trim(" in validator
    assert "Length(Code) = 9" in validator
    assert "Code[5] = '-'" in validator
    assert "Delete(Code, 5, 1)" in validator
    assert "Length(Code) <> 8" in validator
    assert "ENROLL_CODE_CHARS" in validator

    next_click = _body("NextButtonClick")
    assert "CodePage.ID" in next_click
    assert "IsValidEnrollCode" in next_click
    assert "UiCodeMalformed" in next_click


def test_t109_iss_preflight_checks_the_connection_folder() -> None:
    """The folder is checked before the service is stopped and before files are copied; `apply` has no such flag."""
    prepare = _body("PrepareToInstall")
    connection = prepare.index(""" --connection="' + BundleFolder""")
    assert prepare.index("if IsConnectionFolder then") < connection < prepare.index("RunSetupStep(StageExe, Preflight")
    assert connection < prepare.index("setup stop")
    args_body = _body("ChildArguments")
    assert "not IsConnectionFolder" in args_body and "--connection" not in args_body
    # Update-only mode must also drop any folder typed before going Back.
    assert "IsUpdateOnly" in _body("BundleFolder")


def test_t109_iss_the_kind_of_folder_is_decided_once() -> None:
    """The disk is read when the page is left; a file added later cannot turn pairing into a developer bundle."""
    code = "\n".join(_code_lines())
    assert code.count("ConnectionChosen := True") == 1
    leave = _body("LeaveFolderPage")
    assert leave.count("IsDeveloperBundle(") == 1
    assert leave.index("ConnectionChosen := False") < leave.index("IsDeveloperBundle(")
    assert leave.index("IsDeveloperBundle(") < leave.index("ConnectionChosen := True")
    reader = _body("IsConnectionFolder")
    assert "FileExists" not in reader
    # The answer of an earlier choice must not count after Back and "Update" or "Add a child" (no folder there).
    assert "ConnectionChosen and (BundleFolder <> '')" in reader


def test_t109_iss_pair_again_needs_a_folder() -> None:
    """With no folder `setup apply` would keep the old credentials and the wizard would say "done"."""
    again = _body("IsPairAgain")
    assert "WasInstalled" in again and "ModePage.SelectedValueIndex = 1" in again
    empty = _body("LeaveWithoutFolder")
    refused, question = empty.split("UiBundleNeeded", 1)
    assert "if IsPairAgain then" in refused and "IDYES" not in refused
    assert "UiNoServerQuestion" in question  # a fresh PC may still leave it empty


def test_t109_iss_pair_again_with_a_developer_bundle_replaces_the_enrollment() -> None:
    """Without `--reprovision` the installed enrollment wins and the chosen bundle is ignored."""
    apply = _body("ApplyInstall")
    branch = apply[apply.index("else if IsConnectionFolder") : apply.index("if Code = 0 then\n  begin\n    if Last")]
    assert re.search(r"if IsPairAgain then\s+ApplyParams := ApplyParams \+ ' --reprovision';", branch)
    # `setup preflight` shares ChildArguments and does not know this flag.
    assert "--reprovision" not in _body("ChildArguments") + _body("PrepareToInstall")


def test_t109_iss_pair_step_passes_files_not_secrets_and_deletes_in_finally() -> None:
    """`setup pair` receives file paths in {tmp}, writes UTF-8, and deletes both files in `finally`."""
    pair = _body("RunPairAttempt")
    assert "setup pair" in pair
    assert "--child=" in pair
    assert "--connection=" in pair
    assert "--code-file=" in pair
    assert "{tmp}\\" in pair
    assert "Utf8Encode" in pair
    assert "SaveStringToFile" in pair
    # Neither the code value nor the account value may appear in RunSetupStep parameters.
    step_line = next(line for line in pair.splitlines() if "RunSetupStep(" in line)
    assert "PairCode" not in step_line
    assert "ChildPage" not in step_line
    assert "CodePage" not in step_line
    # Both temp files must be deleted inside a `finally` block.
    assert re.search(r"\btry\b.*RunSetupStep.*\bfinally\b", pair, re.S)
    finally_part = pair[pair.index("finally") :]
    assert "DeleteFile(ChildFile)" in finally_part
    assert "DeleteFile(CodeFile)" in finally_part


def test_t109_iss_retry_loop_prompts_with_step_text_and_keeps_apply_failed_semantics() -> None:
    """Pairing retries on failure, shows step text, validates new codes, and preserves ApplyFailed rules."""
    retry = _body("PairWithRetry")
    assert "RunPairAttempt" in retry
    assert "FailureMessage(Result, StepText)" in retry
    assert "PromptForRetryCode" in retry
    assert "IsValidEnrollCode" in retry
    assert "UiCodeMalformed" in retry

    prompt = _body("PromptForRetryCode")
    assert "CreateCustomForm" in prompt
    assert "UiCodeTitle" in prompt
    assert "UiCodeLabel" in prompt
    assert "UiPairRetry" in prompt
    assert "UiPairGiveUp" in prompt
    assert "ShowModal" in prompt
    assert "finally" in prompt
    assert "Form.Free" in prompt

    apply = _body("ApplyInstall")
    assert "if IsConnectionFolder then" in apply
    assert "PairWithRetry(StepText)" in apply
    assert "setup apply" in apply
    # A retry that succeeds returns 0 and exits before ApplyFailed := True.
    assert apply.index("if Code = 0 then") < apply.index("ApplyFailed := True")


def test_the_retry_form_compiles_on_both_forms_of_create_custom_form() -> None:
    """Inno Setup 6.6.0 made the size a parameter and the properties read-only (its help, CreateCustomForm)."""
    text = (Path(__file__).parents[2] / "installer" / "ogk.iss").read_text(encoding="utf-8")
    new, old = text.split("#if Ver >= EncodeVer(6, 6, 0)")[1].split("#endif")[0].split("#else")
    assert "CreateCustomForm(460, 254, False, False)" in new and "ClientWidth :=" not in new
    assert "CreateCustomForm();" in old and "Form.ClientWidth := ScaleX(460)" in old


def test_t109_iss_installed_pc_has_a_third_choice_that_adds_a_child() -> None:
    """Add a child: account and code pages, no folder page, and a preflight without a folder."""
    assert "ModePage.Add(CustomMessage('UiAddChild'))" in _body("InitializeWizard")
    add = _body("IsAddChild")
    assert "WasInstalled" in add and "ModePage.SelectedValueIndex = 2" in add
    skip = _body("ShouldSkipPage")
    assert "IsUpdateOnly or IsAddChild" in skip
    assert "IsUpdateOnly or (not IsAddChild and not IsConnectionFolder)" in skip
    assert "IsUpdateOnly or IsAddChild" in _body("BundleFolder")


def test_f4_1_add_child_needs_the_multi_profile_runtime() -> None:
    """The new files are installed and the new service is started before it is asked for a second child."""
    apply = _body("ApplyInstall")
    branch = apply[apply.index("if IsAddChild then") :]
    assert branch.index("setup apply") < branch.index("if Code = 0 then") < branch.index("PairWithRetry")


def test_t109_iss_add_child_passes_files_and_no_folder() -> None:
    pair = _body("RunPairAttempt")
    line = next(line for line in pair.splitlines() if "setup add-child" in line)
    assert "--child=" in line and "--code-file=" in line and "--connection" not in line
    assert "PairCode" not in line and "ChildPage" not in line


def test_t109_iss_a_child_not_added_is_not_reported_as_a_failed_upgrade() -> None:
    """OGK is updated and running: say that, on the message and on the last page, and keep the exit code."""
    apply = _body("ApplyInstall")
    failed = apply[apply.index("ApplyFailed := True") :]
    added = failed[: failed.index("if IsUpgradeRun then")]
    assert "if AddChildFailed then" in added and "UiAddChildFailed" in added and "Exit;" in added
    assert "UiApplyFailedUpgrade" not in added
    branch = apply[apply.index("if IsAddChild then") : apply.index("else if IsConnectionFolder")]
    assert branch.index("if Code = 0 then") < branch.index("AddChildFailed := (Code <> 0)")
    # With a stopped service "updated and running" would be false: the upgrade advice applies then.
    assert "AddChildFailed := (Code <> 0) and (LastResultCode <> 'service_not_running')" in branch
    page = _body("CurPageChanged")
    assert page.index("if AddChildFailed then") < page.index("UiAddChildFailed") < page.index("UiFinishFailed")
    assert "EXIT_APPLY_FAILED" in _body("GetCustomSetupExitCode")


def test_t109_iss_released_children_are_announced_once() -> None:
    apply = _body("ApplyInstall")
    success = apply[apply.index("if Code = 0 then\n  begin") : apply.index("ApplyFailed := True")]
    assert "LastResultCode = 'children_released'" in success and "MsgBox(StepText" in success
    assert apply.count("MsgBox(StepText") == 1
    assert "LastResultCode :=" in _body("ReadStepOutput")


_NEW_CODE_HELPS = {
    "code_not_found",
    "code_used",
    "code_expired",
    "code_malformed",
    "too_many_tries",
    "unreachable",
    "server_error",
    "outcome_unknown",
}


def test_t109_iss_a_new_code_is_asked_only_when_it_can_help() -> None:
    """A list of what helps: an unknown failure (a bad folder, a failed service) must not ask for codes forever."""
    body = _body("NewCodeCanHelp")
    assert set(re.findall(r"ResultCode = '(\w+)'", body)) == _NEW_CODE_HELPS
    assert "<>" not in body
    retry = _body("PairWithRetry")
    assert retry.index("NewCodeCanHelp(LastResultCode)") < retry.index("PromptForRetryCode")


def test_t109_iss_a_step_that_did_not_run_has_no_old_result_code() -> None:
    """Otherwise the code of the step before it would decide whether a new code is asked."""
    attempt = _body("RunPairAttempt")
    assert attempt.index("LastResultCode := ''") < attempt.index("SaveStringToFile")
