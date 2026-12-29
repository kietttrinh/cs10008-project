"""T-060: text checks of `installer/ogk.iss`.

Inno Setup runs only on Windows, so these tests read the script as text and pin the rules that must never
drift: the fixed product id, administrator rights, the order of the setup steps, and what the wizard refuses.
"""

import re
from pathlib import Path

from ogk_agent.setup.texts import render_setup_texts

ISS = Path(__file__).resolve().parents[2] / "installer" / "ogk.iss"
TEXT = ISS.read_text(encoding="utf-8-sig")


def _code_lines() -> list[str]:
    """The script without comment lines (`;` in the settings part, `//` in the Pascal part)."""
    return [line for line in TEXT.splitlines() if not line.lstrip().startswith((";", "//"))]


def _body(name: str) -> str:
    """The text of one Pascal procedure or function, up to the next top-level one."""
    code = "\n".join(_code_lines())
    match = re.search(rf"^(?:procedure|function) {name}\b.*?(?=^(?:procedure|function) |\Z)", code, re.S | re.M)
    assert match is not None, f"{name} not found in ogk.iss"
    return match.group(0)


def _setting(name: str) -> str:
    match = re.search(rf"^{name}=(.*)$", TEXT, re.M)
    assert match is not None, f"{name} not set in ogk.iss"
    return match.group(1).strip()


def test_t060_iss_is_utf8_with_a_byte_order_mark() -> None:
    """Without the BOM, Inno reads the Vietnamese labels as ANSI and shows garbage."""
    assert ISS.read_bytes().startswith(b"\xef\xbb\xbf")


def test_t060_iss_has_a_fixed_app_id() -> None:
    assert re.fullmatch(r"\{\{[0-9A-F]{8}(-[0-9A-F]{4}){3}-[0-9A-F]{12}\}", _setting("AppId"))


def test_t060_iss_needs_admin_64_bit_windows_10() -> None:
    assert _setting("PrivilegesRequired") == "admin"
    assert _setting("ArchitecturesAllowed") == "x64compatible"
    assert _setting("ArchitecturesInstallIn64BitMode") == "x64compatible"
    assert _setting("MinVersion") == "10.0"


def test_t060_iss_pins_the_install_folder() -> None:
    assert _setting("DefaultDirName") == r"{autopf}\OGK"
    assert _setting("DisableDirPage") == "yes"
    assert _setting("UsePreviousAppDir") == "no"
    assert r"{autopf}\OGK" in _body("PrepareToInstall")  # a /DIR override is refused before any change


def test_t060_iss_requires_inno_6_4() -> None:
    assert "EncodeVer(6, 4, 0)" in TEXT  # ExecAndCaptureOutput first appeared in 6.4.0


def test_t060_iss_never_runs_doh_apply() -> None:
    assert "doh-apply" not in "\n".join(_code_lines())
    assert "doh_apply" not in "\n".join(_code_lines())


def test_t060_iss_preflight_runs_before_the_copy() -> None:
    """PrepareToInstall runs before Inno copies a single file; the preflight and the unpacking are inside it."""
    body = _body("PrepareToInstall")
    assert "setup preflight" in body
    assert "ExtractTemporaryFiles" in "\n".join(_code_lines())
    assert body.index("StagePayload") < body.index("setup preflight")
    assert "setup apply" not in body


def test_t060_iss_apply_runs_after_the_copy() -> None:
    assert "setup apply" in _body("ApplyInstall")
    step = _body("CurStepChanged")
    assert "ssPostInstall" in step
    assert "ApplyInstall" in step


def test_t060_iss_stops_the_old_service_only_on_an_upgrade() -> None:
    body = _body("PrepareToInstall")
    assert "setup stop" in body
    assert body.index("IsUpgradeRun then") < body.index("setup stop")


def test_t060_iss_remove_runs_after_the_uninstall_confirmation() -> None:
    assert "setup remove" in _body("CurUninstallStepChanged")
    assert "usUninstall" in _body("CurUninstallStepChanged")
    assert "InitializeUninstall" not in "\n".join(_code_lines())  # it runs before the confirmation dialog
    assert "Abort" in _body("CurUninstallStepChanged")  # a failed remove keeps every file


def test_t060_iss_refuses_silent_installs() -> None:
    body = _body("InitializeSetup")
    assert "WizardSilent" in body
    assert "False" in body


def test_t060_iss_never_uninstalls_after_a_failed_upgrade() -> None:
    """The uninstaller would delete the enrollment and the backups, so only a fresh install may be rolled back."""
    body = _body("ApplyInstall")
    assert body.index("IsUpgradeRun") < body.index("{uninstallexe}")
    upgrade_branch = body[body.index("if IsUpgradeRun") : body.index("{uninstallexe}")]
    assert "Exit;" in upgrade_branch


def test_t060_iss_tells_a_failed_launch_apart_from_a_failed_step() -> None:
    body = _body("RunSetupStep")
    assert "STEP_NOT_RUN" in body
    assert "STEP_NO_RESULT" in body
    assert "ExecAndCaptureOutput" in body


def test_t060_iss_files_cover_both_programs_and_the_payload() -> None:
    files = TEXT.split("[Files]", 1)[1].split("[UninstallDelete]", 1)[0]
    assert r'DestDir: "{app}\ogk-service"' in files
    tray = next(line for line in files.splitlines() if r'DestDir: "{app}\ogk-tray"' in line)
    assert "skipifsourcedoesntexist" in tray  # the tray is optional
    payload = next(line for line in files.splitlines() if r'DestDir: "{tmp}\stage\ogk-service"' in line)
    assert "dontcopy" in payload
    assert "recursesubdirs" in payload


def _own_and_generated_messages(tmp_path: Path) -> tuple[set[str], set[str]]:
    own = set(re.findall(r"^(\w+)=", TEXT.split("[CustomMessages]", 1)[1].split("[Code]", 1)[0], re.M))
    render_setup_texts(tmp_path, ISS.parents[3])
    custom = (tmp_path / "messages.iss").read_text(encoding="utf-8-sig").split("[Messages]", 1)[0]
    generated, english = (set(re.findall(rf"^{locale}\.(\w+)=", custom, re.M)) for locale in ("vi", "en"))
    assert generated == english
    return own, generated


def test_t060_iss_uses_only_messages_it_defines_or_the_generated_file_defines(tmp_path: Path) -> None:
    used = set(re.findall(r"CustomMessage\('(\w+)'\)", TEXT))
    own, generated = _own_and_generated_messages(tmp_path)

    assert used - own - generated == set()
    assert not own & generated  # a duplicate name would stop ISCC


def test_t060_iss_wizard_strings_come_from_the_catalogs(tmp_path: Path) -> None:
    """Every `Ui*` text is rendered from the VI/EN catalogs; none is defined inline in the script."""
    used_ui = {name for name in re.findall(r"CustomMessage\('(\w+)'\)", TEXT) if name.startswith("Ui")}
    own, generated = _own_and_generated_messages(tmp_path)

    assert not {name for name in own if name.startswith("Ui")}  # `messages.iss` is included before any code runs
    assert "UiSilentRefused" in used_ui  # still shown by InitializeSetup
    assert used_ui <= generated


def test_t060_iss_includes_the_generated_messages() -> None:
    """Without the include, `CustomMessage('OgkConsentAccept')` raises on the first page."""
    assert '#include BuildDir + "\\messages.iss"' in "\n".join(_code_lines())


def test_t060_iss_finish_page_does_not_claim_success_after_a_failed_apply() -> None:
    assert "ApplyFailed := True" in _body("ApplyInstall")
    page = _body("CurPageChanged")
    assert "ApplyFailed" in page
    assert page.index("ApplyFailed") < page.index("OgkDoneText")


# --- review round 1: every non-zero result stops the wizard with a message, apply failure sets the exit code -----


def test_t060_iss_setup_step_catches_a_failed_capture() -> None:
    """ExecAndCaptureOutput may raise (not only return False); both must become STEP_NOT_RUN."""
    body = _body("RunSetupStep")
    assert re.search(r"\btry\b.*ExecAndCaptureOutput.*\bexcept\b", body, re.S)
    assert body.index("except") < body.index("STEP_NOT_RUN")


def test_t060_iss_missing_or_malformed_result_line_is_a_failure() -> None:
    reader = _body("ReadStepOutput")
    assert "Pos('RESULT ', Line) = 1" in reader
    assert "Copy(Line, 8" in reader  # "RESULT" followed by no code is malformed
    assert "STEP_NO_RESULT" in _body("RunSetupStep")


def test_t060_iss_staging_exceptions_are_caught() -> None:
    body = _body("StagePayload")
    assert re.search(r"\btry\b.*ExtractTemporaryFiles.*\bexcept\b", body, re.S)


def test_t060_iss_failure_message_is_never_empty() -> None:
    """An empty return from PrepareToInstall means "go on", so a silent refusal must still carry a text."""
    body = _body("FailureMessage")
    assert "UiStepFailedGeneric" in body
    assert "IntToStr(Code)" in body  # the generic text names the result code


def test_t060_iss_every_failed_step_uses_failure_message() -> None:
    prepare = _body("PrepareToInstall")
    assert prepare.count("FailureMessage(Code, StepText)") == 2  # preflight and (upgrade) stop
    assert "FailureMessage(Code, StepText)" in _body("ApplyInstall")
    assert "FailureMessage(Code, StepText)" in _body("CurUninstallStepChanged")
    assert "Result := StepText" not in prepare


def test_t060_iss_failed_apply_gives_a_non_zero_setup_exit_code() -> None:
    body = _body("GetCustomSetupExitCode")
    assert "ApplyFailed" in body
    assert re.search(r"Result := [1-9]\d*;", body) or "EXIT_APPLY_FAILED" in body
    assert "RollbackFailed" in body


def test_t060_iss_rollback_reports_a_failed_uninstaller() -> None:
    body = _body("ApplyInstall")
    rollback = body[body.index("{uninstallexe}") :]
    assert "UninstallCode" in rollback
    assert "UiRollbackFailed" in rollback
    assert "RollbackFailed := True" in rollback


def test_t060_iss_upgrade_is_detected_by_service_or_config_not_only_the_exe() -> None:
    assert "IsUpgradeRun := OgkAlreadyInstalled" in _body("PrepareToInstall")
    detect = _body("OgkAlreadyInstalled")
    assert "FileExists(InstalledExe)" in detect
    assert "SERVICE_NAME" in detect
    assert r"{commonappdata}\OGK\config.toml" in detect
    assert "SERVICE_NAME = 'OGKService'" in "\n".join(_code_lines())


def test_t060_iss_stop_runs_from_the_staged_exe() -> None:
    body = _body("PrepareToInstall")
    stop_line = next(line for line in body.splitlines() if "setup stop" in line)
    assert "StageExe" in stop_line
    assert "InstalledExe" not in stop_line


def test_t060_iss_payload_is_the_first_files_entry() -> None:
    """With solid compression, extracting a payload that sits first does not decompress the tray before it."""
    files = TEXT.split("[Files]", 1)[1].split("[UninstallDelete]", 1)[0]
    first_source = next(line for line in files.splitlines() if line.startswith("Source:"))
    assert r'DestDir: "{tmp}\stage\ogk-service"' in first_source
    assert "dontcopy" in first_source


def test_t060_iss_remove_passes_the_verify_host() -> None:
    assert re.search(r'^\s*#define VerifyHost "example\.com"', TEXT, re.M)
    body = _body("CurUninstallStepChanged")
    assert '--verify-host "{#VerifyHost}"' in body


# --- review round 2: optional bundle folder, capture error, trailing slashes -----------------------------------


def test_t060_iss_bundle_folder_is_free_text_with_a_browse_button() -> None:
    """A folder-picker page validates its edit before NextButtonClick, so a blank folder would be refused."""
    code = "\n".join(_code_lines())
    assert "CreateInputDirPage" not in code
    assert "TInputDirWizardPage" not in code
    assert "CreateInputQueryPage(ChildPage.ID" in _body("InitializeWizard")  # the bundle page is a plain text page
    assert "BundlePage: TInputQueryWizardPage" in code
    assert "BuildFolderPage;" in _body("InitializeWizard")
    assert "BrowseButton.OnClick := @BrowseForBundle" in _body("BuildFolderPage")
    assert "BrowseForFolder" in _body("BrowseForBundle")


def test_t060_iss_bundle_folder_may_be_empty_but_must_exist_when_given() -> None:
    assert "Result := LeaveFolderPage" in _body("NextButtonClick")
    leave = _body("LeaveFolderPage")
    assert "Result := LeaveWithoutFolder" in leave  # an empty box is a question, not a refusal
    assert leave.index("if not IsUsableFolder(Folder)") < leave.index("UiBundleMissing")
    assert "DirExists(Folder)" in _body("IsUsableFolder")


def test_t060_iss_capture_error_is_a_failed_capture() -> None:
    """A step that printed `RESULT ok` but whose capture reported an error must not count as done."""
    body = _body("RunSetupStep")
    assert "Output.Error" in body
    # TExecOutput.Error is a Boolean in Inno Setup 6.4: comparing it with 0 does not compile.
    assert "Output.Error <>" not in body
    assert "and Output.Error then" in body
    assert body.index("Output.Error") < body.index("ReadStepOutput")
    assert body.index("Output.Error") < body.index("STEP_NOT_RUN")


def test_t060_iss_trim_slash_strips_every_trailing_backslash() -> None:
    body = _body("TrimSlash")
    assert "RemoveBackslash" not in body  # it removes only one
    assert re.search(r"\bwhile\b", body)
    assert "'\\'" in body


def test_t060_iss_child_and_bundle_use_the_equals_form() -> None:
    """`--child "-kid"` is read by argparse as a flag; `--child="-kid"` is one argument, whatever the name."""
    body = _body("ChildArguments")
    assert "'--child=\"'" in body
    assert "' --bundle=\"'" in body
    assert '--child "' not in body
    assert '--bundle "' not in body


def test_t060_iss_a_drive_root_is_a_valid_provisioning_folder() -> None:
    """`E:\\` loses its slash in `TrimSlash` and would be refused as too short, or mean "the current folder of E:".

    A drive root keeps `\\.` so the folder is real and the closing quote is not escaped on the command line.
    """
    body = _body("BundleFolder")
    assert "'\\.'" in body
    for name in ("ChildArguments", "LeaveFolderPage"):
        assert "BundleFolder" in _body(name), name


def test_nt6_the_help_list_is_installed_where_the_frozen_tray_looks() -> None:
    """The lock screen reads `<4 folders above tray/windows>/data`; frozen, that is `{app}\\data`, not the tray folder.

    Frozen layout: `{app}\\ogk-tray\\_internal\\tray\\windows\\lock_presenter.py`. Without this file the lock screen
    still opens, but it offers only its two built-in help sites and not the family's school site.
    """
    files = TEXT.split("[Files]", 1)[1].split("[UninstallDelete]", 1)[0]
    line = next(line for line in files.splitlines() if line.startswith("Source:") and "nt6_allowlist.json" in line)
    assert 'DestDir: "{app}\\data"' in line
    source = re.search(r'Source: "([^"]+)"', line)
    assert source is not None
    assert (ISS.parent / source.group(1).replace("\\", "/")).resolve().is_file()
