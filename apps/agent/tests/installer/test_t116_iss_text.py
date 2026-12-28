"""T-116: text checks of the agreement, account and folder pages in `installer/ogk.iss`.

Inno Setup runs only on Windows, so these tests read the script and pin the rules a small edit could break
without anyone noticing: what is checked before the wizard goes on, and what must never be shown or skipped.

Owner: SV-Client · Task: T-116
"""

from __future__ import annotations

import re
from pathlib import Path

ISS = Path(__file__).resolve().parents[2] / "installer" / "ogk.iss"


def _code() -> str:
    """The script without comment lines (`;` in the settings part, `//` in the Pascal part)."""
    lines = ISS.read_text(encoding="utf-8-sig").splitlines()
    return "\n".join(line for line in lines if not line.lstrip().startswith((";", "//")))


def _body(name: str) -> str:
    """One Pascal procedure or function, up to the next top-level one."""
    match = re.search(rf"^(?:procedure|function) {name}\b.*?(?=^(?:procedure|function) |\Z)", _code(), re.S | re.M)
    assert match is not None, f"{name} not found in ogk.iss"
    return match.group(0)


# --- language ---------------------------------------------------------------------------------------------------


def test_t116_language_is_asked_first_and_passed_to_every_step() -> None:
    code = _code()
    assert "ShowLanguageDialog=yes" in code
    assert re.findall(r'^Name: "(\w+)"; MessagesFile', code, re.M) == ["vi", "en"]
    step = _body("RunSetupStep")
    assert "'setup --lang ' + CustomMessage('OgkLanguage') + Copy(Params, 6, Length(Params))" in step
    assert code.count("ExecAndCaptureOutput(") == 1  # no step is started another way
    assert all(params.startswith("setup ") for params in re.findall(r"'(setup[^']*)'", code))


# --- agreement page ----------------------------------------------------------------------------------------------


def test_t116_agreement_is_the_formatted_file_with_its_own_title() -> None:
    for locale in ("vi", "en"):
        assert rf'LicenseFile: "{{#BuildDir}}\consent_{locale}.rtf"' in _code()
    page = _body("CurPageChanged")
    # Setup writes "License Agreement" again every time it shows the page, so the title is replaced there.
    assert "PageNameLabel.Caption := CustomMessage('UiAgreementTitle')" in page
    assert "PageDescriptionLabel.Caption := CustomMessage('UiAgreementIntro')" in page
    assert "LicenseLabel1.Visible := False" in _body("BuildAgreementPage")


def test_t116_neither_answer_is_preselected() -> None:
    build = _body("BuildAgreementPage")
    assert "LicenseNotAcceptedRadio.Checked := False" in build
    assert "LicenseAcceptedRadio.Checked := True" not in _code()
    # Tab must land on "I do not agree": Windows selects a radio button that gets the focus from the keyboard.
    assert "LicenseNotAcceptedRadio.TabStop := True" in build


def test_t116_agreement_page_has_no_extra_button() -> None:
    """The whole notice is in the box, so nothing has to be opened from this page."""
    assert "AddPageButton" not in _body("BuildAgreementPage")
    assert "notepad" not in _code().lower()


# --- unpacking ---------------------------------------------------------------------------------------------------


def test_t116_payload_is_unpacked_once_and_a_partial_copy_does_not_count() -> None:
    stage = _body("StagePayload")
    assert stage.index("if Staged then") < stage.index("ExtractTemporaryFiles")
    assert stage.index("ExtractTemporaryFiles") < stage.index("Staged := ")
    assert _code().count("Staged := ") == 1
    prepare = _body("PrepareToInstall")
    assert "if not StagePayload then" in prepare and "UiStageMissing" in prepare


def test_t116_wait_page_is_always_hidden_again() -> None:
    ensure = _body("EnsureStaged")
    assert "UiPleaseWait" in ensure
    assert re.search(r"WaitPage\.Show;.*StagePayload.*finally.*WaitPage\.Hide;", ensure, re.S)


# --- account page ------------------------------------------------------------------------------------------------


def test_t116_account_file_is_deleted_in_every_case() -> None:
    load = _body("LoadAccounts")
    assert "setup accounts --out=" in load
    assert re.search(r"\btry\b.*RunSetupStep.*LoadStringsFromFile.*\bfinally\b.*DeleteFile\(ListFile\)", load, re.S)


def test_t116_admin_is_always_blocked_and_mapped_only_when_adding_a_child() -> None:
    blocked = _body("BlockedReason")
    assert "= 'admin'" in blocked and "UiAccountAdmin" in blocked
    assert "(State = 'mapped') and IsAddChild" in blocked and "UiAccountMapped" in blocked
    assert "BlockedReason(AccountStates[I]) = ''" in _body("FillAccountList")


def test_t116_only_a_single_pickable_account_is_preselected() -> None:
    choose = _body("AccountToSelect")
    assert "Pickable = 1" in choose
    assert "CompareText(" in choose  # the earlier choice is found again by name, not by row number


def test_t116_a_name_can_be_typed_when_the_list_does_not_help() -> None:
    fill = _body("FillAccountList")
    assert "UiAccountOther" in fill and "UiAccountUnreadable" in fill and "UiAccountEmpty" in fill
    assert "AccountEdit.Visible := OtherAccountChosen" in _body("AccountRowClicked")


def test_t116_rows_show_only_the_name_and_the_help_is_behind_a_button() -> None:
    assert "AddRadioButton(AccountNames[I], ''" in _body("FillAccountList")
    assert "HelpButton.OnClick := @ShowAccountHelp" in _body("BuildAccountPage")
    assert "MsgBox(CustomMessage('UiAccountHelp')" in _body("ShowAccountHelp")


def test_t116_every_use_of_the_child_goes_through_one_function() -> None:
    code = _code()
    assert "ChildPage.Values" not in code
    assert code.count("AccountEdit.Text") == 1  # in SelectedChild
    for name in ("ChildArguments", "RunPairAttempt", "LeaveAccountPage", "UpdateReadyMemo"):
        assert "SelectedChild" in _body(name), name


def test_t116_typed_names_keep_the_character_check() -> None:
    leave = _body("LeaveAccountPage")
    assert "ContainsAnyOf(Child, '\"/\\[]:;|=,+*?<>%')" in leave
    assert "UiChildRequired" in leave and "UiChildInvalid" in leave


def test_t116_windows_page_has_a_fallback() -> None:
    body = _body("OpenAccountsPage")
    assert re.search(r"\btry\b.*ShellExecAsOriginalUser\('open', 'ms-settings:otherusers'.*\bexcept\b", body, re.S)
    assert body.index("except") < body.index(r"{sys}\netplwiz.exe")


# --- folder page -------------------------------------------------------------------------------------------------


def test_t116_suggested_folders_and_their_order() -> None:
    suggest = _body("SuggestFolder")
    assert suggest.index("{src}") < suggest.index("DEMO_FOLDER")
    assert r"DEMO_FOLDER = 'C:\ogk-real\connection'" in _code()
    demo = next(line for line in suggest.splitlines() if "DEMO_FOLDER" in line)
    assert "DEMO_FOLDER, True" in demo  # only where ordinary users cannot write
    assert "' --require-protected'" in _body("DescribeFolder")


def test_t116_an_address_not_shown_yet_keeps_the_parent_on_the_page() -> None:
    leave = _body("LeaveFolderPage")
    assert leave.index("Result := Address = ShownAddress") < leave.index("ShowAddress(Address)")
    assert "ShownAddress := ''" in _body("FolderEdited")  # another folder: the old address no longer counts
    assert "ShownAddress := Address" in _body("ShowAddress")


def test_t116_a_wrong_folder_is_refused_before_the_choice_is_saved() -> None:
    leave = _body("LeaveFolderPage")
    refused = leave[leave.index("if not DescribeFolder(") : leave.index("ConnectionChosen := True")]
    assert "MsgBox(" in refused and "Exit;" in refused
    assert "UiBundleInvalid" in _body("DescribeFolder")


def test_t116_installing_without_a_server_needs_a_deliberate_yes() -> None:
    leave = _body("LeaveWithoutFolder")
    assert "if IsPairAgain then" in leave and "UiBundleNeeded" in leave
    assert re.search(r"UiNoServerQuestion'\), mbConfirmation, MB_YESNO or MB_DEFBUTTON2\)\s*= IDYES", leave)


def test_t116_page_entry_does_not_start_itself_again() -> None:
    """Hiding the wait page shows the page below it again, which would call the page's entry code in a loop."""
    page = _body("CurPageChanged")
    assert page.count("and not Busy then") == 2  # the account page and the folder page
    ensure = _body("EnsureStaged")
    assert re.search(r"Busy := True;\s+try\b.*WaitPage\.Hide;.*\bfinally\s+Busy := False;", ensure, re.S)


# --- summary page ------------------------------------------------------------------------------------------------


def test_t116_summary_names_places_account_and_server() -> None:
    memo = _body("UpdateReadyMemo")
    for name in ("UiReadyProgram", "UiReadyData", "UiReadyAccount", "UiReadyServer"):
        assert name in memo, name
    assert r"{commonappdata}\OGK" in memo
    server = _body("ReadyServerText")
    assert server.index("IsUpdateOnly or IsAddChild") < server.index("UiReadyUnchanged")
    assert "ServerAddress" in server and "UiReadyNoServer" in server


def test_t116_script_uses_no_account_name_in_setup_log() -> None:
    assert not re.search(r"\bLog(?:Fmt)?\(", _code())


def test_t116_pairing_code_is_forgotten_when_the_choice_changes() -> None:
    """A code for "Add a child" must not stay in the box for "Pair again", which replaces the whole pairing.

    Owner: SV-Client · Task: T-116
    """
    code = _code()
    forget = code[code.index("procedure ForgetOldCode;") :]
    assert "ModePage.SelectedValueIndex" in forget
    assert "SelectedChild + '|' + BundleFolder" in forget
    changed = code[code.index("procedure CurPageChanged(") :]
    assert changed.index("ForgetOldCode;") < changed.index("wpFinished")


# --- high-DPI screens --------------------------------------------------------------------------------------------


def test_t116_radio_buttons_get_room_that_grows_with_the_screen_scale() -> None:
    """Seen on the Windows PC: the left edge of every radio button was cut off."""
    assert "List.Offset := ScaleX(8)" in _body("MakeRoomForRadioButtons")
    init = _body("InitializeWizard")
    for page in ("ModePage", "ChildPage"):
        assert f"MakeRoomForRadioButtons({page}.CheckListBox)" in init
