; OGK setup wizard (Inno Setup 6.4 or newer).  Owner: SV-Client · Task: T-060
;
; What this file does, in one paragraph: it is only the "front door".  It asks the parent for consent and for the
; child's Windows account, copies the frozen programs, and then asks `ogk-service.exe setup <step>` to do every
; real change (service, folder permissions, secrets, DNS).  All of that logic lives in tested Python code
; (apps/agent/ogk_agent/setup/), never here.  This wizard never switches on the DoH firewall and browser
; hardening: that is a separate lab step described in docs/guides/WINDOWS_DEMO.md.
;
; How to build it: `uv run --no-sync python apps\agent\installer\build.py` (it freezes the programs, renders
; consent.rtf and messages.iss with `setup texts`, then calls ISCC.exe on this file).

; ExecAndCaptureOutput (used below to read what each setup step says) first appeared in Inno Setup 6.4.0.
#if Ver < EncodeVer(6, 4, 0)
  #error OGK needs Inno Setup 6.4 or newer.
#endif

; Where the generated texts and the frozen folders are.  build.py passes both; the defaults are for a manual run.
#ifndef BuildDir
  #define BuildDir "..\..\..\build\installer"
#endif
#ifndef DistDir
  #define DistDir "..\..\..\dist"
#endif
#ifndef AppVersion
  #define AppVersion "0.1.0"
#endif
; The name the uninstaller resolves with the PC's ordinary DNS after it restores the adapters (`setup remove
; --verify-host`).  The uninstall stops, and deletes nothing, if this lookup fails.  A lab whose resolver blocks
; or cannot resolve example.com MUST change this to a name its resolver allows (or pass /DVerifyHost=<name> to ISCC).
#ifndef VerifyHost
  #define VerifyHost "example.com"
#endif

[Setup]
; A fixed AppId is how Windows (and the upgrade logic) recognises "the same product".  Never change it.
AppId={{35756227-72DC-4854-BFC4-DCD5071DF92D}
AppName=OGK
AppVersion={#AppVersion}
AppPublisher=OGK
; The tray path is pinned to Program Files\OGK (T-101), so the folder is fixed: no folder page, and an old
; choice stored by a previous install is ignored.  PrepareToInstall also refuses a /DIR override.
DefaultDirName={autopf}\OGK
DisableDirPage=yes
UsePreviousAppDir=no
DisableProgramGroupPage=yes
; Service registration and the machine-wide settings need an Administrator.
PrivilegesRequired=admin
; 64-bit only, installed under the 64-bit Program Files.
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
; Windows 10 or newer.
MinVersion=10.0
; The license page IS the guardian agreement page.  `setup texts` writes the formatted text from the VI and EN
; catalogs; the file must start with "{\rtf1", or Setup would show the formatting codes as plain text.
LicenseFile={#BuildDir}\consent.rtf
OutputDir={#DistDir}
OutputBaseFilename=OGK-Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
; `setup stop` ends the service and the tray on an upgrade; Inno must not try to close applications itself.
CloseApplications=no
; Shown in Apps and features, so the parent can find the uninstaller.
UninstallDisplayName=OGK
UninstallDisplayIcon={app}\ogk-service\ogk-service.exe

[Languages]
; Inno has no official Vietnamese file; the wizard chrome is English, every OGK page is Vietnamese + English.
Name: "english"; MessagesFile: "compiler:Default.isl"

[Files]
; The preflight payload comes FIRST on purpose.  Setup compresses all files as one solid stream in this order, and
; extracting an early entry does not have to decompress the later ones (the tray) first.
; It is the same service folder as the installed copy below, but it is only unpacked to a temporary folder BEFORE
; any change, to run the read-only steps of the pages and `setup preflight` from it (dontcopy = never copied to the PC).  Inno stores identical files once.
Source: "{#DistDir}\ogk-service\*"; DestDir: "{tmp}\stage\ogk-service"; Flags: dontcopy recursesubdirs createallsubdirs
; The installed copy.  Inno rolls back a failed copy, and the setup steps run afterwards.
Source: "{#DistDir}\ogk-service\*"; DestDir: "{app}\ogk-service"; Flags: recursesubdirs createallsubdirs ignoreversion
; The tray is optional (build.py continues without it if it did not build), so a missing folder is not an error.
Source: "{#DistDir}\ogk-tray\*"; DestDir: "{app}\ogk-tray"; Flags: recursesubdirs createallsubdirs ignoreversion skipifsourcedoesntexist
; The lock screen's always-allowed help sites (NT6).  The frozen tray looks four folders above its own module, which
; is {app}\data and not a folder inside ogk-tray, so the file cannot travel in the tray's own bundle.
Source: "..\..\..\data\nt6_allowlist.json"; DestDir: "{app}\data"; Flags: ignoreversion

[UninstallDelete]
; After `setup remove` succeeded, take the whole folder away (the fixed path is guaranteed by PrepareToInstall).
Type: filesandordirs; Name: "{app}"

[CustomMessages]
; Every wizard text (the `Ui*` names: page titles, labels, refusals, the failure texts) comes from the VI and EN
; catalogs: `setup texts` writes them into the generated messages.iss below, so a wording change is made once, in
; the catalogs.  That includes the silent-install refusal: the include is compiled in before any Pascal code, such
; as InitializeSetup, can run.  No text is written by hand here.  Inno's own wizard chrome (Next, Cancel, the
; Browse button, ...) comes from Default.isl.

; The texts generated from the catalogs at build time (consent accept line, done texts, service name, every Ui*
; wizard text).  Without this line CustomMessage('OgkConsentAccept') would fail on the first page.
#include BuildDir + "\messages.iss"

[Code]
// ---------------------------------------------------------------------------------------------------------
// Everything below is Pascal Script, the language Inno Setup uses for custom behaviour.  Each block says in
// plain words what it is for.
// ---------------------------------------------------------------------------------------------------------

const
  // Return codes of RunSetupStep (the exit code of the step is >= 0; these two are "it never ran properly").
  STEP_NOT_RUN = -1;    // the exe could not be started, or its output could not be captured
  STEP_NO_RESULT = -2;  // it ran, but never printed a valid final "RESULT <code>" line
  // Exit codes of OGK-Setup.exe itself (see GetCustomSetupExitCode), so a script or the lab can tell what failed.
  EXIT_APPLY_FAILED = 20;     // `setup apply` or `setup pair` failed after the files were copied
  EXIT_ROLLBACK_FAILED = 21;  // ... and the rollback uninstall of a fresh install failed too
  SERVICE_NAME = 'OGKService';  // the Windows service; its registration marks an earlier install
  // Allowed characters after uppercasing (Crockford Base32 plus look-alikes I, L, O; U is excluded),
  // matching `ogk_core.protocol.messages.normalize_enroll_code`.
  ENROLL_CODE_CHARS = '0123456789ABCDEFGHIJKLMNOPQRSTVWXYZ';  // pragma: allowlist secret (public alphabet)
  // Where the demo lab keeps its connection folder.  It is suggested only if ordinary users cannot write to it.
  DEMO_FOLDER = 'C:\ogk-real\connection';

var
  ModePage: TInputOptionWizardPage;  // installed PC only: Update OGK, Pair this PC again or Add a child
  ChildPage: TInputOptionWizardPage; // lists the Windows accounts of this PC; the last row is "another account"
  AccountEdit: TNewEdit;             // the name typed for "another account"
  AccountNames: TArrayOfString;      // one entry per listed account, in the order of the rows
  AccountFullNames: TArrayOfString;  // the full name of each one, '' when Windows has none
  AccountStates: TArrayOfString;     // 'standard', 'admin' or 'mapped' (already used for a child)
  BundlePage: TInputQueryWizardPage; // asks for a connection folder or developer bundle (may stay empty)
  FolderStatus: TNewStaticText;      // under the folder box: the server address, or what is wrong
  FolderSuggested: Boolean;          // True after the first visit, so an emptied box is not filled in again
  ShownAddress: String;              // the server address the parent can see on the folder page, '' when none
  ServerAddress: String;             // the address of the folder that was accepted, for the summary
  WaitPage: TOutputProgressWizardPage; // "please wait" while the program is unpacked
  Busy: Boolean;                     // True while the wait page is shown over another page
  Staged: Boolean;                   // True after the whole program was unpacked to {tmp}
  CodePage: TInputQueryWizardPage;   // asks for the 8-character pairing code (connection folder only)
  CodeBelongsTo: String;             // the mode, account and folder the typed code was meant for
  WasInstalled: Boolean;             // True when OGK was already installed when the wizard opened
  IsUpgradeRun: Boolean;             // True when OGK was already installed when PrepareToInstall ran
  StageExe: String;                  // the staged ogk-service.exe used for every step before the copy
  ApplyFailed: Boolean;              // True when apply or pairing failed, so the last page must not say "done"
  AddChildFailed: Boolean;           // True when OGK was updated and runs, but the child was not added
  ConnectionChosen: Boolean;         // what the chosen folder was when its page was left (see IsConnectionFolder)
  LastResultCode: String;            // the code of the last step's "RESULT <code>" line, '' when it had none
  RollbackFailed: Boolean;           // True when the rollback uninstaller of a fresh install did not finish

// --- small helpers -----------------------------------------------------------------------------------------

// Remove EVERY trailing backslash so a quoted path never ends in \" (which would swallow the closing quote).
// RemoveBackslash takes off only one, so "C:\bundle\\" would still end in a backslash.
function TrimSlash(const Path: String): String;
begin
  Result := Trim(Path);
  while (Result <> '') and (Result[Length(Result)] = '\') do
    Delete(Result, Length(Result), 1);
end;

// True when Text contains any character of Bad.  Used to reject names that could break a command line.
function ContainsAnyOf(const Text, Bad: String): Boolean;
var
  I: Integer;
begin
  Result := False;
  for I := 1 to Length(Bad) do
    if Pos(Bad[I], Text) > 0 then
    begin
      Result := True;
      Exit;
    end;
end;

// True when Raw has the exact syntax accepted by `normalize_enroll_code`: optional surrounding spaces,
// any letter case, an optional hyphen after the 4th character, and 8 allowed Crockford characters.
function IsValidEnrollCode(const Raw: String): Boolean;
var
  Code: String;
  I: Integer;
begin
  Code := Uppercase(Trim(Raw));
  if (Length(Code) = 9) and (Code[5] = '-') then
    Delete(Code, 5, 1);
  if Length(Code) <> 8 then
  begin
    Result := False;
    Exit;
  end;
  for I := 1 to 8 do
    if Pos(Code[I], ENROLL_CODE_CHARS) = 0 then
    begin
      Result := False;
      Exit;
    end;
  Result := True;
end;

// The installed service exe (it exists only after a copy, or when OGK was installed before).
function InstalledExe: String;
begin
  Result := ExpandConstant('{autopf}\OGK\ogk-service\ogk-service.exe');
end;

// True when an earlier OGK install left something behind: the service is registered, its config exists, or the
// installed exe exists.  Any one of them makes this run an upgrade, so the rollback uninstall is never offered
// (it would delete the enrollment and the backups), even when the exe itself is missing or damaged.
function OgkAlreadyInstalled: Boolean;
begin
  Result := FileExists(InstalledExe)
    or RegKeyExists(HKLM, 'SYSTEM\CurrentControlSet\Services\' + SERVICE_NAME)
    or FileExists(ExpandConstant('{commonappdata}\OGK\config.toml'));
end;

// True on an already-installed PC when the parent keeps the default "Update OGK" choice (skips folder & code).
function IsUpdateOnly: Boolean;
begin
  Result := WasInstalled and (ModePage.SelectedValueIndex = 0);
end;

// True when the parent chose "Pair this PC again" on an installed PC: the old enrollment must be replaced.
function IsPairAgain: Boolean;
begin
  Result := WasInstalled and (ModePage.SelectedValueIndex = 1);
end;

// True when the parent adds another child to an installed PC: an account and a code, no folder.
function IsAddChild: Boolean;
begin
  Result := WasInstalled and (ModePage.SelectedValueIndex = 2);
end;

// --- running one setup step --------------------------------------------------------------------------------

// Join the lines before the final RESULT line into one message, and report whether a RESULT line was found.
// The step prints its message in Vietnamese and English first, then "RESULT <code>" as the very last line.
function ReadStepOutput(const Lines: TArrayOfString; var StepText: String): Boolean;
var
  I, Last: Integer;
  Line: String;
begin
  StepText := '';
  Last := GetArrayLength(Lines) - 1;
  // Skip empty lines at the end; the last real line must be the RESULT line.
  while (Last >= 0) and (Trim(Lines[Last]) = '') do
    Last := Last - 1;
  // A valid line is "RESULT " followed by a non-empty code.  A bare "RESULT" or no such line is malformed.
  Result := False;
  if Last >= 0 then
  begin
    Line := Trim(Lines[Last]);
    Result := (Pos('RESULT ', Line) = 1) and (Trim(Copy(Line, 8, Length(Line))) <> '');
  end;
  LastResultCode := '';
  if Result then
    LastResultCode := Trim(Copy(Line, 8, Length(Line)))
  else
    Last := GetArrayLength(Lines);  // no RESULT line: show everything that was printed
  for I := 0 to Last - 1 do
  begin
    if StepText <> '' then
      StepText := StepText + #13#10;
    StepText := StepText + Lines[I];
  end;
end;

// Run `ogk-service.exe setup ...` hidden and wait for it.  Returns the step's exit code (0 = done, 1 = refused
// or failed, 2 = usage), or STEP_NOT_RUN when Windows could not start it or capture its output, even by an
// exception (a different problem from "the step said no"), or STEP_NO_RESULT when the output has no valid RESULT
// line.  StepText gets the text to show the parent; it can be empty when the step printed only its RESULT line,
// so callers show FailureMessage(Code, StepText), never StepText alone.
function RunSetupStep(const ExePath, Params: String; var StepText: String): Integer;
var
  Output: TExecOutput;
  ExitCode: Integer;
  Launched: Boolean;
begin
  StepText := '';
  LastResultCode := '';  // the code of an earlier step must not explain this one
  ExitCode := 0;
  try
    Launched := ExecAndCaptureOutput(ExePath, Params, ExtractFileDir(ExePath), SW_HIDE, ewWaitUntilTerminated,
      ExitCode, Output);
  except
    Launched := False;  // a missing exe or a capture failure may raise instead of returning False
  end;
  // Output.Error (a Boolean) is True when capturing the output failed.  A step that printed "RESULT ok" but whose
  // capture failed cannot be trusted (its output may be cut), so it takes the same path as a step that could not
  // be started.
  if Launched and Output.Error then
    Launched := False;
  if not Launched then
  begin
    StepText := CustomMessage('UiStepNotRun');
    Result := STEP_NOT_RUN;
    Exit;
  end;
  if not ReadStepOutput(Output.StdOut, StepText) then
  begin
    if StepText = '' then
      StepText := CustomMessage('UiStepNoResult');
    Result := STEP_NO_RESULT;
    Exit;
  end;
  Result := ExitCode;
end;

// The text to show for a step that did not return 0.  A returned empty text from PrepareToInstall means "go on",
// so a refusal must never be empty: if the step printed nothing but its RESULT line, say so with the result code.
function FailureMessage(Code: Integer; const StepText: String): String;
begin
  Result := StepText;
  if Trim(Result) = '' then
    Result := CustomMessage('UiStepFailedGeneric') + ' ' + IntToStr(Code);
end;

// --- the program unpacked to {tmp}, for the steps that run before the copy ----------------------------------

// Unpack the payload to {tmp} once and check that the onedir folder really arrived (the exe and the _internal
// folder).  Staged is set only after everything went well: a half-unpacked folder also contains the exe, so looking
// for the file would not be enough.  After a failure the next call tries again.
function StagePayload: Boolean;
var
  StageDir: String;
begin
  Result := True;
  if Staged then
    Exit;
  StageDir := ExpandConstant('{tmp}\stage\ogk-service');
  StageExe := StageDir + '\ogk-service.exe';
  // The literal destination prefix selects exactly the files declared with "dontcopy" above.  An extraction error
  // (full disk, damaged payload) raises; it means "nothing was unpacked", not a crash of the wizard.
  try
    ExtractTemporaryFiles('{tmp}\stage\ogk-service\*');
    Staged := FileExists(StageExe) and DirExists(StageDir + '\_internal');
    Result := Staged;
  except
    Result := False;
  end;
end;

// The same for the wizard pages, behind a "please wait" page because the window does not react while Setup
// unpacks.  Hiding that page shows the page below it again, and Setup then calls CurPageChanged for it; Busy tells
// CurPageChanged that the parent did not really arrive on a page.
function EnsureStaged: Boolean;
begin
  Result := Staged;
  if Result then
    Exit;
  Busy := True;
  try
    WaitPage.SetText(CustomMessage('UiPleaseWait'), '');
    WaitPage.Show;
    try
      Result := StagePayload;
    finally
      WaitPage.Hide;
    end;
  finally
    Busy := False;
  end;
end;

// Put the Vietnamese and the English half of a short message on one line, where a page has no room for more.
function OnOneLine(const Text: String): String;
var
  Line: String;
begin
  Line := Text;
  StringChangeEx(Line, #13#10#13#10, ' / ', True);
  Result := Line;
end;

// --- the accounts of this PC -------------------------------------------------------------------------------

// Take the text before the next tab off the front of Line.
function NextField(var Line: String): String;
var
  TabPos: Integer;
begin
  TabPos := Pos(#9, Line);
  if TabPos = 0 then
  begin
    Result := Line;
    Line := '';
  end
  else
  begin
    Result := Copy(Line, 1, TabPos - 1);
    Delete(Line, 1, TabPos);
  end;
end;

// Ask the unpacked program for the accounts.  The names come in a file in {tmp}, never on a command line or in the
// setup log, and the file is deleted whatever happens.  False means "the list could not be read".
function LoadAccounts: Boolean;
var
  ListFile, StepText, Line: String;
  Lines: TArrayOfString;
  I, Count: Integer;
begin
  Result := False;
  SetArrayLength(AccountNames, 0);
  SetArrayLength(AccountFullNames, 0);
  SetArrayLength(AccountStates, 0);
  if not Staged then
    Exit;
  ListFile := ExpandConstant('{tmp}\ogk-accounts.txt');
  try
    if RunSetupStep(StageExe, 'setup accounts --out="' + ListFile + '"', StepText) = 0 then
      Result := LoadStringsFromFile(ListFile, Lines);
  finally
    DeleteFile(ListFile);
  end;
  if not Result then
    Exit;
  Count := 0;
  for I := 0 to GetArrayLength(Lines) - 1 do
  begin
    Line := Lines[I];
    if Line <> '' then
    begin
      SetArrayLength(AccountNames, Count + 1);
      SetArrayLength(AccountFullNames, Count + 1);
      SetArrayLength(AccountStates, Count + 1);
      AccountNames[Count] := NextField(Line);
      AccountFullNames[Count] := NextField(Line);
      AccountStates[Count] := NextField(Line);
      Count := Count + 1;
    end;
  end;
end;

// Why this account cannot be picked, or '' when it can.  An account that already belongs to a child is wrong only
// for "Add a child": for an update or a new pairing it is the very account the parent wants.
function BlockedReason(const State: String): String;
begin
  Result := '';
  if State = 'admin' then
    Result := CustomMessage('UiAccountAdmin')
  else if (State = 'mapped') and IsAddChild then
    Result := CustomMessage('UiAccountMapped');
end;

// True when the last row, "another account", is chosen.
function OtherAccountChosen: Boolean;
begin
  Result := ChildPage.SelectedValueIndex = GetArrayLength(AccountNames);
end;

// The child's account, picked or typed; '' when there is none yet.  Every step takes the name from here.
function SelectedChild: String;
var
  Row: Integer;
begin
  Result := '';
  Row := ChildPage.SelectedValueIndex;
  if OtherAccountChosen then
    Result := Trim(AccountEdit.Text)
  else if (Row >= 0) and (Row < GetArrayLength(AccountNames)) then
    Result := AccountNames[Row];
end;

// Which row to select after the list was read again (-1 = none).  Keep is the earlier choice; it is found by name,
// because a new account moves the rows.
function AccountToSelect(const Keep: String; KeepTyped: Boolean): Integer;
var
  I, Pickable, LastPickable: Integer;
begin
  Result := -1;
  Pickable := 0;
  LastPickable := -1;
  for I := 0 to GetArrayLength(AccountNames) - 1 do
    if BlockedReason(AccountStates[I]) = '' then
    begin
      Pickable := Pickable + 1;
      LastPickable := I;
      if CompareText(AccountNames[I], Keep) = 0 then
        Result := I;
    end;
  if Result >= 0 then
    Exit;
  // A typed name that is not in the list stays; with nothing to pick, typing is the only way on.
  if (KeepTyped and (Keep <> '')) or (Pickable = 0) then
    Result := GetArrayLength(AccountNames)
  else if Pickable = 1 then
    Result := LastPickable;
end;

// A name can be typed only for "another account", so a leftover text never looks like the choice.
procedure AccountRowClicked(Sender: TObject);
begin
  AccountEdit.Enabled := OtherAccountChosen;
end;

// Read the accounts and rebuild the rows.  It runs on every visit, because "Add a child" blocks other rows than
// "Update" does, and for the "Refresh list" button.
procedure FillAccountList;
var
  Keep, RowText, Reason: String;
  KeepTyped, ListRead, AnyPickable: Boolean;
  I, Chosen: Integer;
begin
  Keep := SelectedChild;
  KeepTyped := OtherAccountChosen;
  ChildPage.SubCaptionLabel.Caption := CustomMessage('UiPleaseWait');
  ChildPage.SubCaptionLabel.Update;
  ListRead := LoadAccounts;
  Chosen := AccountToSelect(Keep, KeepTyped);
  AnyPickable := False;
  ChildPage.CheckListBox.Items.Clear;
  for I := 0 to GetArrayLength(AccountNames) - 1 do
  begin
    RowText := AccountNames[I];
    if (AccountFullNames[I] <> '') and (CompareText(AccountFullNames[I], RowText) <> 0) then
      RowText := AccountFullNames[I] + ' (' + RowText + ')';
    Reason := BlockedReason(AccountStates[I]);
    if Reason = '' then
      AnyPickable := True
    else
      RowText := RowText + ' - ' + Reason;  // in the caption, which wraps; the right-hand text of a row does not
    ChildPage.CheckListBox.AddRadioButton(RowText, '', 0, I = Chosen, Reason = '', nil);
  end;
  ChildPage.CheckListBox.AddRadioButton(CustomMessage('UiAccountOther'), '', 0,
    Chosen = GetArrayLength(AccountNames), True, nil);
  AccountRowClicked(nil);
  if not ListRead then
    ChildPage.SubCaptionLabel.Caption := OnOneLine(CustomMessage('UiAccountUnreadable'))
  else if not AnyPickable then
    ChildPage.SubCaptionLabel.Caption := OnOneLine(CustomMessage('UiAccountEmpty'))
  else
    ChildPage.SubCaptionLabel.Caption := OnOneLine(CustomMessage('UiChildLabel'));
end;

// The "Refresh list" button.  If the program could not be unpacked before, this is a new try.
procedure RefreshAccounts(Sender: TObject);
begin
  EnsureStaged;
  FillAccountList;
end;

// The "Create account..." button: open the Windows page for other users.  Settings belongs to the signed-in user,
// so it is opened as the user who started Setup.  Windows does not say whether a page really appeared, which is why
// the three steps are always written on our page.  netplwiz is the older window for the same job.
procedure OpenAccountsPage(Sender: TObject);
var
  Opened: Boolean;
  ErrorCode: Integer;
begin
  try
    Opened := ShellExecAsOriginalUser('open', 'ms-settings:otherusers', '', '', SW_SHOWNORMAL, ewNoWait, ErrorCode);
  except
    Opened := False;  // this call may raise when the first Setup process is gone
  end;
  if not Opened then
    Exec(ExpandConstant('{sys}\netplwiz.exe'), '', '', SW_SHOWNORMAL, ewNoWait, ErrorCode);
end;

// Check the account before the wizard moves on.  The preflight still decides whether it is a good one.
function LeaveAccountPage: Boolean;
var
  Child, Reason: String;
  I: Integer;
begin
  Result := False;
  Child := SelectedChild;
  // A typed name can be one of the grey rows; give the same reason here, not after "Install".
  Reason := '';
  for I := 0 to GetArrayLength(AccountNames) - 1 do
    if CompareText(AccountNames[I], Child) = 0 then
      Reason := BlockedReason(AccountStates[I]);
  if Child = '' then
    MsgBox(CustomMessage('UiChildRequired'), mbError, MB_OK)
  // Characters that cannot be in a Windows account name (and %); refusing them also keeps the command line safe.
  else if ContainsAnyOf(Child, '"/\[]:;|=,+*?<>%') then
    MsgBox(CustomMessage('UiChildInvalid'), mbError, MB_OK)
  else if Reason <> '' then
    MsgBox(Reason, mbError, MB_OK)
  else
    Result := True;
end;

// --- the connection folder ---------------------------------------------------------------------------------

// The provisioning or connection folder as a command line must carry it: no trailing slash (a slash before
// the closing quote would escape the quote), except for a drive root such as E:\, which keeps "\." so it stays
// a real folder ("E:" alone means the current folder of drive E).  Empty during an update or an added child, even
// if a folder was typed before the parent pressed Back and changed the choice.
function BundleFolder: String;
begin
  if IsUpdateOnly or IsAddChild then
  begin
    Result := '';
    Exit;
  end;
  Result := TrimSlash(BundlePage.Values[0]);
  if (Length(Result) = 2) and (Result[2] = ':') then
    Result := Result + '\.';
end;

// A developer bundle is recognised by its keys.json; any other folder must be a valid connection folder.
function IsDeveloperBundle(const Folder: String): Boolean;
begin
  Result := FileExists(Folder + '\keys.json');
end;

// True when the chosen folder is a connection folder: pairing flow.  A developer bundle stays on `setup apply`.
// It uses the answer saved by LeaveFolderPage.  Looking again later would let a program of the child add keys.json
// after the preflight and turn the pairing into a developer bundle that nobody checked.
function IsConnectionFolder: Boolean;
begin
  Result := ConnectionChosen and (BundleFolder <> '');
end;

// Ask the unpacked program which server a connection folder names.  True: Text is the address.  False: Text says
// why not.  MustBeProtected also refuses a folder that ordinary users can write to.
function DescribeFolder(const Folder: String; MustBeProtected: Boolean; var Text: String): Boolean;
var
  Params, StatusBefore: String;
  Code: Integer;
begin
  Result := False;
  if not Staged then
  begin
    Text := CustomMessage('UiStageMissing');
    Exit;
  end;
  Params := 'setup describe-connection --folder="' + Folder + '"';
  if MustBeProtected then
    Params := Params + ' --require-protected';
  // The step takes a moment; say so, then put back what the parent had read.
  StatusBefore := FolderStatus.Caption;
  FolderStatus.Caption := CustomMessage('UiPleaseWait');
  FolderStatus.Update;
  Code := RunSetupStep(StageExe, Params, Text);
  FolderStatus.Caption := StatusBefore;
  Text := Trim(Text);
  Result := (Code = 0) and (Text <> '');
  if Result then
    Exit;
  if LastResultCode = 'bundle_invalid' then
    Text := CustomMessage('UiBundleInvalid')
  else
    Text := FailureMessage(Code, Text);
end;

// Show the address under the box and remember that the parent can see it.
procedure ShowAddress(const Address: String);
begin
  ShownAddress := Address;
  FolderStatus.Caption := CustomMessage('UiBundleFound') + #13#10 + Address;
end;

// The text in the box changed, so what is written below it belongs to another folder.
procedure FolderEdited(Sender: TObject);
begin
  ShownAddress := '';
  FolderStatus.Caption := '';
end;

// True when Folder can be used on a command line and exists.
function IsUsableFolder(const Folder: String): Boolean;
begin
  Result := (not ContainsAnyOf(Folder, '"')) and (Length(Folder) >= 4) and DirExists(Folder);
end;

// Look at the folder in the box and write the result under it.
procedure CheckFolder;
var
  Folder, Text: String;
begin
  Folder := BundleFolder;
  FolderEdited(nil);
  if Folder = '' then
    FolderStatus.Caption := CustomMessage('UiBundleNotFound')
  else if not IsUsableFolder(Folder) then
    FolderStatus.Caption := CustomMessage('UiBundleMissing')
  else if not IsDeveloperBundle(Folder) then
  begin
    if DescribeFolder(Folder, False, Text) then
      ShowAddress(Text)
    else
      FolderStatus.Caption := Text;
  end;
end;

// Fill in Folder when it is a valid connection folder.  A developer bundle is never suggested.
function TrySuggestion(const Folder: String; MustBeProtected: Boolean): Boolean;
var
  Address: String;
begin
  Result := False;
  if (not IsUsableFolder(Folder)) or IsDeveloperBundle(Folder) then
    Exit;
  if not DescribeFolder(Folder, MustBeProtected, Address) then
    Exit;
  BundlePage.Values[0] := Folder;  // this calls FolderEdited, so the address is written after it
  ShowAddress(Address);
  Result := True;
end;

// Look in the two usual places.  Any user of the PC can create a folder on drive C:, so the second place counts
// only if ordinary users cannot write to it.  A suggestion is never a decision: the parent sees the address.
function SuggestFolder: Boolean;
begin
  Result := TrySuggestion(AddBackslash(ExpandConstant('{src}')) + 'connection', False);
  if not Result then
    Result := TrySuggestion(DEMO_FOLDER, True);
end;

// The parent arrived on the folder page.
procedure EnterFolderPage;
var
  FirstVisit: Boolean;
begin
  FirstVisit := not FolderSuggested;
  FolderSuggested := True;
  if FirstVisit and (BundleFolder = '') then
    if SuggestFolder then
      Exit;
  CheckFolder;
end;

// The "Choose folder..." button: pick a folder, put it into the box and check it at once.
procedure BrowseForBundle(Sender: TObject);
var
  Folder: String;
begin
  Folder := TrimSlash(BundlePage.Values[0]);
  if BrowseForFolder(OnOneLine(CustomMessage('UiBundleLabel')), Folder, False) then
  begin
    BundlePage.Values[0] := TrimSlash(Folder);
    EnsureStaged;
    CheckFolder;
  end;
end;

// Next on an empty folder box.  Pairing again without a folder would change nothing and still say "done"; on a
// fresh PC it is allowed, but only after a question whose default answer is No.
function LeaveWithoutFolder: Boolean;
begin
  Result := False;
  ConnectionChosen := False;
  ServerAddress := '';
  if IsPairAgain then
    MsgBox(CustomMessage('UiBundleNeeded'), mbError, MB_OK)
  else
    Result := MsgBox(CustomMessage('UiNoServerQuestion'), mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES;
end;

// Decide what the chosen folder is, once, and refuse a wrong one here instead of after "Install".
function LeaveFolderPage: Boolean;
var
  Folder, Address: String;
begin
  Folder := BundleFolder;
  if Folder = '' then
  begin
    Result := LeaveWithoutFolder;
    Exit;
  end;
  Result := False;
  ConnectionChosen := False;
  ServerAddress := '';
  if not IsUsableFolder(Folder) then
  begin
    MsgBox(CustomMessage('UiBundleMissing'), mbError, MB_OK);
    Exit;
  end;
  if IsDeveloperBundle(Folder) then
  begin
    Result := True;  // the preflight checks it, as before
    Exit;
  end;
  EnsureStaged;  // if this fails, DescribeFolder says so
  if not DescribeFolder(Folder, False, Address) then
  begin
    FolderEdited(nil);
    MsgBox(Address, mbError, MB_OK);
    Exit;
  end;
  ConnectionChosen := True;
  ServerAddress := Address;
  // The parent must have seen this address.  If not, show it and stay; the next click on Next goes on.
  Result := Address = ShownAddress;
  if not Result then
    ShowAddress(Address);
end;

// The command-line part that names the child and (for a developer bundle) the provisioning folder, for both
// `setup preflight` and `setup apply`.  A connection folder is not a bundle: preflight gets it as `--connection`.
// The "=" form keeps names starting with "-" from being read as flags.
function ChildArguments: String;
begin
  Result := '--child="' + SelectedChild + '"';
  if (BundleFolder <> '') and (not IsConnectionFolder) then
    Result := Result + ' --bundle="' + BundleFolder + '"';
end;

// --- start of the wizard -----------------------------------------------------------------------------------

// Called first.  A silent install (/SILENT, /VERYSILENT) skips the license page, which is the guardian consent,
// so it is refused outright: consent must be given in this very run.
function InitializeSetup: Boolean;
begin
  Result := True;
  if WizardSilent then
  begin
    MsgBox(CustomMessage('UiSilentRefused'), mbError, MB_OK);
    Result := False;
  end;
end;

// The "Read the full notice" button: open PRIVACY.md in Notepad before the parent agrees.  Only this one file is
// unpacked.  Notepad gets a copy, so a file it keeps open cannot block the full unpacking later.
procedure OpenFullNotice(Sender: TObject);
var
  NoticeFile, CopyName: String;
  Content: AnsiString;
  Opened: Boolean;
  ErrorCode: Integer;
begin
  NoticeFile := ExpandConstant('{tmp}\stage\ogk-service\PRIVACY.md');
  CopyName := ExpandConstant('{tmp}\OGK-PRIVACY.txt');
  Opened := False;
  try
    if not FileExists(NoticeFile) then
      ExtractTemporaryFiles('{tmp}\stage\ogk-service\PRIVACY.md');
    // The bytes are copied as they are, so the UTF-8 text stays intact.
    if LoadStringFromFile(NoticeFile, Content) then
      if FileExists(CopyName) or SaveStringToFile(CopyName, Content, False) then
        Opened := Exec(ExpandConstant('{win}\notepad.exe'), '"' + CopyName + '"', '', SW_SHOWNORMAL, ewNoWait, ErrorCode);
  except
    Opened := False;
  end;
  if not Opened then
    MsgBox(CustomMessage('UiStageMissing'), mbError, MB_OK);
end;

// A button on one of our pages.  Setup makes the wizard larger AFTER InitializeWizard, so positions are given for
// the small size (417 x 237) and the anchors say which edges a control follows.
function AddPageButton(AParent: TWinControl; const Text: String; ALeft, ATop, AWidth: Integer): TNewButton;
begin
  Result := TNewButton.Create(WizardForm);
  Result.Parent := AParent;
  Result.Caption := Text;
  Result.SetBounds(ALeft, ATop, AWidth, WizardForm.NextButton.Height);
end;

// The license page becomes the agreement page: our button, our answers, and more room for the text.
procedure BuildAgreementPage;
var
  NoticeButton: TNewButton;
  ButtonTop: Integer;
begin
  WizardForm.LicenseAcceptedRadio.Caption := CustomMessage('OgkConsentAccept');
  WizardForm.LicenseNotAcceptedRadio.Caption := CustomMessage('UiConsentDecline');
  // Setup preselects "I do not agree".  Here the parent answers without a hint; Next stays grey until "I agree".
  // Windows selects a radio button that receives the focus from the Tab key, so Tab must reach the refusal only.
  WizardForm.LicenseNotAcceptedRadio.Checked := False;
  WizardForm.LicenseNotAcceptedRadio.TabStop := True;
  // This line speaks of a "License Agreement"; the page header (CurPageChanged) says what the page is.
  WizardForm.LicenseLabel1.Visible := False;
  WizardForm.IncTopDecHeight(WizardForm.LicenseMemo, -WizardForm.LicenseMemo.Top);
  // The button gets its own row between the text and the answers, so no caption is cut.
  ButtonTop := WizardForm.LicenseAcceptedRadio.Top - ScaleY(6) - WizardForm.NextButton.Height;
  WizardForm.LicenseMemo.Height := ButtonTop - ScaleY(6) - WizardForm.LicenseMemo.Top;
  NoticeButton := AddPageButton(WizardForm.LicensePage, CustomMessage('UiFullNotice'), 0, ButtonTop, ScaleX(290));
  NoticeButton.Anchors := [akLeft, akBottom];
  NoticeButton.OnClick := @OpenFullNotice;
end;

// The account page, from top to bottom: a line that says what to do, the list, the box for a typed name, two
// buttons and the steps.  Only the list grows with the window.  The steps are a scrolling box, so a long
// translation cannot run out of the page.
procedure BuildAccountPage;
var
  Steps: TNewMemo;
  CreateButton, RefreshButton: TNewButton;
  ButtonTop: Integer;
  StepsText: String;
begin
  ChildPage.SubCaptionLabel.AutoSize := False;
  ChildPage.SubCaptionLabel.Height := ScaleY(42);  // three lines

  Steps := TNewMemo.Create(WizardForm);
  Steps.Parent := ChildPage.Surface;
  Steps.SetBounds(0, ChildPage.SurfaceHeight - ScaleY(84), ChildPage.SurfaceWidth, ScaleY(84));
  Steps.Anchors := [akLeft, akRight, akBottom];
  Steps.ReadOnly := True;
  Steps.WordWrap := True;
  Steps.ScrollBars := ssVertical;
  Steps.TabStop := False;
  StepsText := CustomMessage('UiAccountSteps');
  StringChangeEx(StepsText, #13#10#13#10, #13#10, True);  // without the empty line all six lines are visible
  Steps.Text := StepsText;

  ButtonTop := Steps.Top - ScaleY(6) - WizardForm.NextButton.Height;
  CreateButton := AddPageButton(ChildPage.Surface, CustomMessage('UiAccountCreate'), 0, ButtonTop, ScaleX(204));
  CreateButton.Anchors := [akLeft, akBottom];
  CreateButton.OnClick := @OpenAccountsPage;
  RefreshButton := AddPageButton(ChildPage.Surface, CustomMessage('UiAccountRefresh'), ScaleX(212), ButtonTop, ScaleX(204));
  RefreshButton.Anchors := [akLeft, akBottom];
  RefreshButton.OnClick := @RefreshAccounts;

  AccountEdit := TNewEdit.Create(WizardForm);
  AccountEdit.Parent := ChildPage.Surface;
  AccountEdit.SetBounds(0, ButtonTop - ScaleY(6) - AccountEdit.Height, ChildPage.SurfaceWidth, AccountEdit.Height);
  AccountEdit.Anchors := [akLeft, akRight, akBottom];
  AccountEdit.Enabled := False;

  ChildPage.CheckListBox.SetBounds(0, ScaleY(44), ChildPage.SurfaceWidth, AccountEdit.Top - ScaleY(48));
  ChildPage.CheckListBox.OnClickCheck := @AccountRowClicked;
end;

// The folder page: under the box of the plain text page come our button and a text with the result.
procedure BuildFolderPage;
var
  BrowseButton: TNewButton;
  StatusTop: Integer;
begin
  BundlePage.Edits[0].OnChange := @FolderEdited;
  BrowseButton := AddPageButton(BundlePage.Surface, CustomMessage('UiBundleBrowse'), BundlePage.Edits[0].Left,
    BundlePage.Edits[0].Top + BundlePage.Edits[0].Height + ScaleY(8), ScaleX(204));
  BrowseButton.OnClick := @BrowseForBundle;

  StatusTop := BrowseButton.Top + BrowseButton.Height + ScaleY(8);
  FolderStatus := TNewStaticText.Create(WizardForm);
  FolderStatus.Parent := BundlePage.Surface;
  FolderStatus.AutoSize := False;
  FolderStatus.WordWrap := True;
  FolderStatus.ShowAccelChar := False;  // an address may contain "&"
  FolderStatus.SetBounds(0, StatusTop, BundlePage.SurfaceWidth, BundlePage.SurfaceHeight - StatusTop);
  FolderStatus.Anchors := [akLeft, akTop, akRight, akBottom];
end;

// Build our wizard pages.  Nothing is changed on the PC here.
procedure InitializeWizard;
begin
  WasInstalled := OgkAlreadyInstalled;

  BuildAgreementPage;
  WaitPage := CreateOutputProgressPage(CustomMessage('UiPleaseWait'), '');

  // Page 0 (installed PC only): Update OGK (default), Pair this PC again or Add a child.  Fresh PCs skip it.
  ModePage := CreateInputOptionPage(wpLicense, CustomMessage('UiModeTitle'), CustomMessage('UiModeDescription'),
    '', True, False);
  ModePage.Add(CustomMessage('UiModeUpdate'));
  ModePage.Add(CustomMessage('UiPairAgain'));
  ModePage.Add(CustomMessage('UiAddChild'));
  ModePage.SelectedValueIndex := 0;

  // Page 1: the child's Windows account (required).  A scrolling list of radio buttons; FillAccountList adds the
  // rows when the page is shown.
  ChildPage := CreateInputOptionPage(ModePage.ID, CustomMessage('UiChildTitle'), CustomMessage('UiChildDescription'),
    OnOneLine(CustomMessage('UiChildLabel')), True, True);
  BuildAccountPage;

  // Page 2: an optional connection folder (config.toml without keys.json) or developer bundle (config.toml +
  // keys.json).  It is a plain text page, not Inno's folder-picker page: that one rejects an empty value before
  // NextButtonClick runs, so the folder could not really be optional.  NextButtonClick checks it instead.
  BundlePage := CreateInputQueryPage(ChildPage.ID, CustomMessage('UiBundleTitle'), CustomMessage('UiBundleDescription'),
    '');
  BundlePage.Add(CustomMessage('UiBundleLabel'), False);
  BuildFolderPage;

  // Page 3 (connection folder or added child): the 8-character pairing code from the parent dashboard.
  CodePage := CreateInputQueryPage(BundlePage.ID, CustomMessage('UiCodeTitle'), CustomMessage('UiCodeDescription'), '');
  CodePage.Add(CustomMessage('UiCodeLabel'), False);
end;

// Skip pages that do not apply to the current PC or chosen mode.
function ShouldSkipPage(PageID: Integer): Boolean;
begin
  Result := False;
  if PageID = ModePage.ID then
    Result := not WasInstalled
  else if PageID = BundlePage.ID then
    Result := IsUpdateOnly or IsAddChild
  else if PageID = CodePage.ID then
    Result := IsUpdateOnly or (not IsAddChild and not IsConnectionFolder);
end;

// A code typed for one choice must not be used for another: "Pair again" with the code of "Add a child" would
// replace the pairing of the whole PC.  So the box is emptied when the mode, the account or the folder changed.
procedure ForgetOldCode;
var
  Choice: String;
begin
  Choice := IntToStr(ModePage.SelectedValueIndex) + '|' + SelectedChild + '|' + BundleFolder;
  if Choice <> CodeBelongsTo then
    CodePage.Values[0] := '';
  CodeBelongsTo := Choice;
end;

// Check the page before letting the wizard move on.
function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  if CurPageID = wpLicense then
    // The next pages ask the program for data.  If it cannot be unpacked the parent can still type the account
    // name; PrepareToInstall tries again and stops there if it must.
    EnsureStaged
  else if CurPageID = ChildPage.ID then
    Result := LeaveAccountPage
  else if CurPageID = BundlePage.ID then
    Result := LeaveFolderPage
  else if CurPageID = CodePage.ID then
  begin
    if not IsValidEnrollCode(CodePage.Values[0]) then
    begin
      MsgBox(CustomMessage('UiCodeMalformed'), mbError, MB_OK);
      Result := False;
    end;
  end;
end;

// The server line of the summary.
function ReadyServerText: String;
begin
  if IsUpdateOnly or IsAddChild then
    Result := CustomMessage('UiReadyUnchanged')
  else if IsConnectionFolder then
    Result := ServerAddress
  else if BundleFolder <> '' then
    Result := BundleFolder  // a developer bundle: its server is not read here, so name the folder
  else
    Result := CustomMessage('UiReadyNoServer');
end;

// The text of the "Ready to Install" page: where the program and its data go, for whom, and which server.
function UpdateReadyMemo(Space, NewLine, MemoUserInfoInfo, MemoDirInfo, MemoTypeInfo, MemoComponentsInfo,
  MemoGroupInfo, MemoTasksInfo: String): String;
begin
  Result := CustomMessage('UiReadyProgram') + ':' + NewLine + Space + ExpandConstant('{app}') + NewLine + NewLine
    + CustomMessage('UiReadyData') + ':' + NewLine + Space + ExpandConstant('{commonappdata}\OGK') + NewLine + NewLine
    + CustomMessage('UiReadyAccount') + ':' + NewLine + Space + SelectedChild + NewLine + NewLine
    + CustomMessage('UiReadyServer') + ':' + NewLine + Space + ReadyServerText;
end;

// --- preflight: runs after "Install" is pressed, but BEFORE anything is copied or changed ------------------

// Called by Setup right before copying.  Returning text stops the installation with that text and nothing has
// been changed yet.  Order: pinned folder check, unpack (if no page did it), preflight, and (upgrade only) stop the old service.
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  StepText, PreflightParams: String;
  Code: Integer;
begin
  Result := '';
  // A /DIR switch must not move the pinned tray path: only the 64-bit Program Files\OGK is allowed.
  if (not Is64BitInstallMode) or (CompareText(TrimSlash(ExpandConstant('{app}')), TrimSlash(ExpandConstant('{autopf}\OGK'))) <> 0) then
  begin
    Result := CustomMessage('UiWrongDir');
    Exit;
  end;
  IsUpgradeRun := OgkAlreadyInstalled;
  if not StagePayload then
  begin
    Result := CustomMessage('UiStageMissing');
    Exit;
  end;
  PreflightParams := 'setup preflight ' + ChildArguments;
  // A wrong connection folder is refused here, while the old service still runs and before a code is spent.
  if IsConnectionFolder then
    PreflightParams := PreflightParams + ' --connection="' + BundleFolder + '"';
  Code := RunSetupStep(StageExe, PreflightParams, StepText);
  if Code <> 0 then
  begin
    Result := FailureMessage(Code, StepText);
    Exit;
  end;
  if IsUpgradeRun then
  begin
    // The old service must be stopped (and its files released) before Inno overwrites them.  It runs from the
    // staged exe, which always exists here and is the new build; the installed exe may be missing or older.
    Code := RunSetupStep(StageExe, 'setup stop', StepText);
    if Code <> 0 then
      Result := FailureMessage(Code, StepText);
  end;
end;

// --- apply: runs after the files are copied ------------------------------------------------------------------

// Run `setup pair`, or `setup add-child` for an added child, once.  Two temporary UTF-8 files in {tmp} carry the
// account name and the code, so neither appears on a command line or in the setup log.  Both are deleted in
// `finally`.
function RunPairAttempt(const PairCode: String; var StepText: String): Integer;
var
  ChildFile, CodeFile, Params: String;
begin
  LastResultCode := '';  // an attempt that cannot even start must not be judged by the code of an earlier step
  ChildFile := ExpandConstant('{tmp}\ogk-child.txt');
  CodeFile := ExpandConstant('{tmp}\ogk-code.txt');
  if IsAddChild then
    Params := 'setup add-child --child="' + ChildFile + '" --code-file="' + CodeFile + '"'
  else
    Params := 'setup pair --child="' + ChildFile + '" --connection="' + BundleFolder + '" --code-file="' + CodeFile + '"';
  try
    if SaveStringToFile(ChildFile, Utf8Encode(SelectedChild), False)
      and SaveStringToFile(CodeFile, Utf8Encode(Trim(PairCode)), False) then
      Result := RunSetupStep(ExpandConstant('{app}\ogk-service\ogk-service.exe'), Params, StepText)
    else
    begin
      StepText := CustomMessage('UiStepNotRun');
      Result := STEP_NOT_RUN;
    end;
  finally
    DeleteFile(ChildFile);
    DeleteFile(CodeFile);
  end;
end;

// Show the pairing failure message and ask the parent for a new code (True = try again, False = give up).
function PromptForRetryCode(const ErrorText: String; var NewCode: String): Boolean;
var
  Form: TSetupForm;
  ErrorBox: TNewMemo;
  PromptLabel: TNewStaticText;
  CodeEdit: TNewEdit;
  RetryButton, GiveUpButton: TNewButton;
begin
  Result := False;
  // Inno Setup 6.6.0 changed this function: the size is now given here, unscaled, and is read-only afterwards.
#if Ver >= EncodeVer(6, 6, 0)
  Form := CreateCustomForm(460, 254, False, False);
#else
  Form := CreateCustomForm();
  Form.ClientWidth := ScaleX(460);
  Form.ClientHeight := ScaleY(254);
#endif
  try
    Form.Caption := CustomMessage('UiCodeTitle');
    Form.Position := poScreenCenter;

    ErrorBox := TNewMemo.Create(Form);
    ErrorBox.Parent := Form;
    ErrorBox.Left := ScaleX(16);
    ErrorBox.Top := ScaleY(12);
    ErrorBox.Width := Form.ClientWidth - ScaleX(32);
    ErrorBox.Height := ScaleY(112);
    ErrorBox.ReadOnly := True;
    ErrorBox.WordWrap := True;
    ErrorBox.ScrollBars := ssVertical;
    ErrorBox.Text := ErrorText;

    PromptLabel := TNewStaticText.Create(Form);
    PromptLabel.Parent := Form;
    PromptLabel.Left := ScaleX(16);
    PromptLabel.Top := ErrorBox.Top + ErrorBox.Height + ScaleY(10);
    PromptLabel.Width := Form.ClientWidth - ScaleX(32);
    PromptLabel.AutoSize := False;
    PromptLabel.Height := ScaleY(38);
    PromptLabel.WordWrap := True;
    PromptLabel.Caption := CustomMessage('UiCodeLabel');

    CodeEdit := TNewEdit.Create(Form);
    CodeEdit.Parent := Form;
    CodeEdit.Left := ScaleX(16);
    CodeEdit.Top := PromptLabel.Top + PromptLabel.Height + ScaleY(6);
    CodeEdit.Width := Form.ClientWidth - ScaleX(32);
    CodeEdit.Text := '';

    GiveUpButton := TNewButton.Create(Form);
    GiveUpButton.Parent := Form;
    GiveUpButton.Caption := CustomMessage('UiPairGiveUp');
    GiveUpButton.Width := ScaleX(170);
    GiveUpButton.Height := ScaleY(26);
    GiveUpButton.Left := Form.ClientWidth - ScaleX(16) - GiveUpButton.Width;
    GiveUpButton.Top := Form.ClientHeight - ScaleY(14) - GiveUpButton.Height;
    GiveUpButton.Cancel := True;
    GiveUpButton.ModalResult := mrCancel;

    RetryButton := TNewButton.Create(Form);
    RetryButton.Parent := Form;
    RetryButton.Caption := CustomMessage('UiPairRetry');
    RetryButton.Width := ScaleX(170);
    RetryButton.Height := ScaleY(26);
    RetryButton.Left := GiveUpButton.Left - ScaleX(8) - RetryButton.Width;
    RetryButton.Top := GiveUpButton.Top;
    RetryButton.Default := True;
    RetryButton.ModalResult := mrOk;

    Form.ActiveControl := CodeEdit;
    if Form.ShowModal() = mrOk then
    begin
      NewCode := CodeEdit.Text;
      Result := True;
    end;
  finally
    Form.Free();
  end;
end;

// True only for the results where trying again with a code can help.  For every other one (a bad folder, a wrong
// certificate, a service that does not start, a step that did not run) the wizard shows the text and asks nothing.
function NewCodeCanHelp(const ResultCode: String): Boolean;
begin
  Result := (ResultCode = 'code_not_found') or (ResultCode = 'code_used') or (ResultCode = 'code_expired')
    or (ResultCode = 'code_malformed') or (ResultCode = 'too_many_tries') or (ResultCode = 'unreachable')
    or (ResultCode = 'server_error') or (ResultCode = 'outcome_unknown');
end;

// Run `setup pair` or `setup add-child` in a retry loop: on failure, show the step's text and let the parent
// enter a new code or give up.  Returns 0 when pairing succeeded (including after a retry), or the last failure code on give-up.
function PairWithRetry(var StepText: String): Integer;
var
  CurrentCode, NextCode: String;
begin
  CurrentCode := CodePage.Values[0];
  while True do
  begin
    Result := RunPairAttempt(CurrentCode, StepText);
    if (Result = 0) or (not NewCodeCanHelp(LastResultCode)) then
      Exit;
    while True do
    begin
      if not PromptForRetryCode(FailureMessage(Result, StepText), NextCode) then
        Exit;
      if IsValidEnrollCode(NextCode) then
      begin
        CurrentCode := NextCode;
        Break;
      end;
      MsgBox(CustomMessage('UiCodeMalformed'), mbError, MB_OK);
    end;
  end;
end;

// Run `setup pair` (connection folder), `setup apply` (developer bundle / update), or `setup apply` followed by
// `setup add-child` (added child: the updated service must be running before it is asked) from the installed copy.
// If it fails, show why.  A fresh install may be rolled back with the uninstaller; an upgrade never is, because
// the uninstaller would delete the enrollment and the backups.  Either way ApplyFailed makes the setup exit with
// a non-zero code (GetCustomSetupExitCode).
procedure ApplyInstall;
var
  StepText, ApplyParams: String;
  Code, UninstallCode: Integer;
  Uninstaller: String;
  Launched: Boolean;
begin
  if IsAddChild then
  begin
    Code := RunSetupStep(ExpandConstant('{app}\ogk-service\ogk-service.exe'), 'setup apply ' + ChildArguments, StepText);
    if Code = 0 then
    begin
      Code := PairWithRetry(StepText);
      AddChildFailed := (Code <> 0) and (LastResultCode <> 'service_not_running');
    end;
  end
  else if IsConnectionFolder then
    Code := PairWithRetry(StepText)
  else
  begin
    ApplyParams := 'setup apply ' + ChildArguments;
    // Without this flag `setup apply` keeps the installed enrollment and ignores the chosen bundle.
    if IsPairAgain then
      ApplyParams := ApplyParams + ' --reprovision';
    Code := RunSetupStep(ExpandConstant('{app}\ogk-service\ogk-service.exe'), ApplyParams, StepText);
  end;
  if Code = 0 then
  begin
    // Pairing again freed the other children's accounts: the parent must hear it now, the only time.
    if LastResultCode = 'children_released' then
      MsgBox(StepText, mbInformation, MB_OK);
    Exit;
  end;
  ApplyFailed := True;  // whatever happens next, the finish page must not claim success
  if AddChildFailed then
  begin
    // The update itself worked, so neither "the upgrade failed" nor a DNS repair applies.
    MsgBox(FailureMessage(Code, StepText) + #13#10#13#10 + CustomMessage('UiAddChildFailed'), mbError, MB_OK);
    Exit;
  end;
  if IsUpgradeRun then
  begin
    MsgBox(FailureMessage(Code, StepText) + #13#10#13#10 + CustomMessage('UiApplyFailedUpgrade'), mbError, MB_OK);
    Exit;
  end;
  Uninstaller := ExpandConstant('{uninstallexe}');
  if MsgBox(FailureMessage(Code, StepText) + #13#10#13#10 + CustomMessage('UiApplyFailedFresh'), mbError, MB_YESNO)
    <> IDYES then
    Exit;
  // The rollback is the standard uninstaller.  It can fail to start or exit non-zero (its own `setup remove` may
  // refuse), and then the PC is NOT back as it was, so say so instead of staying silent.
  UninstallCode := -1;
  Launched := False;
  if FileExists(Uninstaller) then
    Launched := Exec(Uninstaller, '/SILENT', '', SW_SHOW, ewWaitUntilTerminated, UninstallCode);
  if (not Launched) or (UninstallCode <> 0) then
  begin
    RollbackFailed := True;
    MsgBox(CustomMessage('UiRollbackFailed') + ' ' + IntToStr(UninstallCode), mbError, MB_OK);
  end;
end;

// Called by Setup at the very end.  A non-zero value becomes the exit code of OGK-Setup.exe, so a failed apply
// is visible to whoever started the setup (the lab, a script), not only on the finish page.
function GetCustomSetupExitCode: Integer;
begin
  Result := 0;
  if RollbackFailed then
    Result := EXIT_ROLLBACK_FAILED
  else if ApplyFailed then
    Result := EXIT_APPLY_FAILED;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
    ApplyInstall;
end;

// Called when a page is shown.  The agreement page gets its own header, because Setup writes "License Agreement"
// there each time.  The account and folder pages read the PC again, but not when only the wait page was closed
// (Busy).  The last page shows the "done" text (and how to uninstall), or a failure line if apply failed.
procedure CurPageChanged(CurPageID: Integer);
begin
  if CurPageID = CodePage.ID then
    ForgetOldCode;
  if CurPageID = wpLicense then
  begin
    WizardForm.PageNameLabel.Caption := CustomMessage('UiAgreementTitle');
    WizardForm.PageDescriptionLabel.Caption := CustomMessage('UiAgreementIntro');
  end;
  if (CurPageID = ChildPage.ID) and not Busy then
    FillAccountList;
  if (CurPageID = BundlePage.ID) and not Busy then
    EnterFolderPage;
  if CurPageID = wpFinished then
  begin
    if AddChildFailed then
      WizardForm.FinishedLabel.Caption := CustomMessage('UiAddChildFailed')
    else if ApplyFailed then
      WizardForm.FinishedLabel.Caption := CustomMessage('UiFinishFailed')
    else
      WizardForm.FinishedLabel.Caption := CustomMessage('OgkDoneText');
  end;
end;

// --- uninstall -------------------------------------------------------------------------------------------------

// `setup remove` runs here, AFTER the parent confirmed the uninstall (InitializeUninstall would run before the
// confirmation).  It restores DNS, firewall rules, policy values and the other settings, and only then do the
// files go.  If it cannot start or fails, we show why and Abort, so Inno deletes nothing and it can be run again.
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  StepText: String;
  Code: Integer;
begin
  if CurUninstallStep = usUninstall then
  begin
    // --verify-host: the name looked up with ordinary DNS after the restore (the constant at the top of this file).
    Code := RunSetupStep(ExpandConstant('{app}\ogk-service\ogk-service.exe'),
      'setup remove --verify-host "{#VerifyHost}"', StepText);
    if Code <> 0 then
    begin
      MsgBox(FailureMessage(Code, StepText) + #13#10#13#10 + CustomMessage('UiRemoveAborted'), mbError, MB_OK);
      Abort;
    end;
    // Success: show what was restored and what was left because it had changed (reported by the step).
    if StepText <> '' then
      SuppressibleMsgBox(StepText, mbInformation, MB_OK, IDOK);
  end;
end;
