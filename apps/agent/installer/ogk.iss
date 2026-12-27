; OGK setup wizard (Inno Setup 6.4 or newer).  Owner: SV-Client · Task: T-060
;
; What this file does, in one paragraph: it is only the "front door".  It asks the parent for consent and for the
; child's Windows account, copies the frozen programs, and then asks `ogk-service.exe setup <step>` to do every
; real change (service, folder permissions, secrets, DNS).  All of that logic lives in tested Python code
; (apps/agent/ogk_agent/setup/), never here.  This wizard never switches on the DoH firewall and browser
; hardening: that is a separate lab step described in docs/guides/WINDOWS_DEMO.md.
;
; How to build it: `uv run --no-sync python apps\agent\installer\build.py` (it freezes the programs, renders
; consent.txt and messages.iss with `setup texts`, then calls ISCC.exe on this file).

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
; The license page IS the guardian consent page (text rendered from the VI and EN catalogs by `setup texts`).
LicenseFile={#BuildDir}\consent.txt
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
; any change, to run `setup preflight` from it (dontcopy = never copied to the PC).  Inno stores identical files once.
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
  EXIT_APPLY_FAILED = 20;     // `setup apply` failed after the files were copied
  EXIT_ROLLBACK_FAILED = 21;  // ... and the rollback uninstall of a fresh install failed too
  SERVICE_NAME = 'OGKService';  // the Windows service; its registration marks an earlier install

var
  ChildPage: TInputQueryWizardPage;  // asks for the child's Windows account name
  BundlePage: TInputQueryWizardPage; // asks for the optional provisioning folder (free text, may stay empty)
  IsUpgradeRun: Boolean;             // True when OGK was already installed when this run started
  StageExe: String;                  // the staged ogk-service.exe used for the preflight
  ApplyFailed: Boolean;              // True when `setup apply` failed, so the last page must not say "done"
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
  if not Result then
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

// The provisioning folder as the command line must carry it: no trailing slash (a slash before the closing quote
// would escape the quote), except for a drive root such as E:\, which keeps "\." so it stays a real folder
// ("E:" alone means the current folder of drive E).
function BundleFolder: String;
begin
  Result := TrimSlash(BundlePage.Values[0]);
  if (Length(Result) = 2) and (Result[2] = ':') then
    Result := Result + '\.';
end;

// The command-line part that names the child and (if given) the provisioning folder.  Both are validated on
// their pages, so quoting them is enough.  The "=" form keeps a name that starts with "-" from being read as a flag.
function ChildArguments: String;
begin
  Result := '--child="' + Trim(ChildPage.Values[0]) + '"';
  if BundleFolder <> '' then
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

// The "Browse..." button of the provisioning page: pick a folder and put it into the text box.
procedure BrowseForBundle(Sender: TObject);
var
  Folder: String;
begin
  Folder := TrimSlash(BundlePage.Values[0]);
  if BrowseForFolder(CustomMessage('UiBundleLabel'), Folder, False) then
    BundlePage.Values[0] := TrimSlash(Folder);
end;

// Build our two pages and name the consent radio buttons.  Nothing is changed on the PC here.
procedure InitializeWizard;
var
  BrowseButton: TNewButton;
begin
  // The license page is the consent page; its two radio buttons say what the parent agrees to.
  WizardForm.LicenseAcceptedRadio.Caption := CustomMessage('OgkConsentAccept');
  WizardForm.LicenseNotAcceptedRadio.Caption := CustomMessage('UiConsentDecline');

  // Page 1: the child's Windows account (required).
  ChildPage := CreateInputQueryPage(wpLicense, CustomMessage('UiChildTitle'), CustomMessage('UiChildDescription'), '');
  ChildPage.Add(CustomMessage('UiChildLabel'), False);

  // Page 2: an optional folder made by the provisioning tool (config, keys, CA file, refresh token).  It is a plain
  // text page, not Inno's folder-picker page: that one rejects an empty value before NextButtonClick runs, so the
  // folder could not really be optional (an upgrade needs none).  NextButtonClick checks it instead.
  BundlePage := CreateInputQueryPage(ChildPage.ID, CustomMessage('UiBundleTitle'), CustomMessage('UiBundleDescription'),
    '');
  BundlePage.Add(CustomMessage('UiBundleLabel'), False);
  BrowseButton := TNewButton.Create(WizardForm);
  BrowseButton.Parent := BundlePage.Surface;
  BrowseButton.Caption := SetupMessage(msgButtonWizardBrowse);
  BrowseButton.Left := BundlePage.Edits[0].Left;
  BrowseButton.Top := BundlePage.Edits[0].Top + BundlePage.Edits[0].Height + ScaleY(8);
  BrowseButton.Width := WizardForm.NextButton.Width;
  BrowseButton.Height := WizardForm.NextButton.Height;
  BrowseButton.OnClick := @BrowseForBundle;
end;

// Check what the parent typed before letting the wizard move on.
function NextButtonClick(CurPageID: Integer): Boolean;
var
  Child, Bundle: String;
begin
  Result := True;
  if CurPageID = ChildPage.ID then
  begin
    Child := Trim(ChildPage.Values[0]);
    if Child = '' then
    begin
      MsgBox(CustomMessage('UiChildRequired'), mbError, MB_OK);
      Result := False;
    end
    // Characters that cannot be in a Windows account name; refusing them also keeps the command line safe.
    else if ContainsAnyOf(Child, '"/\[]:;|=,+*?<>%') then
    begin
      MsgBox(CustomMessage('UiChildInvalid'), mbError, MB_OK);
      Result := False;
    end;
  end
  else if CurPageID = BundlePage.ID then
  begin
    Bundle := BundleFolder;
    // Empty is fine (no provisioning folder).  Otherwise it must be a real folder with no quote in its name.
    if (Bundle <> '') and (ContainsAnyOf(Bundle, '"') or (Length(Bundle) < 4) or (not DirExists(Bundle))) then
    begin
      MsgBox(CustomMessage('UiBundleMissing'), mbError, MB_OK);
      Result := False;
    end;
  end;
end;

// --- preflight: runs after "Install" is pressed, but BEFORE anything is copied or changed ------------------

// Unpack the payload to {tmp} and check that the onedir folder really arrived (the exe and the _internal folder).
function StagePayload: Boolean;
var
  StageDir: String;
begin
  StageDir := ExpandConstant('{tmp}\stage\ogk-service');
  StageExe := StageDir + '\ogk-service.exe';
  // The literal destination prefix selects exactly the files declared with "dontcopy" above.  An extraction error
  // (full disk, damaged payload) raises; it means "nothing was unpacked", not a crash of the wizard.
  try
    ExtractTemporaryFiles('{tmp}\stage\ogk-service\*');
    Result := FileExists(StageExe) and DirExists(StageDir + '\_internal');
  except
    Result := False;
  end;
end;

// Called by Setup right before copying.  Returning text stops the installation with that text and nothing has
// been changed yet.  Order: pinned folder check, unpack, preflight, and (upgrade only) stop the old service.
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  StepText: String;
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
  Code := RunSetupStep(StageExe, 'setup preflight ' + ChildArguments, StepText);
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

// Run `setup apply` from the installed copy.  If it fails, show why.  A fresh install may be rolled back with the
// uninstaller; an upgrade never is, because the uninstaller would delete the enrollment and the backups.  Either
// way ApplyFailed makes the setup exit with a non-zero code (GetCustomSetupExitCode).
procedure ApplyInstall;
var
  StepText: String;
  Code, UninstallCode: Integer;
  Uninstaller: String;
  Launched: Boolean;
begin
  Code := RunSetupStep(ExpandConstant('{app}\ogk-service\ogk-service.exe'), 'setup apply ' + ChildArguments, StepText);
  if Code = 0 then
    Exit;
  ApplyFailed := True;  // whatever happens next, the finish page must not claim success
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

// Show the catalog's "done" text (and how to uninstall) on the last page, or a failure line if apply failed.
procedure CurPageChanged(CurPageID: Integer);
begin
  if CurPageID = wpFinished then
  begin
    if ApplyFailed then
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
