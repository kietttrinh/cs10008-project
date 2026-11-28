<#
.SYNOPSIS
  Developer install of the OGK Windows service on a TEST machine (run as Administrator).

.DESCRIPTION
  *** WARNING: TEST MACHINES ONLY. THE SERVICE RUNS AS SYSTEM FROM A REPOSITORY PATH. ***
  Anyone who can write to the repository folder or to the virtual environment can make
  Windows run their code as SYSTEM. The script therefore refuses to install when those
  paths are writable by BUILTIN\Users, Authenticated Users or Everyone, unless you pass
  -AllowWritableTree (and accept the risk on a throw-away machine). The real installer
  (T-060) installs a frozen executable under Program Files instead.

  Registers `<venv>\Scripts\python.exe -I -m ogk_agent.service` as the service program,
  LocalSystem, manual start. `-I` (isolated mode) makes Python ignore PYTHON* variables,
  the user's site-packages and the current folder, so nothing outside the virtual
  environment can slip code into the SYSTEM process; the editable install still works
  because its .pth files live inside the virtual environment.

  Recovery (deliberate, docs/en/04_SECURITY_CIA.md): restart after 5 s, 5 s, then 30 s for
  every later failure (the counter resets after a day), plus the failure-actions flag so a
  service that stops WITH AN ERROR is restarted too. A parental-control agent must keep
  coming back. The script reads the configuration back and fails if it is not exactly that.

  The display name and description come from the message catalog (NT1: the name says
  plainly what the service does).

  Why not `python -m ogk_agent.service install`? pywin32 would register its own
  `pythonservice.exe`, which cannot find `python312.dll` when Python lives in a uv-managed
  folder (the SCM waits 30 s and fails with error 1053).

  Owner: SV-Client · Task: T-013. Remove it again with Remove-OgkService.ps1.

.PARAMETER RepoRoot
  The repository folder (default: four levels above this script).
.PARAMETER Lang
  'vi' (default) or 'en': the language of the service name and description.
.PARAMETER AllowWritableTree
  Install even if the repository or python.exe is writable by ordinary users (prints a warning).
#>
param(
    [string]$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..\..')).Path,
    [ValidateSet('vi', 'en')][string]$Lang = 'vi',
    [switch]$AllowWritableTree
)
$ErrorActionPreference = 'Stop'
$ServiceName = 'OGKService'

function Invoke-Sc {
    # sc.exe reports errors only through its exit code; PowerShell does not throw for it.
    param([Parameter(Mandatory)][string[]]$Arguments)
    # Windows PowerShell 5.1 would turn a stderr line into a raw error under 'Stop'
    # before the exit code is checked; inside this function the exit code decides.
    $ErrorActionPreference = 'Continue'
    $output = & sc.exe @Arguments 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe $($Arguments -join ' ') failed with exit code $LASTEXITCODE.`n$output"
    }
    return $output
}

function Get-WritableByEveryone {
    # Returns the ordinary-user groups that may write to $Path. Groups are compared by SID
    # (not by name) so the check also works on a Vietnamese Windows.
    param([Parameter(Mandatory)][string]$Path)
    $broad = @{ 'S-1-5-32-545' = 'BUILTIN\Users'; 'S-1-5-11' = 'Authenticated Users'; 'S-1-1-0' = 'Everyone' }
    $rights = [Security.AccessControl.FileSystemRights]
    $writeMask = [int]($rights::WriteData -bor $rights::AppendData -bor $rights::Delete -bor `
            $rights::DeleteSubdirectoriesAndFiles -bor $rights::ChangePermissions -bor $rights::TakeOwnership)
    $writeMask = $writeMask -bor 0x40000000 -bor 0x10000000  # GENERIC_WRITE, GENERIC_ALL
    $found = @()
    foreach ($rule in (Get-Acl -LiteralPath $Path).Access) {
        if ($rule.AccessControlType -ne 'Allow') { continue }
        try { $sid = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { continue }
        if ($broad.ContainsKey($sid) -and (([int]$rule.FileSystemRights) -band $writeMask)) { $found += $broad[$sid] }
    }
    return $found | Select-Object -Unique
}

function Assert-RecoveryPolicy {
    # Read the failure configuration back: three RESTART actions (5 s, 5 s, 30 s) and the flag.
    $failure = Invoke-Sc -Arguments @('qfailure', $ServiceName)
    $delays = @([regex]::Matches($failure, 'RESTART\s+--\s+Delay\s*=\s*(\d+)') | ForEach-Object { [int]$_.Groups[1].Value })
    if (($delays -join ',') -ne '5000,5000,30000') {
        throw "Recovery policy not applied (restart delays found: '$($delays -join ',')').`n$failure"
    }
    $flag = Invoke-Sc -Arguments @('qfailureflag', $ServiceName)
    if ($flag -notmatch 'TRUE') { throw "Failure-actions flag not set.`n$flag" }
}

Write-Warning 'TEST MACHINES ONLY: the service will run as SYSTEM from a repository path.'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from an elevated (Administrator) PowerShell.'
}
$python = Join-Path $RepoRoot '.venv\Scripts\python.exe'
if (-not (Test-Path $python)) { throw "Not found: $python . Run 'uv sync --all-packages' in $RepoRoot first." }

foreach ($path in @($python, $RepoRoot)) {
    $groups = @(Get-WritableByEveryone -Path $path)
    if ($groups.Count -eq 0) { continue }
    $message = "$path is writable by $($groups -join ', '): any user could run code as SYSTEM."
    if (-not $AllowWritableTree) { throw "$message Fix the folder permissions, or pass -AllowWritableTree on a throw-away test machine." }
    Write-Warning "$message Continuing because -AllowWritableTree was given."
}

# Read the two texts from the catalog. -X utf8 keeps the Vietnamese letters intact
# (-I ignores the PYTHONUTF8 variable); OGK_INSTALL_LANG is not a PYTHON* variable.
$env:OGK_INSTALL_LANG = $Lang
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$lines = @(& $python -I -X utf8 -c "from ogk_agent.service.identity import service_texts; [print(t) for t in service_texts()]")
if ($LASTEXITCODE -ne 0 -or $lines.Count -ne 2) { throw 'Could not read the service texts from the message catalog.' }
$display, $description = $lines[0], $lines[1]

if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) { throw "$ServiceName already exists. Run Remove-OgkService.ps1 first." }
New-Service -Name $ServiceName -BinaryPathName "`"$python`" -I -m ogk_agent.service" `
    -DisplayName $display -Description $description -StartupType Manual | Out-Null
try {
    # The account is LocalSystem (New-Service default). Recovery: 5 s, 5 s, then 30 s.
    Invoke-Sc -Arguments @('failure', $ServiceName, 'reset=', '86400', 'actions=', 'restart/5000/restart/5000/restart/30000') | Out-Null
    # Also restart when the service stops WITH AN ERROR (without this flag only a crash restarts it).
    Invoke-Sc -Arguments @('failureflag', $ServiceName, '1') | Out-Null
    Assert-RecoveryPolicy
}
catch {
    # Never leave a half-configured service behind (one that would not come back).
    & sc.exe delete $ServiceName | Out-Null
    throw
}
Write-Host "Installed $ServiceName ($Lang). Start it with:  Start-Service $ServiceName"
Get-Service $ServiceName | Format-List Name, DisplayName, Status, StartType
