<#
.SYNOPSIS
  Developer install of the OGK Windows service on a TEST machine (run as Administrator).

.DESCRIPTION
  Registers `<venv>\Scripts\python.exe -m ogk_agent.service` as the service program, LocalSystem,
  manual start, with the SCM recovery policy of docs/en/04_SECURITY_CIA.md (restart after 5 s,
  5 s, then 30 s) and the failure-actions flag, so that a service which stops with an error is
  restarted too. The display name and description come from the message catalog (NT1: the name
  says plainly what the service does).

  Why not `python -m ogk_agent.service install`? pywin32 would register its own
  `pythonservice.exe`, which cannot find `python312.dll` when Python lives in a uv-managed folder
  (the SCM waits 30 s and fails with error 1053). The packaged installer (T-060) uses the same
  idea with the frozen service executable.

  Owner: SV-Client · Task: T-013. Remove it again with Remove-OgkService.ps1.

.PARAMETER RepoRoot
  The repository folder (default: three levels above this script).
.PARAMETER Lang
  'vi' (default) or 'en': the language of the service name and description.
#>
param(
    [string]$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..\..')).Path,
    [ValidateSet('vi', 'en')][string]$Lang = 'vi'
)
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from an elevated (Administrator) PowerShell.'
}
$python = Join-Path $RepoRoot '.venv\Scripts\python.exe'
if (-not (Test-Path $python)) { throw "Not found: $python . Run 'uv sync --all-packages' in $RepoRoot first." }

# Read the two texts from the catalog (UTF-8 end to end so Vietnamese letters survive).
$env:PYTHONUTF8 = '1'
$env:OGK_INSTALL_LANG = $Lang
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
# Two lines: the display name, then the description.
$lines = @(& $python -c "from ogk_agent.service.identity import service_texts; [print(t) for t in service_texts()]")
if ($lines.Count -ne 2) { throw 'Could not read the service texts from the message catalog.' }
$display, $description = $lines[0], $lines[1]

if (Get-Service -Name OGKService -ErrorAction SilentlyContinue) { throw 'OGKService already exists. Run Remove-OgkService.ps1 first.' }
New-Service -Name OGKService -BinaryPathName "`"$python`" -m ogk_agent.service" `
    -DisplayName $display -Description $description -StartupType Manual | Out-Null
# The account is LocalSystem (New-Service default). Recovery: restart after 5 s, 5 s, 30 s.
sc.exe failure OGKService reset= 86400 actions= restart/5000/restart/5000/restart/30000 | Out-Null
# Also restart when the service stops WITH AN ERROR (without this flag only a crash restarts it).
sc.exe failureflag OGKService 1 | Out-Null
Write-Host "Installed OGKService ($Lang). Start it with:  Start-Service OGKService"
Get-Service OGKService | Format-List Name, DisplayName, Status, StartType
