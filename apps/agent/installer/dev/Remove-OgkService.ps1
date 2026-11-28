<#
.SYNOPSIS
  Developer removal of the OGK Windows service from a TEST machine (run as Administrator).

.DESCRIPTION
  *** WARNING: TEST MACHINES ONLY. IT REMOVES THE SERVICE INSTALLED BY Install-OgkService.ps1,
  WHICH RUNS AS SYSTEM FROM A REPOSITORY PATH. ***

  Stops the service if it runs, waits until it has stopped, and deletes the registration.
  It leaves %ProgramData%\OGK in place (the data of the agent); delete it yourself if you
  want a completely clean machine.

  Owner: SV-Client · Task: T-013
#>
$ErrorActionPreference = 'Stop'
$ServiceName = 'OGKService'

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from an elevated (Administrator) PowerShell.'
}
$service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if (-not $service) { Write-Host "$ServiceName is not installed."; return }
if ($service.Status -ne 'Stopped') {
    Stop-Service $ServiceName -Force
    $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
}
# sc.exe reports errors only through its exit code; PowerShell does not throw for it.
# 'Continue' so that Windows PowerShell 5.1 does not turn a stderr line into a raw error
# before the exit code is checked.
$ErrorActionPreference = 'Continue'
$output = & sc.exe delete $ServiceName 2>&1 | Out-String
$ErrorActionPreference = 'Stop'
if ($LASTEXITCODE -ne 0) { throw "sc.exe delete $ServiceName failed with exit code $LASTEXITCODE.`n$output" }
Write-Host "$ServiceName removed."
