<#
.SYNOPSIS
  Developer removal of the OGK Windows service from a TEST machine (run as Administrator).

.DESCRIPTION
  Stops the service if it runs, waits until the process is gone, and deletes the registration.
  It leaves %ProgramData%\OGK in place (the data of the agent); delete it yourself if you want a
  completely clean machine.

  Owner: SV-Client · Task: T-013
#>
$ErrorActionPreference = 'Stop'
$service = Get-Service -Name OGKService -ErrorAction SilentlyContinue
if (-not $service) { Write-Host 'OGKService is not installed.'; return }
if ($service.Status -ne 'Stopped') {
    Stop-Service OGKService -Force
    $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(20))
}
sc.exe delete OGKService | Out-Null
Write-Host 'OGKService removed.'
