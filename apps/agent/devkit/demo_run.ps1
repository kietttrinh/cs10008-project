<#
.SYNOPSIS
  One-command demo of the OGK agent on a Windows TEST machine (development tool, never packaged).

.DESCRIPTION
  Run it from an ELEVATED (Administrator) PowerShell window on the machine's own screen:

      cd <repository root>
      .\apps\agent\devkit\demo_run.ps1

  It prepares a throw-away data folder, signs a demo policy, starts the agent in this window
  with the developer tray stand-in (this window IS the visible tray, NT1) and, when you stop it
  with Ctrl+C, puts the DNS settings of every adapter back exactly as they were.

  What the demo policy does:
    * daily quota of -QuotaMinutes minutes (default 3), 60 s grace, then the screen locks;
    * blocks the domain -BlockDomain (default blocked-1.example) through the local DNS proxy;
    * blocks the program ping.exe BY ITS SHA-256: a renamed copy %TEMP%\game.exe is ended.

  WARNING: while it runs, every network adapter that is Up points its DNS at 127.0.0.1 / ::1
  (the OGK proxy). If the window is closed without Ctrl+C, run:
      python -m ogk_agent.service dns-restore        (with the same ProgramData value, see below)

.PARAMETER QuotaMinutes
  Daily quota in minutes (weekday and weekend). Small values make the lock easy to see.

.PARAMETER BlockDomain
  A test domain to block. Use only *.example or *.test names.

.PARAMETER Resume
  Reuse the data folder of the previous run (counter, policy, backup) instead of making a new one.
  Use it after a reboot to see that the counter resumes where it was.

.PARAMETER AnySession
  Treat THIS Windows session as the console session. Needed over Remote Desktop (or a Hyper-V
  "enhanced session"), where you sit in a different session from the physical console and the
  agent would otherwise enforce nothing (the demo prints `dev_tray: console_session_required`).
  It is switched on automatically when the session of this window differs from the console session. Demo only.

.PARAMETER AutoStopSeconds
  Stop by itself after this many seconds (used for automatic checks). 0 = run until Ctrl+C.

Owner: SV-Client · Tasks: T-021, T-030, T-031
#>
param(
    [int]$QuotaMinutes = 3,
    [string]$BlockDomain = 'blocked-1.example',
    [int]$AutoStopSeconds = 0,
    [switch]$Resume,
    [switch]$AnySession
)

$ErrorActionPreference = 'Stop'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw 'Run this script from an elevated (Administrator) PowerShell window.' }
if ($BlockDomain -notmatch '^[a-z0-9.-]+\.(example|test)$') { throw 'BlockDomain must end with .example or .test' }

$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
Set-Location $repo
$env:Path = "$env:USERPROFILE\.local\bin;" + $env:Path
$env:PYTHONUTF8 = '1'
$py = Join-Path $repo '.venv\Scripts\python.exe'
if (-not (Test-Path $py)) { uv sync --all-packages --python 3.12; if ($LASTEXITCODE -ne 0) { throw 'uv sync failed' } }

# 1. A fresh data folder (the real %ProgramData%\OGK is never touched by the demo).
$root = Join-Path $env:LOCALAPPDATA 'OGK-demo'
$data = Join-Path $root 'OGK'
$copy = Join-Path $env:TEMP 'game.exe'
if ($Resume) {
    # config.toml, not policy.json: the agent moves the policy to policies\<child>.json on its first run.
    if (-not (Test-Path (Join-Path $data 'config.toml'))) { throw 'Nothing to resume: run the script once without -Resume first.' }
}
else {
    if (Test-Path $root) { Remove-Item -Recurse -Force $root }

    # 2. The renamed program and its hash.
    $ping = Join-Path $env:SystemRoot 'System32\ping.exe'
    Copy-Item $ping $copy -Force
    $hash = (Get-FileHash $ping -Algorithm SHA256).Hash.ToLower()

    # 3. Sign the demo policy (development key) and write the config.
    & $py apps\agent\devkit\sign_policy.py --now --version 1 --quota-weekday $QuotaMinutes --quota-weekend $QuotaMinutes `
        --block-domain $BlockDomain --block-app "ping.exe:$hash" --out $data
    if ($LASTEXITCODE -ne 0) { throw 'sign_policy failed' }
    $child = (Get-Content -Raw (Join-Path $data 'policy.json') | ConvertFrom-Json).body.child_id
    "child_id = `"$child`"" | Set-Content -Encoding ascii (Join-Path $data 'config.toml')
}

# Which Windows session is this window in, and which one is the physical console? Over Remote
# Desktop they differ, and the agent (NT1) enforces only for the console session. The numbers are
# compared directly: the SESSIONNAME variable is not reliable in an elevated window.
Add-Type -Namespace OgkDemo -Name Native -MemberDefinition '[System.Runtime.InteropServices.DllImport("kernel32.dll")] public static extern uint WTSGetActiveConsoleSessionId();'
$consoleSession = [OgkDemo.Native]::WTSGetActiveConsoleSessionId()
$mySession = (Get-Process -Id $PID).SessionId
Write-Host "Windows session of this window: $mySession   physical console session: $consoleSession"
if ($AnySession -or $mySession -ne $consoleSession) {
    $env:OGK_DEV_ANY_SESSION = '1'
    Write-Host 'This window is not in the console session (Remote Desktop?): the demo treats THIS session as the console.' -ForegroundColor Yellow
}
$env:ProgramData = $root   # the agent reads and writes its data here
$env:OGK_DEV_TIMESTAMPS = '1'   # demo only: local time in front of every dev_tray line
$env:OGK_DEV_MAX_LOCKS = '2'   # demo only: lock once, relock once, then leave the PC alone so you can press Ctrl+C
Write-Host ''
Write-Host '=== OGK demo is ready ===' -ForegroundColor Cyan
Write-Host "Data folder : $data"
Write-Host "Quota       : $QuotaMinutes min, then 60 s grace, then the screen locks; after unlocking it locks ONE more time (demo limit), then you can press Ctrl+C"
Write-Host "Blocked name: $BlockDomain      -> in ANOTHER window: nslookup $BlockDomain 127.0.0.1   (expect 0.0.0.0)"
Write-Host "Blocked app : $copy (a renamed ping.exe) -> in ANOTHER window: & `"$copy`" -n 40 127.0.0.1   (ends in about a second)"
Write-Host 'Status      : in ANOTHER window set $env:ProgramData to the same folder and run: python -m ogk_agent.service status'
Write-Host 'Stop        : press Ctrl+C in THIS window (DNS is restored automatically).'
Write-Host ''

# Windows pauses every program that writes to a console while you have clicked into it
# (QuickEdit selection: it ends when you press Enter or Esc). Switch QuickEdit off for this
# window so a stray click cannot freeze the demo; it is switched back on when the demo ends.
Add-Type -Namespace OgkDemo -Name Console -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("kernel32.dll")] public static extern System.IntPtr GetStdHandle(int handle);
[System.Runtime.InteropServices.DllImport("kernel32.dll")] public static extern bool GetConsoleMode(System.IntPtr handle, out uint mode);
[System.Runtime.InteropServices.DllImport("kernel32.dll")] public static extern bool SetConsoleMode(System.IntPtr handle, uint mode);
'@
$stdin = [OgkDemo.Console]::GetStdHandle(-10)
[uint32]$oldMode = 0
$quickEditChanged = $false
if ([OgkDemo.Console]::GetConsoleMode($stdin, [ref]$oldMode)) {
    $newMode = ($oldMode -band (-bnot [uint32]0x40)) -bor [uint32]0x80   # clear QUICK_EDIT, set EXTENDED_FLAGS
    $quickEditChanged = [OgkDemo.Console]::SetConsoleMode($stdin, $newMode)
}

$agent = $null
try {
    $agent = Start-Process -FilePath $py -ArgumentList '-m', 'ogk_agent.service', 'debug', '--dev-tray' -NoNewWindow -PassThru
    if ($AutoStopSeconds -gt 0) { Start-Sleep -Seconds $AutoStopSeconds } else { $agent.WaitForExit() }
}
finally {
    if ($quickEditChanged) { [void][OgkDemo.Console]::SetConsoleMode($stdin, $oldMode) }
    if ($agent -and -not $agent.HasExited) { Stop-Process -Id $agent.Id -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Seconds 1
    Write-Host '=== restoring the DNS settings ===' -ForegroundColor Cyan
    & $py -m ogk_agent.service dns-restore
}
