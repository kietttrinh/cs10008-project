# Testing the agent on a Windows machine

The agent runs on the child's Windows 10/11 PC, so some behaviour can only be confirmed on real Windows: sockets on port 53, the Service Control Manager, session events, `monotonic` time. This guide explains how to prepare a test machine, how to put a branch on it, how to run the project check there, and what to verify for each task.

Machine details (address, user name, keys) belong in a **private, git-ignored note**, never in this file or in a commit.

## 1. Prepare the machine (once)

1. Windows 10 or 11, an administrator account, a normal user folder path without special characters.
2. Install **Git for Windows** and **uv** (`winget install --id astral-sh.uv` or the uv installer). uv downloads Python for you: `uv python install 3.12`.
3. Put the repository in `Documents`, for example `git clone <repo-url>`. The project must live in a folder your account can write to.
4. Optional, to run commands from another computer: install OpenSSH Server, use **key** login only, and open port 22 only to your private network range (for example a VPN such as Tailscale). Never expose it to the internet.

## 2. Put a branch on the machine

The test machine may have no GitHub credentials (a private repository asks for a login that a remote session cannot type). Two ways:

**With credentials** (interactive): `git fetch origin`, `git switch <branch>`.

**Without credentials: a Git bundle** (no secret ever leaves your computer):

```bash
# on your computer, in the repository
git bundle create branch.bundle main..<branch>
scp branch.bundle <user>@<machine>:
```

```powershell
# on the Windows machine, in the repository (the working tree must be clean)
git switch --detach main
git fetch $env:USERPROFILE\branch.bundle "+<branch>:<branch>"
git switch <branch>
```

Do not copy the project with `tar` from macOS: it adds hidden `._*` files that make `ruff` and the guards fail on Windows.

## 3. Run the project check

```powershell
$env:PYTHONUTF8 = "1"
uv sync --all-packages --python 3.12
uv run --python 3.12 python tools/dev.py check     # same as CI: paste its RESULT section in the PR
uv run --python 3.12 pytest apps/agent/tests -q     # a single area
```

If `uv` is not found in an SSH session, add `%USERPROFILE%\.local\bin` to `PATH` for that session.

## 4. What to verify per task

### T-003 `Schedule` (pure Python)
- `python tools/dev.py check` is `RESULT: OK`.
- Facts confirmed on Windows 10: `time.monotonic()` is backed by `GetTickCount64()` (15.6 ms resolution, cannot be set by the user); the venv has no `tzdata`, so `ZoneInfo("Asia/Ho_Chi_Minh")` fails until `tzdata` is a dependency.
- Not verified: whether a Standard user may change the time zone; whether monotonic time counts time spent asleep.

### T-004 `UsageMeter` (pure Python)
- `python tools/dev.py check` is `RESULT: OK`. No Windows-specific behaviour is added.

### T-005 `DnsGuard` (real port 53)
Automatic (marked `windows`, skipped elsewhere): `apps/agent/tests/service/test_dns_guard_windows.py`.
1. The guard serves UDP and TCP on `127.0.0.1:53` and `[::1]:53`, and a plain socket with `SO_EXCLUSIVEADDRUSE` can bind the same ports right after `stop()`.
2. `stop()` returns although a TCP client is connected and silent.
3. When another process holds TCP :53, `start()` raises `OSError` and the UDP port is released again.

The tests skip, with a reason, when something already holds `127.0.0.1:53`. To see who does:

```powershell
netstat -ano | findstr ":53 "
Get-Process -Id <pid>
Get-Service SharedAccess, hns, vmcompute -ErrorAction SilentlyContinue | Format-Table Name, Status
```

Usual holders: Internet Connection Sharing (`SharedAccess`), Hyper-V/WSL host networking, Docker Desktop, a VPN client. The guard never switches to another port silently: it fails and the Supervisor retries (T-013).

Observed on the test machine (Windows 10, Python 3.12): with the guard running, `netstat` shows one process listening on `127.0.0.1:53` and `[::1]:53` for both UDP and TCP, queries are answered on both families over both transports, and after `stop()` nothing listens. While the guard holds the port, a second socket (plain, `SO_REUSEADDR` or `SO_EXCLUSIVEADDRUSE`) is refused on UDP and TCP, so another local process cannot co-bind and take over DNS. Connections left in `TIME_WAIT` after TCP queries do not stop a restart, because the server sets `SO_REUSEADDR` (a plain test socket on POSIX must set it too; on Windows that option has a different meaning and is not used).

### T-052 and T-081 DNS bypass protections (`doh-apply`, `doh-restore`)

Use a disposable test VM: the commands add Windows Firewall rules and machine-wide browser policies, and the running agent points the adapters' DNS at itself. Use **elevated** PowerShell windows (Run as administrator), from the repository folder, after `uv sync --all-packages --python 3.12`. `doh-apply` saves the earlier policy values in `%ProgramData%\OGK\doh_backup.json`, so run it and `doh-restore` with the same `$env:ProgramData` (do not reuse a window in which another test changed it).

1. In a first window start the agent with the test tray and leave it open. At the VM console no extra setting is needed; over Remote Desktop, set `$env:OGK_DEV_ANY_SESSION = "1"` first. Expect the `DEV TRAY STAND-IN` banner.

   ```powershell
   .\.venv\Scripts\python.exe -m ogk_agent.service debug --dev-tray
   ```

2. Run `doh-apply` as Administrator in a second PowerShell window. With the five bundled providers, expect 10 DoH rules (TCP and UDP 443), two system-wide port 853 rules, and two port 53 rules per installed program path on the list (on 64-bit Windows each system tool has a `System32` and a `SysWOW64` path). The port 53 and 853 rules exclude loopback. Expect `policies=13` with the default proxy setting.

   ```powershell
   .\.venv\Scripts\python.exe -I -m ogk_agent.service doh-apply
   .\.venv\Scripts\python.exe -I -m ogk_agent.service diagnose
   ```

3. Check the firewall rules as Administrator. `diagnose` reports the DoH, DoT and DNS rule counts and the managed browser policy names.

   ```powershell
   Get-NetFirewallRule -DisplayName "OGK*" | Format-Table DisplayName, Enabled, Action
   Resolve-DnsName dns.google -Server 127.0.0.1
   ```

   The query answers `0.0.0.0` (and `::` for AAAA) while the tray stand-in is connected and a policy is active (`policy_activated` in `%ProgramData%\OGK\logs\agent.log`). With the NT1 gate closed the guard only forwards.

4. From a Standard child account, keep the agent running and open `edge://policy`. Select **Reload policies** and check that `DnsOverHttpsMode` is `off`, `BuiltInDnsClientEnabled` is false and `ProxySettings` sets `ProxyMode` to `direct`. Check `chrome://policy`, `brave://policy` and `about:policies` in the other installed browsers. Firefox shows DNS-over-HTTPS disabled and locked, and the proxy mode set to `none` and locked.

   ```powershell
   nslookup example.com 8.8.8.8
   nslookup example.com 127.0.0.1
   nslookup example.com ::1
   ```

   The first lookup should fail. The second should succeed through the running agent. The third should also succeed when the agent is listening on IPv6. To check TCP 853, use `Test-NetConnection -ComputerName <lab-resolver> -Port 853` with a lab resolver confirmed reachable on that port before applying the rules.

   On 64-bit Windows, check the 32-bit copy as well, still from the Standard account. Run the first command once before `doh-apply` too: it must answer then, otherwise a later failure proves nothing.

   ```powershell
   & "$env:SystemRoot\SysWOW64\nslookup.exe" <lab name> <lab resolver>
   & "$env:SystemRoot\SysWOW64\nslookup.exe" <lab name> 127.0.0.1
   ```

   After `doh-apply`, the first lookup should be blocked and the second should still resolve. Run the agent and `doh-apply` with 64-bit Python: a 32-bit agent would see a redirected `System32`.

5. If the VM needs a browser proxy, set `allow_proxy = true` in `%ProgramData%\OGK\config.toml` as Administrator and rerun `doh-apply`. Expect `policies=8`. The earlier browser proxy values should return, and the DNS policies should still appear.

6. Run `doh-restore` as Administrator. The removed count should match the applied rule count. On a clean VM, `Get-NetFirewallRule -DisplayName "OGK*"` should find no rules. Reload `edge://policy` and compare it with the state before step 2.

   ```powershell
   .\.venv\Scripts\python.exe -I -m ogk_agent.service doh-restore
   Get-NetFirewallRule -DisplayName "OGK*"
   ```

   If `doh-apply` prints `doh_apply_failed`, run `doh-restore` before trying again.

7. Stop the agent with Ctrl+C, then give the adapters their DNS settings back with `.\.venv\Scripts\python.exe -I -m ogk_agent.service dns-restore`. For a VM with the service installed, use `sc.exe sdshow OGKService` and `icacls "$env:ProgramData\OGK"` to confirm that the Standard child account has neither service stop rights nor write access to the data folder.

### T-010 policy core

1. From the repository folder in PowerShell, prepare the venv and check that it can load the policy time zone.

   ```powershell
   uv sync --all-packages --python 3.12
   .\.venv\Scripts\python.exe -c "import tzdata; from zoneinfo import ZoneInfo; print(tzdata.__version__, ZoneInfo('Asia/Ho_Chi_Minh'))"
   ```

2. Sign two versions with the same development key in a fresh temp folder. Keep all signer outputs and the test cache out of `C:\ProgramData\OGK` on an installed agent. Change one letter in the v2 domain to make a third file with the original signature.

   ```powershell
   $env:OGK_POLICY_TEST_DIR = Join-Path $env:TEMP ("ogk-t010-" + [guid]::NewGuid())
   $key = Join-Path $env:OGK_POLICY_TEST_DIR "private\dev.key"
   $v1 = Join-Path $env:OGK_POLICY_TEST_DIR "v1"
   $v2 = Join-Path $env:OGK_POLICY_TEST_DIR "v2"
   uv run python apps/agent/devkit/sign_policy.py --now --version 1 --block-domain blocked-1.example --key-file "$key" --out "$v1"
   .\.venv\Scripts\python.exe apps\agent\devkit\sign_policy.py --now --version 2 --block-domain blocked-2.example --key-file "$key" --out "$v2"
   $original = Get-Content -Raw (Join-Path $v2 "policy.json")
   $original -creplace 'blocked-2\.example', 'blocker-2.example' |
       Set-Content -Encoding ascii (Join-Path $env:OGK_POLICY_TEST_DIR "tampered.json")
   ```

3. Run the following in the same PowerShell window. It runs the policy engine directly with a temporary cache, an event bus, and a test clock. It starts an engine, activates v2, sends the tampered and older envelopes, then stops and starts a fresh engine after replacing the cache with signed v1.

   ```powershell
   @'
   import asyncio
   import os
   from pathlib import Path
   from shutil import copyfile

   from apps.agent.devkit.sign_policy import DEV_CHILD_ID
   from ogk_agent.modules.base import AgentContext
   from ogk_agent.modules.policy_engine import PolicyEngine
   from ogk_agent.modules.policy_verifier import PolicyVerifier
   from ogk_agent.platform.fake.clock import FakeClock
   from ogk_agent.service.bus_messages import PolicyReceived
   from ogk_agent.service.event_bus import EventBus
   from ogk_agent.store.pinned_keys import load_pinned_keys
   from ogk_agent.store.policy_cache import PolicyCache
   from ogk_core.domain.clock import TrustedTime
   from ogk_core.domain.offline import DegradedSafe
   from ogk_core.protocol.messages import SignedEnvelope

   folder = Path(os.environ["OGK_POLICY_TEST_DIR"])
   cache_path = folder / "cache" / "policy.json"
   keys = load_pinned_keys(folder / "v2" / "keys.json")
   older = folder / "v1" / "policy.json"

   def make_engine() -> PolicyEngine:
       clock = FakeClock()
       return PolicyEngine(
           EventBus(), AgentContext(clock, TrustedTime(clock), cache_path.parent),
           verifier=PolicyVerifier(keys, DEV_CHILD_ID), child_id=DEV_CHILD_ID,
           cache=PolicyCache(cache_path), strategy=DegradedSafe(),
           standalone=True, exempt_domains=(),
       )

   async def deliver(engine: PolicyEngine, path: Path) -> None:
       envelope = SignedEnvelope.model_validate_json(path.read_bytes())
       await engine.bus.publish(PolicyReceived(envelope, "server"))

   async def main() -> None:
       engine = make_engine()
       await engine.start()
       try:
           await deliver(engine, folder / "v2" / "policy.json")
           assert engine.active_policy.version == 2
           original_cache = cache_path.read_bytes()
           await deliver(engine, folder / "tampered.json")
           assert engine.last_policy_error == "bad_signature"
           await deliver(engine, older)
           assert engine.last_policy_error == "rollback"
           assert engine.active_policy.version == 2
           assert cache_path.read_bytes() == original_cache
       finally:
           await engine.stop()

       copyfile(older, cache_path)
       restarted = make_engine()
       await restarted.start()
       try:
           assert restarted.last_policy_error == "rollback"
           assert restarted.active_policy.version == 0
           floor = PolicyCache(cache_path).load_floor()
           assert floor == 2
       finally:
           await restarted.stop()
       print(f"T-010 policy checks passed (floor={floor})")

   asyncio.run(main())
   '@ | uv run python -
   ```

   Expected output includes `policy_activated version=2`, `policy_rejected code=bad_signature` after the letter change, and two `policy_rejected code=rollback version=1` lines, one live and one at restart. The restart uses the safe default (`policy_activated version=0`) and keeps floor 2.

4. **Manual ACL check on the installer test VM.** In a separate PowerShell signed in as a Standard user, try opening the provisioned `keys.json` with write access and creating a disposable file in the data folder. Opening the key file this way leaves its contents intact.

   ```powershell
   $data = Join-Path $env:ProgramData "OGK"
   $keys = Join-Path $data "keys.json"
   $probe = Join-Path $data ("acl-probe-" + [guid]::NewGuid().ToString() + ".tmp")
   try {
       $handle = [System.IO.File]::Open($keys, "Open", "Write")
       $handle.Dispose()
       "keys.json opened for writing"
   } catch { $_.Exception.GetBaseException().Message }
   try {
       New-Item -ItemType File -Path $probe -ErrorAction Stop | Out-Null
       "data folder allowed file creation"
       Remove-Item -LiteralPath $probe
   } catch { $_.Exception.GetBaseException().Message }
   ```

   The installer should make both operations fail with access denied. This check is expected to fail until T-053/T-060 set the ACL. If the folder or key file is missing, report that separately. If removing the probe fails, remove that file as an administrator.

5. Paste the Windows and Python versions, the time zone check, the activation and rejection log lines, the floor check result, and both ACL outcomes back to the lead. Keep keys and signed files on the test machine.

6. In the original PowerShell, delete the temporary policies, key, and cache.

   ```powershell
   Remove-Item -LiteralPath $env:OGK_POLICY_TEST_DIR -Recurse
   Remove-Item Env:OGK_POLICY_TEST_DIR
   ```

### T-030 AppGuard

AppGuard recognises a program by the SHA-256 of its file, so a renamed copy is still found. The check below uses `ping.exe` instead of `notepad.exe` on purpose: on Windows 10 a copy of `notepad.exe` cannot start without its language files and exits by itself within 0.1 s, which would look like a kill. `ping.exe` is self-contained. Everything runs in a **normal** PowerShell window on the VM desktop (the dev tray opens the NT1 gate for the console session).

1. From the repository root, make the renamed copy, get the hash and sign a policy that blocks that hash. The signer writes `keys.json` and `policy.json`; the second command prints the child id used in `config.toml`.

   ```powershell
   uv sync --all-packages --python 3.12
   $root = Join-Path $env:LOCALAPPDATA "OGK-T030-test"
   if (Test-Path $root) { throw "Remove $root before a new run." }
   $data = Join-Path $root "OGK"
   Copy-Item "$env:SystemRoot\System32\ping.exe" "$env:TEMP\game.exe"
   $hash = (Get-FileHash "$env:SystemRoot\System32\ping.exe" -Algorithm SHA256).Hash.ToLower()
   uv run python apps/agent/devkit/sign_policy.py --now --version 1 --block-app "ping.exe:$hash" --out "$data"
   $child = (Get-Content -Raw (Join-Path $data "policy.json") | ConvertFrom-Json).body.child_id
   "child_id = `"$child`"" | Set-Content -Encoding ascii (Join-Path $data "config.toml")
   ```

2. Start the agent with the test tray in this window and leave it open. Expect the `DEV TRAY STAND-IN` banner and `state=running`.

   ```powershell
   $env:Path = "$(Join-Path (Resolve-Path .venv).Path 'Scripts');$env:Path"
   $env:ProgramData = $root
   python -m ogk_agent.service debug --dev-tray
   ```

3. In a **second** PowerShell window run the renamed copy (it pings for 40 s unless it is ended): `& "$env:TEMP\game.exe" -n 40 127.0.0.1`. Expect it to stop within about a second and the first window to print `dev_tray: app_blocked name=ping.exe reason=app_blocked category=tools`. Record the time with `Measure-Command { & "$env:TEMP\game.exe" -n 40 127.0.0.1 | Out-Null }`. Measured by the lead on the test machine: 0.45 to 1.5 s with the WMI monitor (the delay is WMI's delivery time, the agent itself needs under 5 ms) and 1.0 to 1.6 s with the polling fallback; run it five times and paste all the times.
4. Run the original: `& "$env:SystemRoot\System32\ping.exe" -n 5 127.0.0.1`. Expect it to run to the end (system folder is never touched).
5. Stop the agent (Ctrl+C), start `game.exe -n 40 127.0.0.1` in the second window, then start the agent again: the running copy is ended right after the policy is activated (scan of running programs).
6. Idle cost: with the agent running and no blocked app, measure the CPU of its Python process for 10 minutes: `Get-Counter '\Process(python*)\% Processor Time' -SampleInterval 5 -MaxSamples 120 | ForEach-Object { $_.CounterSamples.CookedValue } | Measure-Object -Average`. Expect an average well below 1 % (the WMI monitor is event driven). Paste the number.
7. Scoping checks (at the VM console, not over RDP): start `game.exe` as a second local user (fast user switching, or `runas /user:<other> "cmd /c %TEMP%\game.exe -n 40 127.0.0.1"` after copying it to a shared folder): it must NOT be ended; the child's own copy is. Start a service-owned process whose name matches a name rule: it must not be ended.
8. Copy in a writable Windows folder (review of T-030). Sign in as the **standard** child account, copy the renamed program with `copy "$env:SystemRoot\System32\ping.exe" C:\Windows\Tasks\game.exe` (if that is refused, use `C:\Windows\Temp`), and run it from there. Expect it to be ended like step 3, because the child owns the copy. Then print the owners with `python -c "from ogk_agent.platform.windows.file_owner import read_file_owner_sid as r; print(r(r'C:\Windows\System32\ping.exe')); print(r(r'C:\Windows\Tasks\game.exe'))"`: the first is the TrustedInstaller SID (`S-1-5-80-...`), the second is the child's own SID. An administrator account is not suitable for this step: its files are owned by the Administrators group, which counts as a system owner.
9. Long program name (WMI cuts the traced name to about 15 characters): copy `ping.exe` to `RobloxPlayerBeta.exe`, add a name rule for `RobloxPlayerBeta.exe` (not a hash rule), run it, and expect it to be ended within a second by the WMI monitor, not only by the 60 s rescan.
10. Hiding the owner and the content (third review of T-030, known limits R1 and R2 in `docs/specs/T-030.md` §8c). Sign in as the **Standard** child account. R1: run `copy "$env:SystemRoot\System32\ping.exe" C:\Windows\Tasks\game.exe`, then `icacls C:\Windows\Tasks\game.exe /deny "NT AUTHORITY\SYSTEM:(RC)"`, run `C:\Windows\Tasks\game.exe -n 40 127.0.0.1`, then `python -c "from ogk_agent.platform.windows.file_owner import read_file_owner_sid as r; print(r(r'C:\Windows\Tasks\game.exe'))"`. Expected today: `None` and the copy is NOT ended (R1). R2: with a policy that blocks the original by hash, run `icacls game.exe /inheritance:r /grant:r "%USERNAME%:F"` on a copy, rename it and start it. Expected today: NOT ended. If Windows refuses an `icacls` call for a standard user, R1 or R2 is closed: write the result in spec 8c.
11. Clean up: `Remove-Item -Recurse -Force $root; Remove-Item "$env:TEMP\game.exe"` and the copies you made under `C:\Windows`.

What to paste back: the lines of steps 3 to 6, 8, 9 and 10, and anything that behaved differently.

### T-013 service host and Supervisor
Run everything in an **elevated** PowerShell (Run as administrator), from the repository folder, after `uv sync --all-packages --python 3.12`. The service runs as SYSTEM from the repository path, so use these scripts on a **test machine only** (the production installer is T-060).

1. **Console mode first (no service, no admin needed):**
   `.\.venv\Scripts\python.exe -I -m ogk_agent.service debug`
   Expected output: `info=service_starting`, `state=start_pending ...`, `state=running ...`, `info=service_running`. Press Ctrl+C: `state=stop_pending`, `state=stopped`, exit code 0.
2. **Install:** `.\apps\agent\installer\dev\Install-OgkService.ps1 -Lang vi` (or `-Lang en`).
   Expected: `Installed OGKService (vi)`; `Get-Service OGKService` shows the Vietnamese display name; `sc.exe qfailure OGKService` shows three RESTART actions (5000, 5000, 30000 ms). The script refuses to install if standard users can write the repository or `.venv`; read its message.
3. **Start and stop:** `Start-Service OGKService`, then `Get-Service OGKService` (Running within 1-2 s), then `Stop-Service OGKService` (Stopped at once, no leftover `python.exe` of the venv).
4. **Crash recovery:** with the service running, find its PID (`sc.exe queryex OGKService`) and run `taskkill /F /PID <pid>`. Expected: Running again with a **new PID after about 6 s** (5 s SCM delay plus start).
5. **Recovery after an error stop:** stop the service, rename `C:\ProgramData\OGK` to `OGK.bak`, create a **file** called `C:\ProgramData\OGK` (any text), run `Start-Service OGKService`. Expected: the service stops with an error and the SCM starts it again about every 6 s; Event Viewer, Windows Logs, Application shows `OGK agent_failed:FileExistsError` several times; `sc.exe queryex OGKService` shows `WIN32_EXIT_CODE 1066` and `SERVICE_EXIT_CODE 536870913` between attempts. Undo: stop the service, delete the file, rename `OGK.bak` back.
6. **Who may control it:** `sc.exe sdshow OGKService` should show full control only for `SY` (SYSTEM) and `BA` (Administrators); interactive users only get query rights. A standard user must be refused by `sc.exe stop OGKService` ("Access is denied").
7. **Remove:** `.\apps\agent\installer\dev\Remove-OgkService.ps1`. Expected: `OGKService removed.` and `sc.exe query OGKService` says error 1060 (does not exist).

Results measured on the test machine (Windows 10, Python 3.12): start to Running 0.3 s; stop immediate; kill to Running again 6 s; an error stop returns `1066 / 0x20000001` and is restarted by the SCM (it needs `sc failureflag`, which the script sets); the service SDDL gives control only to SYSTEM and Administrators.

Known limits to report honestly: `python -m ogk_agent.service install` (pywin32's own route) fails here with error 1053 because `pythonservice.exe` cannot find `python312.dll` for a Python managed by uv, so the scripts register `python.exe -I -m ogk_agent.service` instead. The service has no module yet, so it enforces nothing (NT1); the DNS guard and the other modules are attached by later tasks. The `%ProgramData%\OGK` folder is created without a restrictive ACL (T-053/T-060). The Application log shows a Python traceback with file paths when the agent fails.

### WP-B runtime

Use the VM's local console with a Windows Standard account. Start the stand-in in a normal PowerShell window and keep that window visible. Use an Administrator window for the clock and service checks. The foreground test uses a separate data folder under your profile, so you can repeat it without sharing state with the Windows service.

1. From the repository root, create fresh test folders and sign the open schedules. The signer reports the output paths. The next commands print the child ID from its signed policy and use it to create each `config.toml`. Each signer run also writes the matching `keys.json`.

   ```powershell
   uv sync --all-packages --python 3.12
   $root = Join-Path $env:LOCALAPPDATA "OGK-WPB-test"
   if (Test-Path $root) { throw "Remove the previous WP-B test folder before starting a new run." }
   $quota = Join-Path $root "quota\OGK"
   $observe = Join-Path $root "observations\OGK"
   uv run python apps/agent/devkit/sign_policy.py --now --version 1 --quota-weekday 3 --quota-weekend 3 --out "$quota"
   uv run python apps/agent/devkit/sign_policy.py --now --version 2 --quota-weekday 30 --quota-weekend 30 --out "$observe"
   foreach ($folder in @($quota, $observe)) {
       $child = (Get-Content -Raw (Join-Path $folder "policy.json") | ConvertFrom-Json).body.child_id
       "child_id = `"$child`""
       "child_id = `"$child`"" | Set-Content -Encoding ascii (Join-Path $folder "config.toml")
   }
   ```

2. In the normal PowerShell window, select the three-minute policy and start the runtime. Expect the `DEV TRAY STAND-IN` banner.

   ```powershell
   $env:Path = "$(Join-Path (Resolve-Path .venv).Path 'Scripts');$env:Path"
   $env:ProgramData = Join-Path $env:LOCALAPPDATA "OGK-WPB-test\quota"
   python -m ogk_agent.service debug --dev-tray
   ```

   Start a stopwatch when you begin using the PC and keep moving the mouse or typing. Record the warning marks and times, the 60-second grace at about **3:00**, and the lock at **4:00 ± 5 s**. The 10- and 5-minute marks can arrive together on the first active tick with such a short quota. Unlock and record the relock delay. Press Ctrl+C at the console as soon as you finish the relock check.

   Open a second normal PowerShell from the repository root for status checks. Define the command in this window to use the source checkout. The first snapshot can take about five seconds. Record the phase, used and remaining seconds, flags, gate state, and policy version.

   ```powershell
   $env:Path = "$(Join-Path (Resolve-Path .venv).Path 'Scripts');$env:Path"
   $env:ProgramData = Join-Path $env:LOCALAPPDATA "OGK-WPB-test\quota"
   function ogk-service { python -m ogk_agent.service @args }
   ogk-service status
   ```

3. In **both** normal PowerShell windows, select the 30-minute observation policy with the first command below. Run the second command in the first window and use `ogk-service status` in the second window before and after each check.

   ```powershell
   $env:ProgramData = Join-Path $env:LOCALAPPDATA "OGK-WPB-test\observations"
   python -m ogk_agent.service debug --dev-tray
   ```

   - **Idle.** Keep the test VM awake and unlocked while you leave the keyboard and mouse alone for six minutes. The meter counts the first five minutes since the last input. After that, expect `IDLE` and a stable counter. Let the next status snapshot update before making input again.
   - **Win+L.** Record usage, lock for two minutes with Win+L, unlock, and check how much the counter changed. Allow for time spent at the desktop before locking and after signing back in.
   - **Sleep and resume.** In the status window, run the command below before and after about five minutes of sleep (Start → Power → Sleep). Record the stopwatch time, the change in `time.monotonic()`, whether the counter paused, and whether `clock_tamper` appeared. Record whether counting resumes with input. The console stand-in estimates a resume from Windows uptime clocks. The separate service check below uses SCM notifications.

     ```powershell
     python -c "import time; print(time.monotonic())"
     powercfg /a
     ```

   - **Clock back three hours.** While the observation run is active, use the commands below in a separate Administrator PowerShell. Check status from the normal window after the next snapshot. Expect `clock_tamper`, no decrease in used time, and no increase in remaining time. Restore the clock using the final command in the same Administrator window.

     ```powershell
     $correctTime = Get-Date
     $elapsed = [System.Diagnostics.Stopwatch]::StartNew()
     Set-Date -Date ($correctTime.AddHours(-3))
     # Check status, then restore the clock before continuing.
     Set-Date -Date ($correctTime.AddSeconds($elapsed.Elapsed.TotalSeconds))
     ```

   - **Restart.** Record used time after at least one 30-second save, then use Start → Power → Restart while the console is running. After signing in, reapply the observation `ProgramData` and `Path` commands, run the same debug command, and check status. Compare the restored count with the previous snapshot (expected within 30 seconds). If the full run reached its quota, repeat from fresh observation data.

4. Test the **closed slot** in fresh data. Run these commands just before the test so the policy's local time lands at about 23:00. The signer's `--night-lock` closes slots from 22:00 to 06:00. Expect `dev_tray: lock reason=schedule_closed` within five seconds of startup and record the relock delay after unlocking. Press Ctrl+C in the console to stop.

   ```powershell
   $root = Join-Path $env:LOCALAPPDATA "OGK-WPB-test"
   $closed = Join-Path $root "closed\OGK"
   $closedTz = uv run python -c "from datetime import UTC, datetime; offset = (23 - datetime.now(UTC).hour + 12) % 24 - 12; print(f'Etc/GMT{-offset:+d}' if offset else 'UTC')"
   uv run python apps/agent/devkit/sign_policy.py --now --version 3 --quota-weekday 3 --quota-weekend 3 --night-lock --tz "$closedTz" --out "$closed"
   $child = (Get-Content -Raw (Join-Path $closed "policy.json") | ConvertFrom-Json).body.child_id
   "child_id = `"$child`"" | Set-Content -Encoding ascii (Join-Path $closed "config.toml")
   $env:ProgramData = Join-Path $root "closed"
   python -m ogk_agent.service debug --dev-tray
   ```

   If the PC relocks before you can press Ctrl+C, use a separate Administrator management session on the test VM to stop only the developer console process. The stop is abrupt, so leave the restart accounting check for step 3.

   ```powershell
   Get-CimInstance Win32_Process -Filter "Name = 'python.exe'" |
       Where-Object { $_.CommandLine -match ' -m ogk_agent\.service debug --dev-tray$' } |
       ForEach-Object { Stop-Process -Id $_.ProcessId }
   ```

5. On a disposable VM with the T-013 developer service installed, use Administrator PowerShell to start the service and make it start at boot for this check.

   ```powershell
   Set-Service OGKService -StartupType Automatic
   Start-Service OGKService
   sc.exe queryex OGKService
   powercfg /a
   ```

   - Check Win+L, unlock, Switch user, sign-out, and sleep/resume. In a debugger attached to the test service, inspect `control`, `event_type` and the shape of `data` at `OGKService.SvcOtherEx`. Confirm whether session controls carry a one-item tuple and whether automatic resume arrives with code `0x12`. Do this separately from timing tests because a breakpoint delays the callback.
   - If `powercfg /a` lists S0 Low Power Idle (Modern Standby), record which SCM callbacks arrive. Run the foreground sleep test on that machine as well and check whether counting pauses and resumes. If the VM only exposes another sleep state, record that limitation.
   - With Fast Startup enabled, compare Start → Power → Shut down followed by power on against Start → Power → Restart. Run `sc.exe queryex OGKService` before and after each, and record PID changes, the control codes you observe, and the monotonic readings. Record whether the runtime loaded saved state in each case.

6. Paste back the Windows and Python versions, sleep mode, warning/grace/lock and relock times, before/after status values for idle, lock, sleep, clock change and restart, and the service callback codes and tuple shape. Include the Fast Startup comparison. Keep policy files, key files, account names and session IDs on the VM.

7. Stop the foreground agent with Ctrl+C and close both normal PowerShell windows after removing the test folder. If the developer service was installed for this check, stop and remove it using the T-013 steps. Verify the clock is correct before leaving the VM.

   ```powershell
   Remove-Item -LiteralPath (Join-Path $env:LOCALAPPDATA "OGK-WPB-test") -Recurse
   ```

### T-079 lock coordinator

From the repository root on Windows, run the coordinator tests with the fake presenter and launcher.

```powershell
uv run pytest apps/agent/tests/modules/test_lock_coordinator.py -q
```

The tests cover state transitions, acknowledgement and unlock races, simulated relaunch and give-up, and the enforcement gate. T-015 wires the coordinator into the agent when `config.toml` has `lock_mode = "overlay"`. The real tray window and the tray launcher are still pending.

Once the real tray window is available, use a Windows VM with a Standard child account. Check that the real window appears, terminate the tray and verify that it relaunches and restores the overlay, press Ctrl+Alt+Del while the overlay is up, and verify that approving more time clears the overlay within 5 seconds. These checks require the integrated build.

### T-015 named pipe and tray stand-in

Use the VM's local console (not Remote Desktop: the pipe accepts only the console session, and `OGK_DEV_ANY_SESSION` applies only to `--dev-tray`) and a Windows Standard account for the child. Run the commands from the repository folder after `uv sync --all-packages --python 3.12`; the child account needs read access to it.

1. Run the automated tests. The second file uses real pipes with random names and needs no administrator rights.

   ```powershell
   uv run pytest apps/agent/tests/platform/test_windows_pipe_logic.py -q
   uv run pytest apps/agent/tests/platform/test_windows_pipe_real.py -q
   ```

2. In an **elevated** PowerShell in the child's console session, prepare a separate data folder with a three-minute quota and one blocked program, then start the agent **without** `--dev-tray`.

   ```powershell
   $env:ProgramData = Join-Path $env:LOCALAPPDATA "OGK-t015"
   $data = Join-Path $env:ProgramData "OGK"
   $ping = Join-Path $env:SystemRoot "System32\ping.exe"
   Copy-Item $ping (Join-Path $env:PUBLIC "game.exe") -Force
   $hash = (Get-FileHash $ping -Algorithm SHA256).Hash.ToLower()
   .\.venv\Scripts\python.exe apps\agent\devkit\sign_policy.py --now --version 1 --quota-weekday 3 --quota-weekend 3 --block-app "ping.exe:$hash" --force --out "$data"
   $child = (Get-Content -Raw (Join-Path $data "policy.json") | ConvertFrom-Json).body.child_id
   "child_id = `"$child`"" | Set-Content -Encoding ascii (Join-Path $data "config.toml")
   .\.venv\Scripts\python.exe -m ogk_agent.service debug
   ```

3. In a **normal** PowerShell of the child, start the stand-in: `.\.venv\Scripts\python.exe apps\agent\devkit\tray_stub.py`. Expect `connected` and `received=status`. Then check:
   - `& "$env:PUBLIC\game.exe" -n 40 127.0.0.1` is ended and the stand-in prints `received=blocked reason=...`.
   - Keep using the PC: expect `received=warn`, then `received=grace`, then `received=lock reason=quota_exhausted`, and the real session locks. Unlock: it locks once more, then prints `lock_skipped reason=demo_limit` (`--max-locks`).
   - Close the stand-in and run `game.exe` again: it keeps running (NT1, the gate is closed). Start the stand-in again: it is blocked again.
   - Start a second stand-in while the first runs: it never prints `connected` (one pipe instance).

4. Forged message: stop the stand-in and start it with `--send-unlock` after the quota is spent. Expect `sent=unlock_attempt`, `pipe_message_dropped` in `$data\logs\agent.log`, and the lock stays in force.

5. Squatting, part 1: while the agent runs, `.\.venv\Scripts\python.exe apps\agent\devkit\pipe_squat.py` (as the child) prints `refused code=pipe_name_taken`.

6. Squatting, part 2: stop the agent and the stand-in, start `pipe_squat.py` first, then the agent. Expect `pipe_squatted` and `module_failed` for `tray_bridge` in `agent.log`, and `game.exe` is not blocked. Press Ctrl+C in the squatter: within about 30 s the agent takes the name and the stand-in can connect.

7. Other session (needs a second local account): with no stand-in running, switch user without signing the child out and run the stand-in from the child's background session (for example from a scheduled task or a delayed start). Expect no `connected` state to last and `pipe_session_refused` in `agent.log`.

8. Overlay mode: add `lock_mode = "overlay"` on a new line of `config.toml`, sign the policy again with `--version 2`, and restart both. Expect `received=lock_screen` instead of `received=lock`; the stand-in only acknowledges, so nothing is drawn or locked. Close it and expect `lock_tray_relaunch_refused`, then `lock_tray_unavailable` in `agent.log` (the launcher cannot start a tray yet).

9. Clean shutdown: with the stand-in connected, press Ctrl+C in the agent window. It must exit within a few seconds with no `python.exe` of the agent left, and the stand-in prints `disconnected`. Repeat steps 3 and 9 with the installed service (T-013 scripts) so that the pipe is created by SYSTEM. Finish with `.\.venv\Scripts\python.exe -m ogk_agent.service dns-restore` (same `$env:ProgramData`) and remove the test folder and `game.exe`.

Paste back: the test results, the stand-in output and the codes found in `agent.log`. Do not paste account names or session numbers.

### T-090 TodayReport and the per-program ledger

Run these steps at the VM's local console from the repository root. Use a fresh test data folder so earlier use does not affect the totals.

1. Run the unit and wiring tests.

   ```powershell
   .\.venv\Scripts\python.exe -m pytest packages/ogk_core/tests apps/agent/tests/modules apps/agent/tests/ipc apps/agent/tests/devkit/test_tray_stub.py apps/agent/tests/service/test_connected_wiring.py -q
   ```

2. Follow T-015 step 2 to copy `game.exe` and start the agent in elevated PowerShell without `--dev-tray`. Use `OGK-t090` in the test data folder name. When signing the policy, give yourself enough quota for the restarts (for example, 15 minutes) and omit `--block-app` so the meter can count time spent using the program.

3. In a normal PowerShell in the child's console session, run the stand-in.

   ```powershell
   .\.venv\Scripts\python.exe apps\agent\devkit\tray_stub.py --ask-today
   ```

   Expect `received=today items=<n> seconds=<sum>` immediately after `received=status`. Run `& "$env:PUBLIC\game.exe" -n 60 127.0.0.1` and keep using the PC for about a minute. The stand-in asks again every 30 seconds. Expect the sum of the items' seconds to grow and match the agent's `used_sec` for the same sample. Read the used time from the service's status file in elevated PowerShell. The pipe status and the status file have their own refresh times, so compare samples taken at the same point in the test.

   ```powershell
   (Get-Content -Raw "$data\status.json" | ConvertFrom-Json).used_sec
   ```

4. Stop the stand-in with Ctrl+C and start it again with `--ask-today` on the same day. Expect the first report to include the earlier seconds.

5. Stop the agent cleanly with Ctrl+C and restart it with the same `$data`. The stand-in reconnects. Expect the ledger to survive because the agent saves it in `state.json`. Check the file's access rules in elevated PowerShell.

   ```powershell
   icacls "$data\state.json"
   ```

   Expect only SYSTEM and Administrators to have read access. If another account or group has read access, record the ACL check as failed without pasting names. Inherited access is a known residual risk until T-060/T-053 harden the data folder.

6. Use the connected-agent setup under **T-014 / T-045 / T-053 connected agent** with a fresh test folder. Start the stand-in with `--ask-today` and build up some usage before the quota expires. Stop the stand-in, wait at least 30 seconds for counting to stop and the agent to save, then take the first sample. At the dev server's `/docs`, send `{"kind":"purge"}` to `POST /dev/commands` with the test admin token and check for `done` in `GET /dev/acks`. Compare the following fields before and after the signed purge. Expect `HasProgramLedger` to change from `True` to `False` and `UsedSeconds` to stay the same. A later tray report can still show aggregate time from the retained counters.

   ```powershell
   $saved = Get-Content -Raw "$data\state.json" | ConvertFrom-Json
   [pscustomobject]@{
       HasProgramLedger = "usage_by_subject" -in $saved.PSObject.Properties.Name
       UsedSeconds = $saved.used_today_sec
   }
   ```

Paste back the test results, the `received=status` and `received=today` lines, the sample used seconds, the ACL pass/fail result, and the purge result. Omit account names, session numbers and program names.

### Scripted demo scenarios

When testing over Remote Desktop, you can run `demo_run.ps1` in one window and let `apps/agent/devkit/demo_auto.py` drive the verification checks in a second window without manual typing or watching a stopwatch by hand. Every status sample and the final `NAME | PASS/FAIL | detail` table are printed to the console and appended to `%LOCALAPPDATA%\OGK-demo\OGK\auto_report.txt`.

1. **Window 1 (Administrator PowerShell, repository root):** start the demo agent and developer tray stand-in. For the `idle` or `clock` scenarios, pass a larger quota such as `-QuotaMinutes 30` so the daily quota does not expire in the middle of the observation.

   ```powershell
   .\apps\agent\devkit\demo_run.ps1 -QuotaMinutes 3
   ```

2. **Window 2 (Administrator PowerShell, same repository root):** run one of the four scripted scenarios while window 1 stays open.

   ```powershell
   .\.venv\Scripts\python.exe apps\agent\devkit\demo_auto.py --scenario dns
   .\.venv\Scripts\python.exe apps\agent\devkit\demo_auto.py --scenario quota --interval 10 --quota-minutes 3
   .\.venv\Scripts\python.exe apps\agent\devkit\demo_auto.py --scenario idle --interval 10
   .\.venv\Scripts\python.exe apps\agent\devkit\demo_auto.py --scenario clock
   ```

What each scenario proves:
- **`dns` (~10 s):** sends UDP queries with `dnslib` to `127.0.0.1:53` and verifies that `blocked-1.example` and `sub.blocked-1.example` answer `0.0.0.0`, `www.google.com` returns `CNAME forcesafesearch.google.com`, `use-application-dns.net` answers `NXDOMAIN`, and `example.com` answers with a non-zero address. It also starts `%TEMP%\game.exe -n 40 127.0.0.1` (the renamed `ping.exe` prepared by `demo_run.ps1`) and checks that AppGuard terminates it within 3 seconds.
- **`quota`:** runs all `dns` and renamed-app checks first, then samples `status.json` every `--interval` seconds until `LOCKED` (or `quota + 60 s grace + 90 s`). It counts time from the moment usage began (the first sample with `used_sec > 0`, moved back by the seconds already used) and verifies that `GRACE` arrives at `quota` seconds (±8 s) and `LOCKED` arrives at `quota + 60 s` (±8 s). Start it before the quota runs out. If it reports a gap without measurements, the window was paused (a click selects text; press Esc) and the late time comes from the tool.
- **`idle` (up to 7 min):** tells you not to touch the mouse or keyboard, samples `status.json`, and checks that `IDLE` is reached after about 5 minutes (±30 s) and that `used_sec` stops growing while `IDLE` (at most +2 s).
- **`clock` (needs Administrator):** reads `status.json`, moves the Windows clock back 3 hours with `Set-Date`, waits 10 seconds, reads `status.json` again, and always restores the clock in a `finally:` block by adding the monotonic elapsed time (`time.monotonic()`) to the original timestamp. It checks that `clock_tamper` is in `flags`, `used_sec` did not decrease, and `remaining_sec` did not increase.

What still needs hands:
- **Unlocking after lock / Win+L:** when `quota` reaches `LOCKED`, Windows locks the Remote Desktop session; you must unlock the screen by hand to observe the relock or press Ctrl+C in window 1. Manual `Win+L` lock/unlock accounting also requires interactive sign-in.
- **Sleep and resume:** putting the machine to sleep (`Start → Power → Sleep`) and waking it up to compare `time.monotonic()` and SCM power callbacks.
- **Reboot / Fast Startup:** restarting Windows (`Start → Power → Restart`) and re-running `demo_run.ps1 -Resume` to confirm that the saved counter resumes within 30 seconds.

### T-075 rule-change log

The local rule-change log lives at `%LOCALAPPDATA%\OGK-demo\OGK\rule_changes.jsonl` during a demo run (`demo_run.ps1` sets `$env:ProgramData = "$env:LOCALAPPDATA\OGK-demo"`), and at `%ProgramData%\OGK\rule_changes.jsonl` for the installed Windows service.

1. In an elevated PowerShell window from the repository root, start the demo (pass `-AnySession` when running over Remote Desktop) with a 30-minute quota so it does not lock while you inspect the log:

   ```powershell
   .\apps\agent\devkit\demo_run.ps1 -AnySession -QuotaMinutes 30
   ```

2. In a second PowerShell window from the repository root, inspect `rule_changes.jsonl`. Line 1 is the header (`{"v":1,"processed_version":1,"snapshot":{...}}`); line 2 is the initial `policy.first_applied` item for version 1:

   ```powershell
   $data = Join-Path $env:LOCALAPPDATA "OGK-demo\OGK"
   $log = Join-Path $data "rule_changes.jsonl"
   Get-Content -LiteralPath $log
   ```

3. Stop the demo in window 1 with Ctrl+C. Sign a second policy (`--version 2`; the version must be strictly greater than `processed_version`, and `--force` replaces `keys.json` because `demo_run.ps1` used an ephemeral development key) into the same `$data` folder with another weekday quota (`--quota-weekday 45`, keeping `--quota-weekend 30`), a new blocked domain (`--block-domain blocked-2.example`), and the same `ping.exe` block rule so only the quota and domains change:

   ```powershell
   $hash = (Get-FileHash "$env:SystemRoot\System32\ping.exe" -Algorithm SHA256).Hash.ToLower()
   uv run python apps/agent/devkit/sign_policy.py --now --version 2 --quota-weekday 45 --quota-weekend 30 `
       --block-domain blocked-2.example --block-app "ping.exe:$hash" --set-by "Mom" --force --out "$data"
   ```

4. Resume the demo with the existing data folder:

   ```powershell
   .\apps\agent\devkit\demo_run.ps1 -AnySession -Resume
   ```

   Read `$log` again in window 2:

   ```powershell
   Get-Content -LiteralPath $log
   ```

   Expect the header to show `"processed_version":2` and the updated `snapshot`, followed by `policy.first_applied` (version 1) and three version-2 items with `"actor_display":"Mom"` and `"ts"` set to the policy's `issued_at`:
   - `policy.quota_updated` with `"params":{"day_type":"weekday","from_min":30,"to_min":45}`
   - `policy.domain_blocked` with `"target":"blocked-2.example"`
   - `policy.domain_unblocked` with `"target":"blocked-1.example"`

5. Stop the demo with Ctrl+C and start `.\apps\agent\devkit\demo_run.ps1 -AnySession -Resume` a second time. Run `Get-Content -LiteralPath $log` again and confirm that nothing new was appended (re-activating version 2 is a no-op because `policy.version <= processed_version`).

6. Once an installation provisions the folder (the installer is not delivered yet, so this step is still open), check its permissions with `icacls` and confirm that write access belongs to `NT AUTHORITY\SYSTEM` and `BUILTIN\Administrators` while a Standard user account cannot modify or replace `rule_changes.jsonl`:

   ```powershell
   icacls "$env:ProgramData\OGK"
   ```

### T-014 / T-045 / T-053 connected agent

Use a disposable Windows VM and the local console. From the repository root in elevated PowerShell, prepare a fresh data folder. The access rules protect machine-scope DPAPI secrets and give the service and administrators access to the folder.

```powershell
$py = ".\.venv\Scripts\python.exe"
$env:PYTHONPATH = (Resolve-Path "apps\agent").Path
$env:ProgramData = Join-Path $env:LOCALAPPDATA "OGK-connected-test"
$data = Join-Path $env:ProgramData "OGK"
$secrets = Join-Path $data "secrets"
$ca = Join-Path $env:ProgramData "ca"
$state = Join-Path $env:ProgramData "server.json"
New-Item -ItemType Directory -Path $data -Force | Out-Null
icacls $data /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'
icacls $data /setowner '*S-1-5-32-544'
New-Item -ItemType Directory -Path $secrets | Out-Null
icacls $secrets /setowner '*S-1-5-32-544'
& $py -m devkit.make_dev_ca --out $ca
& $py -m devkit.provision --data-dir $data --state $state --server-url https://127.0.0.1:8443 `
    --ca-file "$ca\ca.pem" --pin-file "$ca\pin.txt"
& $py -m devkit.dev_server --state $state --cert "$ca\server.pem" --key "$ca\server.key"
```

In a second elevated PowerShell at the repository root, use the same data folder and run the agent with its named pipe. In a third PowerShell on the same desktop, run the stand-in and look for `connected` and `received=status`.

```powershell
# Agent window
$env:ProgramData = Join-Path $env:LOCALAPPDATA "OGK-connected-test"
.\.venv\Scripts\python.exe -m ogk_agent.service debug

# Tray window
.\.venv\Scripts\python.exe apps\agent\devkit\tray_stub.py
```

Use the server's `/docs` at `https://127.0.0.1:8443/docs` with the test CA trusted by the test client. Send the console's admin token in `X-Dev-Token`. Publish a policy through `POST /dev/policy` with the provisioned child ID. The dev server signs it. Then send `{"kind":"add_minutes","minutes":15}` and `{"kind":"lock"}` to `POST /dev/commands`. Check `GET /dev/acks` for one `done` per command. With the tray closed, an enforcement command should report `gate_closed`. Trigger a blocked app while the tray is connected and check `GET /dev/events/count` after the next sync.

Check that `$data\secrets\refresh_token.bin` exists and a Standard account cannot read it. With the agent stopped, change the configured SPKI pin to a different valid test pin and restart. Expect `tls_pin_mismatch` and no authenticated WebSocket upgrade or HTTP request at the server. Restore the pin, stop the agent and tray with Ctrl+C, and run the DNS restore command from the agent window.

```powershell
.\.venv\Scripts\python.exe -m ogk_agent.service dns-restore
```

## 5. Known traps

| Trap | What you see | What to do |
|---|---|---|
| Hidden `._*` files from a macOS `tar` | `ruff`, `privacy` and `docs-sync` fail on files you never wrote | use a Git bundle, or `COPYFILE_DISABLE=1 tar` |
| PowerShell shows a native command's progress text as an error | `NativeCommandError` after a successful `git fetch` | read the last lines and the exit code, not the red text |
| A file of your own inside the repository | `ruff` fails on it | keep scratch scripts outside the repository folder |
| `SO_REUSEADDR` on Windows | it allows binding a port that is in use | never use it in a test that must prove a port is free; use `SO_EXCLUSIVEADDRUSE` |
| Line endings | `mixed line ending` hook fails | keep `.gitattributes` as in the repository; do not convert files |

## 6. Clean-up when you are done

- Remove the test key from `administrators_authorized_keys`, the firewall rule for port 22 and, if you installed it only for this, the OpenSSH Server.
- Delete bundles and scratch scripts from the machine and from your computer.
- Delete the private note with the machine details.
