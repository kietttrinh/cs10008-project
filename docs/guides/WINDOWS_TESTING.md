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
   uv run python apps/agent/devkit/sign_policy.py --now --version 2 --block-domain blocked-2.example --key-file "$key" --out "$v2"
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
