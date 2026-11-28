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

### T-013 service host and Supervisor
Checklist is added with that task.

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
