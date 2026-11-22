---
name: ogk-windows-agent
description: Use when writing or changing OGK agent code that runs on Windows — the pywin32 service, session/power events, the tray in the user session, named pipes, WMI process monitoring, DPAPI, ACLs, DNS adapter configuration, firewall/WFP, the installer — to avoid common Windows traps.
---
# Windows traps for the OGK agent

| Topic | Trap | Do it right |
|-------|-----|----------|
| Session 0 | The service (LocalSystem) can't see the user's desktop | UI, `GetLastInputInfo`, `LockWorkStation`, `GetForegroundWindow` → do it in the tray; the service launches the tray with `WTSQueryUserToken` + `CreateProcessAsUser` |
| Session events | Lock/unlock never arrive | `GetAcceptedControls` adds `SERVICE_ACCEPT_SESSIONCHANGE` and `SERVICE_ACCEPT_POWEREVENT`; handle them in `SvcOtherEx`; codes: LOGON 5, LOGOFF 6, LOCK 7, UNLOCK 8 |
| Threading | Calling asyncio from an SCM callback | `loop.call_soon_threadsafe(...)` |
| Clock | `time.time()` gets changed | `time.monotonic()`; persist state across reboots; the day follows server time |
| WMI | `Win32_ProcessStartTrace` needs elevated rights, COM is per thread | `pythoncom.CoInitialize()` in a dedicated thread; `watch_for(timeout_ms=1000)` so it can stop; fallback psutil every 2 s |
| Killing processes | Killing a system process hangs the PC | Never touch `%SystemRoot%`, `csrss`, `winlogon`, OGK's own processes; use `psutil.Process.terminate()` then `kill()` after 2 s |
| SHA-256 | Hashing large files on every launch | Cache by `(path, size, mtime_ns)`; hash in `asyncio.to_thread`, read 1 MB per chunk |
| DNS | Only IPv4 set → IPv6 bypass; only 1 adapter set | Every adapter that is Up: `127.0.0.1` and `::1`; watch `NotifyIpInterfaceChange`; `DnsFlushResolverCache`; save & restore on uninstall |
| Port 53 | Already taken (ICS/`SharedAccess`, Hyper-V, Docker DNS) | Check at startup, log clearly which process holds the port, explain how to disable it; never silently switch ports |
| Firewall | Block beats Allow | Never write "allow service + block all"; use a weighted WFP sub-layer or per-program blocks |
| Named pipe | Squatting, anyone can connect | `FILE_FLAG_FIRST_PIPE_INSTANCE`; SDDL `D:(A;;GA;;;SY)(A;;GRGW;;;IU)`; check that `GetNamedPipeClientProcessId` belongs to the active session; 4-byte length frame, 64 KB max |
| Secrets | Stored in plain files in ProgramData | DPAPI `CryptProtectData` with `CRYPTPROTECT_LOCAL_MACHINE` (service) |
| ACL | Inherited write permission for Users | `icacls ... /inheritance:r` then grant SYSTEM/Administrators F, Users RX |
| Recovery | A dead service doesn't come back | `sc failure OGKService reset= 86400 actions= restart/5000/restart/5000/restart/30000` |
| PyInstaller | `win32timezone` missing when running as a service | `--hidden-import win32timezone`; build `--onedir` (starts faster than onefile) |
| Transparency | Tray dead → still enforcing silently | After 3 failed tray launches → `SUSPENDED_NO_UI`, notify the parent (NT1) |

## Tests
- Every Windows adapter has a fake with the same Port in `platform/fake/`; test the logic with the fake on Linux.
- Real tests are marked `@pytest.mark.windows` and run on the `windows-latest` CI runner (no SYSTEM rights → only the parts that don't need them) and manually on the VM following the checklist in the spec.
