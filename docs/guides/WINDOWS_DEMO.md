# Windows demo and acceptance run (T-060)

This guide is the script for the installed product on a clean Windows PC: install with the wizard, walk through every mandatory acceptance row, uninstall, and fill the report appendix. Every row has exact steps, the expected observation, the host it runs on, its prerequisites and an **empty "Measured" column** that is filled during the run. Nothing here is a measured result until someone writes it in.

Related guides: [`WINDOWS_TESTING.md`](WINDOWS_TESTING.md) (how to prepare a test machine and put a branch on it) and [`WIRESHARK_LABS.md`](WIRESHARK_LABS.md) (the packet captures). Requirement rows are in `docs/en/06_TEST_PLAN.md` §2 and §5; the design is in `docs/specs/T-060.md`.

> **Machine details never go in this file.** Addresses, host names, user names and passwords belong in a private, git-ignored note.

## 1. Hosts, accounts and prerequisites

| Name | What it is | Needs |
|---|---|---|
| **Dev machine** | The computer that builds the installer and runs the Python tools (`sign_policy`, `dev_server`, `dns_suite`, `latency_run`, `demo_auto`) | Windows 10/11 for the build; any OS for the tools; the repository with `uv sync --locked --all-packages --extra build --extra tray` |
| **Target VM** | A clean Windows 10/11 x64 VM, **no Python**, snapshot "clean" taken before anything else | Two accounts: the parent (Administrator) and the child (**Standard** account). A network the dev machine can reach |
| **Lab VM** | A Windows VM with Python (see `WINDOWS_TESTING.md` §1), used only where a row says so | The repository and `uv`; Wireshark with Npcap for the capture rows |

Rules for every run:

- Take a snapshot **before the install** and one after a successful install. Revert to the right snapshot instead of repairing a damaged state.
- **Parent isolation (T-101 O2).** The parent's own Administrator session is also a console session, so OGK enforces its rules on it if the parent stays signed in while the child's rows run. **The parent logs out before the child's rows** and only signs in again to read results or to run an Administrator command.
- Run elevated commands in an elevated PowerShell window of the parent account. The child's rows run in the child's own session.
- The tray (SV-UI) and its launcher (T-101) are separate tasks. Until PR #95 (the live tray bridge) and T-101 are merged, the F1/F2/S10 rows cannot pass and are marked **open**. This is a recorded limit, not a hidden failure.
- Python tools run on the dev machine (against the lab server) or on the Lab VM. The Target VM has no Python. The DNS suite (A07) must run on the Lab VM, against loopback.

## 2. Build, install and first checks

### 2.1 Build (dev machine, Windows)

```powershell
uv sync --locked --all-packages --extra build --extra tray
uv run --no-sync python apps\agent\installer\build.py
```

Expected: `dist\OGK-Setup.exe`. If the tray did not build, the output says so and S10 stays open. Inno Setup 6.4 or newer must be installed (see `apps/agent/installer/README.md`). Copy `OGK-Setup.exe` to the Target VM.

### 2.2 Prepare the lab server and the provisioning folder (dev machine)

Run these in order. The lab server holds the **only** policy signing key that the agent trusts: `provision.py` writes its public half into the provisioning folder's `keys.json`, so the first policy must be signed **by the lab server** (step 5), not by `sign_policy.py`'s own key. Do the steps in this order, with fresh output folders, so no tool meets an existing `keys.json` (the signer refuses to replace one).

Use `<work>` for a scratch folder on the dev machine (for example `$env:TEMP\ogk-lab`) and `<dev-address>` for the address the Target VM reaches the dev machine on.

1. Make the development CA, the server certificate and the pin: `uv run python apps/agent/devkit/make_dev_ca.py --out <work>\ca --host <dev-address>`. It writes `ca.pem`, `server.pem`, `server.key` and `pin.txt`.
2. Make the provisioning folder and register the device: `uv run python apps/agent/devkit/provision.py --data-dir <work>\bundle --state <work>\state.json --server-url https://<dev-address>:8443 --ca-file <work>\ca\ca.pem --pin-file <work>\ca\pin.txt --child-id 00000000-0000-4000-8000-0000000000c1 --for-installer`. The fixed child id is the one `sign_policy.py` uses by default, so a policy it builds fits this device. `--for-installer` writes the refresh token as a plain `refresh_token` file at the top of the folder **whatever the OS**, and copies the CA into the folder (without it, a Windows dev machine would seal the token with DPAPI for the dev machine, which the Target VM cannot read). The folder therefore holds a **plaintext token**: handle it as in step 6.
3. **Check that the CA is in the provisioning folder:** `Test-Path <work>\bundle\ca.pem` must print `True` (`--for-installer` copied it in step 2). `config.toml` names the CA by the dev machine's path, which does not exist on the Target VM; the wizard takes the CA only from the folder (a file with that name, then `ca.pem`), never from another path, and refuses a link.
4. Start the lab server with the same state file, and note the admin token it prints: `uv run python apps/agent/devkit/dev_server.py --host <dev-address> --port 8443 --cert <work>\ca\server.pem --key <work>\ca\server.key --state <work>\state.json`. Leave it running. Set `$env:OGK_DEV_TOKEN` to the printed token in a second window.
5. Publish the first policy through the server, so that it is signed with the server's key: build a policy body in a **separate** folder (`sign_policy.py` also writes its own `keys.json` there, which is never used), then post the body to the server.

   ```powershell
   uv run python apps/agent/devkit/sign_policy.py --version 1 --tz Asia/Ho_Chi_Minh --block-domain blocked-1.example --out <work>\policy-v1
   uv run python -c "import json,sys; p=json.load(open(sys.argv[1],encoding='utf-8')); json.dump({'body':p['body']},open(sys.argv[2],'w',encoding='utf-8'))" <work>\policy-v1\policy.json <work>\policy-v1\post.json
   curl.exe --cacert <work>\ca\ca.pem -H "X-Dev-Token: $env:OGK_DEV_TOKEN" -H "Content-Type: application/json" --data-binary "@<work>\policy-v1\post.json" https://<dev-address>:8443/dev/policy
   ```

   Expected: the server answers with the signed envelope (`"kid"`, `"sig"`). A later policy needs a higher `--version`; the server answers 409 `policy_version_must_increase` otherwise.
6. Move `<work>\bundle` to the Target VM, into an **administrator-only staging folder**, never a shared folder. On the Target VM, as the parent in an elevated PowerShell window, create the folder and lock it before the copy:

   ```powershell
   New-Item -ItemType Directory C:\OGK-stage | Out-Null
   icacls C:\OGK-stage /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" /grant:r "*S-1-5-32-544:(OI)(CI)F"
   ```

   Then copy the folder in (so it ends up as `C:\OGK-stage\bundle`). The wizard seals the refresh token with DPAPI **on the Target VM** during the install, so the copy under `ProgramData\OGK\secrets` cannot be read on another PC. **Delete the transferred bundle right after a successful install** (section 2.3 step 4, row V15): it still holds the plaintext token. The agent fetches the policy from the lab server after the install (the sync takes at most 60 s; row V04 watches for it).

### 2.3 Install (Target VM, parent account)

Run `OGK-Setup.exe` (accept the administrator prompt). Walk the pages and record what you see:

1. The consent page shows Vietnamese then English and the accept option "I am the parent or legal guardian of this child and I agree". Its text also tells the parent that **enforcement is suspended while the tray is absent** (NT1: no tray, no enforcement), which is the behaviour rows A13 and the no-tray rows check. Choose "I do not agree" and cancel once: nothing is changed (row **V02**).
2. Run the setup again, accept, pick the child's Windows account in the list, choose the provisioning folder `C:\OGK-stage\bundle` (type it or use the Browse button; the box may be left empty, for example on an upgrade).
3. Wait for the finish page. Run the first-install checks of rows **V01**, **V03**, **V04**.
4. **Delete the staged bundle** (it holds the plaintext token), then check row **V15**: `Remove-Item -Recurse -Force C:\OGK-stage`. Do this only after the install succeeded; if it failed, keep the folder for the retry and delete it as soon as a retry succeeds.

## 3. The acceptance rows

"Host" is where the command runs. "Measured" is left empty on purpose: write the value, the date and who ran it. Where a row needs a capture, follow `WIRESHARK_LABS.md`.

### 3.1 Install and package rows

| ID | Behaviour | Host | Prerequisites | Steps | Expected observation | Measured |
|---|---|---|---|---|---|---|
| V01 | First install, frozen start-up | Target VM (parent) | Clean snapshot, wizard run as in 2.3 | After the finish page: `sc.exe query OGKService`, `& "C:\Program Files\OGK\ogk-service\ogk-service.exe" status` | Service `RUNNING`; `status` is healthy for every module; no hard-coded English fallback name | |
| V02 | Consent first, declining changes nothing | Target VM (parent) | Clean snapshot | Start the wizard, do not accept, cancel. Then `sc.exe query OGKService` and `Test-Path "C:\Program Files\OGK"` | Service not found (1060); folder absent; adapter DNS unchanged | |
| V03 | Frozen catalog texts | Target VM (parent) | V01 done | `sc.exe qc OGKService` or `services.msc`; `& "C:\Program Files\OGK\ogk-service\ogk-service.exe" setup texts --out "$env:TEMP\ogk-texts" --notices "C:\Program Files\OGK\ogk-service"` then open `messages.iss` | Display name and description equal the catalog text (not an English fallback); `messages.iss` has `vi.` and `en.` lines and there is one agreement per language | |
| V04 | tzdata and metadata bundled | Target VM (parent) | V01 done; the policy of 2.2 step 5 (`--tz Asia/Ho_Chi_Minh`) published on the lab server | Wait for the policy sync (at most 60 s); `ogk-service.exe status` | The policy version equals the signed one; no time-zone error is reported | |
| V05 | `secrets` ACL, no deadlock | Target VM (parent) | V01 done | `icacls "C:\ProgramData\OGK"`, `icacls "C:\ProgramData\OGK\secrets"`; as the child run `Get-ChildItem "C:\ProgramData\OGK"` | Only SYSTEM and Administrators in the ACL; no inherited Users entry; the child's read fails | |
| V06 | Service registration | Target VM (parent) | V01 done | `sc.exe qc OGKService`, `sc.exe qfailure OGKService` | Quoted image path under `C:\Program Files\OGK\ogk-service\`; `AUTO_START`; recovery restart after 5 s, 5 s, 30 s; reset 86400 s | |
| V07 | Provisioned on the target | Target VM (parent) + dev machine | Provisioning folder used in 2.3 | Watch the lab server's device list; copy `C:\ProgramData\OGK\secrets` to another PC and try to use it | The device syncs with the lab server; the sealed token is unusable on another PC (`sync_secret_unavailable`) | |
| V08 | Silent install refused | Target VM (parent) | Clean snapshot | `.\OGK-Setup.exe /VERYSILENT` | The wizard says silent install is not possible and exits; nothing installed | |
| V09 | `/DIR` refused | Target VM (parent) | Clean snapshot | `.\OGK-Setup.exe /DIR="C:\Temp\OGK"` and accept the consent | The wizard stops before any change with the pinned-folder message | |
| V10 | Child is an Administrator | Target VM (parent) | Clean snapshot | In the wizard enter an Administrator account as the child | Preflight refuses with the "child is an administrator" message; nothing changed | |
| V11 | Pre-existing loopback resolver | Target VM (parent) | Clean snapshot; set one adapter's DNS to `127.0.0.1` by hand | Run the wizard | Preflight refuses with the conflict message; the PC is unchanged | |
| V12 | Declined upgrade | Target VM (parent) | V01 done | Note the service PID, adapter DNS and a hash of `ogk-service.exe`; run the wizard again and decline the consent | Service PID, adapter DNS and file hashes before = after | |
| V13 | Upgrade keeps state | Target VM (parent) | V01 done; a newer build of the installer | Note device id, policy version, seen-command list and `dns_backup.json`; run the newer wizard to the end | They are byte-identical before and after; the service is `RUNNING` | |
| V14 | Failed upgrade copy (known limit) | Target VM (parent) | V01 done | Lock one installed file (open it in an editor that locks it), run the upgrade | The wizard reports the failure; the service stays stopped and DNS fails closed until the setup is run again or `ogk-service.exe dns-restore` is run. Record the observation | |
| V15 | Provisioning bundle deleted | Target VM (parent) | V01 done; step 4 of 2.3 done | `Test-Path C:\OGK-stage`; also look in every other place the bundle was copied or downloaded to (for example the Downloads folder, a transfer share, the dev machine's `<work>\bundle` for lab hygiene) | `False` for the staging folder; no copy of the bundle (it holds a plaintext `refresh_token`) remains on the Target VM | |

### 3.2 Recovery, resources and cleanup rows

| ID | Behaviour | Host | Prerequisites | Steps | Expected observation | Measured |
|---|---|---|---|---|---|---|
| V20 | Restart after a crash | Target VM (parent) | V01 done | Three times: `Stop-Process -Name ogk-service -Force`, note the time until `sc.exe query OGKService` shows `RUNNING` again | Restarts after about 5 s, 5 s, 30 s (start-up time allowed) | |
| V21 | Administrator stop stays stopped; DNS fails closed | Target VM (parent) | V01 done | `sc.exe stop OGKService`; `Resolve-DnsName www.wikipedia.org`; then `& "C:\Program Files\OGK\ogk-service\ogk-service.exe" dns-restore` and resolve again | After the stop the adapters stay on loopback and the lookup fails (by design); after `dns-restore` it works. Start the service again afterwards | |
| V22 | Resources, 10 minutes idle (G5) | Target VM (parent) | V01 done; child idle | `Get-Counter '\Process(ogk-service)\% Processor Time' -SampleInterval 5 -MaxSamples 120`; Task Manager, Details, working set of `ogk-service` and `ogk-tray` | CPU below 1 %; RAM below 60 MB (service) and 80 MB (tray) | |
| V23a | Disconnected adapter (cable unplugged) | Target VM (parent) | V01 done; a second adapter whose cable or virtual link can be unplugged | Unplug the second adapter, then uninstall (section 5); plug it back | The adapter is restored while unplugged; after plugging it back it is not on loopback and has its original DNS | |
| V23b | Disabled or renamed adapter | Target VM (parent) | V01 done; a second adapter | Disable one adapter in Network Connections (it may vanish from the DNS cmdlets) and rename another; start the uninstall | The restore matches the renamed adapter by GUID. A backup entry that matches no adapter (the disabled one) is reported and the uninstall **stops before deleting anything**; re-enable the adapter, run the uninstall again, and it succeeds with none on loopback | |
| V24 | Foreign names untouched | Target VM (parent) | V01 done; lab step 4 applied | Create two foreign firewall rules: `New-NetFirewallRule -DisplayName "OGK VPN" -Direction Outbound -Action Allow` (ungrouped, name outside the `OGK block ` prefix) and `New-NetFirewallRule -DisplayName "OGK block VPN" -Group "Other Vendor VPN" -Direction Outbound -Action Allow` (another product's group, a look-alike name); change one browser policy value OGK wrote (for example `DnsOverHttpsMode` for Edge); uninstall | Both rules are left (the grouped look-alike is not owned: OGK owns only an `OGK-hard-*` group or an **ungrouped** rule named `OGK block ...`); the changed policy is reported | |
| V25 | Uninstall stops when a restore fails | Target VM (parent) | V01 done | `sc.exe stop OGKService`; save a copy of `C:\ProgramData\OGK\dns_backup.json`; overwrite the original with the text `[{}]` (a damaged backup); start the uninstall | The uninstaller shows the failure message and stops; every file is still there; after the saved copy is put back, running the uninstaller again succeeds | |
| V26 | Orphaned PowerShell write | Target VM (parent) | V01 done | `sc.exe stop OGKService` then start the uninstall at once; wait 30 s | Adapter DNS has no loopback afterwards | |
| V27 | Junction refusal | Target VM (parent) | Clean snapshot | Make `C:\ProgramData\OGK` a junction to a benign folder, run the wizard | Preflight refuses; the target folder's contents and ACL are unchanged | |

### 3.3 Mandatory acceptance rows (from `06_TEST_PLAN.md` §2 and §5)

These rows run after V01. F1, F2 and S10 rows need the tray bridge (PR #95) and the tray launcher (T-101); until then mark them **open**.

**Why A07 runs on the Lab VM.** The production DNS guard listens only on `127.0.0.1` and `::1`, so a query sent from the dev machine to the Target VM's address cannot measure OGK filtering (it would reach no OGK listener). The suite is therefore run **locally, against loopback, on the Lab VM** (the one with Python), where the installed service answers. The clean Target VM keeps only the local `Resolve-DnsName` check. A policy that covers the block rows is built and published like 2.2 step 5, with a higher `--version` and one `--block-domain` per `block` row of `data/test_domains.csv`:

```powershell
$blockArgs = Get-Content data\test_domains.csv | Where-Object { $_ -notmatch '^(#|domain,)' -and $_ -match ',block\s*$' } | ForEach-Object { '--block-domain'; ($_ -split ',')[0] }
uv run python apps/agent/devkit/sign_policy.py --version <n> --tz Asia/Ho_Chi_Minh @blockArgs --out <work>\policy-dns
```

Post its `body` to the lab server as in 2.2 step 5 and wait for the Lab VM to apply it (`ogk-service.exe status` shows the new version). Without that policy the suite measures nothing.

| ID | Requirement | Host | Prerequisites | Steps | Expected observation | Measured |
|---|---|---|---|---|---|---|
| A01 | F1.1 quota 3 minutes | Target VM (child session) | V01; tray bridge and launcher merged; dev server running | Build a policy with a 3-minute quota (`sign_policy.py --quota-weekday 3 --quota-weekend 3`, a higher `--version`) and publish it as in 2.2 step 5; use the PC continuously and time it | One-minute toast; lock at 3:00 plus the 60 s grace period, ± 5 s | |
| A02 | F1.2 slot 7×48 | Target VM (child) | A01 prerequisites | Mark the current 30-minute slot locked in the signed policy | Locks within 5 s of the policy arriving | |
| A03 | F1.3 idle and locked screen | Target VM (child) | A01 prerequisites | 30 min use, 10 min idle, 10 min locked screen, 10 min use | The counted time is 40 minutes ± 30 s | |
| A04 | F1.4 warnings | Target VM (child) | A01 prerequisites | Watch the toasts of A01 | Toasts at 10, 5 and 1 minute, then a 60 s countdown | |
| A05 | F1.5 clock back 3 hours | Target VM (parent for the command) | A01 prerequisites | `Set-Date (Get-Date).AddHours(-3)` as the parent | The quota does not grow; `clock_tamper` appears in the heartbeat and the audit | |
| A06 | F2.1/F2.2 renamed executable | Target VM (child) | A01 prerequisites; the notepad hash blocked | `copy C:\Windows\System32\notepad.exe C:\Users\<child>\game.exe`, start it | It is identified as Notepad; a blocked app is terminated within 1 s and the reason window shows the category and who set it | |
| A07 | F2.3 / G4 DNS filtering | Lab VM (suite, run locally); `Resolve-DnsName` on the clean Target VM | The OGK service **installed and running** on the Lab VM (V01 steps); an **active tray gate** (the installed tray, or the dev tray on the Lab VM only); a **signed policy that covers the CSV block rows** (see below) | On the Lab VM: `uv run python apps/agent/devkit/dns_suite.py --server 127.0.0.1`. On the clean Target VM: `Resolve-DnsName <blocked name from data/test_domains.csv>` and `Resolve-DnsName wikipedia.org` | At least 95 % of the domains to block are blocked and none of the education domains; the report names the denominator used (30 + 20 today; the PDD text says 50). On the Target VM the blocked name fails and the education name resolves | |
| A08 | F2.5 SafeSearch | Target VM | V01 | `nslookup www.google.com 127.0.0.1`; open a Google search in a browser | CNAME `forcesafesearch.google.com`; the page shows that SafeSearch is on (screenshot) | |
| A09 | F2.6 DoH | Target VM | Lab step 4 applied | Firefox with DoH on; `curl --doh-url https://cloudflare-dns.com/dns-query https://www.example.com` | Nothing gets through; the canary name is NXDOMAIN. Then undo lab step 4 | |
| A10 | F4.2 / G2 policy within 60 s | Dev machine (sign) + Target VM | V07 | Build and publish 20 policy versions (2.2 step 5, a higher `--version` each time); note when `ogk-service.exe status` shows each | p99 at most 60 s | |
| A11 | G3 lock, add time, unlock within 5 s | Dev machine against the lab server | V07; `OGK_DEV_TOKEN` set from the server's output | `uv run python apps/agent/devkit/latency_run.py --ca <ca.pem> --count 20` | p99 at most 5 s | |
| A12 | F4.6 offline 10 minutes | Target VM | V07 | Disconnect the network for 10 minutes, use the PC, reconnect | The server's event count equals the agent's; no duplicates | |
| A13 | S10 / NT1 tray kill and suspend | Target VM (child session) | Tray bridge and T-101 merged; lab step 4 **not** applied | End `ogk-tray.exe` from Task Manager | The tray comes back within 10 s; while it is away the gate suspends enforcement (`SUSPENDED_NO_UI`) and no restriction stays active | |
| A14 | G1 accuracy 1 hour | Target VM (child) | A01 prerequisites | 1 hour of mixed use against a stopwatch | Counted time within the stated tolerance | |
| A15 | G5 resources 10 min idle | Target VM | V01 | See V22 | CPU below 1 %; RAM below limits | |
| A16 | G6 background traffic, 1 hour idle | Lab VM or Target VM with Wireshark | `WIRESHARK_LABS.md` §0 | Capture 1 hour with the child idle; Statistics → Conversations | Policy sync and heartbeat only; below 3 MB/day extrapolated | |
| A17 | F3.1 `app_stop` usage rows leave the PC (T-103 stage 1) | Target VM (child session, then parent) + dev machine | V07; A01 prerequisites; `OGK_DEV_TOKEN` set | The tray must be running. Note the count for the program: `curl.exe --cacert <work>\ca\ca.pem -H "X-Dev-Token: $env:OGK_DEV_TOKEN" "https://<dev-address>:8443/dev/events/count?subject_suffix=notepad.exe"` (the answer has `count` and `by_type` over the matching events only, for example `{"count":0,"by_type":{}}`; the suffix keeps other programs' rows from changing the result, and it matches on a label boundary: `news.example` matches `news.example` and `www.news.example`, not `dailynews.example`). As the child, start a **windowed** program and keep it in the foreground for about 2 minutes while you move the mouse: `Start-Process C:\Windows\System32\notepad.exe`, then click into it (a console program such as `ping.exe` does not work: the foreground window then belongs to the console host or the terminal, and that is what would be counted). As the parent: `sc.exe stop OGKService`, wait until `(sc.exe query OGKService) -match 'STOPPED'` is true (a stop is not instant, and a graceful stop writes the open hourly bucket), then `sc.exe start OGKService`, wait 2 minutes for the sync, and count again with the same address. | `by_type.app_stop` grows by at least 1. The lab server shows only counts: the seconds are checked by the unit tests and by the parent report on the real server. No program name appears in any log line. | |
| A18 | F3.1 `domain_query` rows leave the PC (T-103 stage 2) | Target VM (child session, then parent) + dev machine | A17 done; the stage 2 build installed; `OGK_DEV_TOKEN` set | The tray must be running. The shipped snapshot has no rule for the reserved `example` TLD, so as the parent copy the **installed** snapshot and add one (the Target VM has no repository): `Copy-Item "C:\Program Files\OGK\ogk-service\_internal\data\public_suffix_snapshot.dat" C:\ProgramData\OGK\public_suffix_snapshot.dat; Add-Content C:\ProgramData\OGK\public_suffix_snapshot.dat example`, then `Restart-Service OGKService` (or stop, wait for STOPPED, start). A failing `Copy-Item` means the build did not bundle the file: that already fails the row. **Phase 1, unlocked.** Note the count with `curl.exe --cacert <work>\ca\ca.pem -H "X-Dev-Token: $env:OGK_DEV_TOKEN" "https://<dev-address>:8443/dev/events/count?subject_suffix=news.example"` (the answer has `count` and `by_type` over the matching events only; the suffix matches on a label boundary: `news.example` matches `news.example` and `www.news.example`, not `dailynews.example`). As the child (session unlocked, mouse moved in the last 5 minutes) run `nslookup www.news.example. 127.0.0.1` (final dot, so no DNS search suffix is added) in two different minutes, and wait about one minute after the second (the unfinished minute is dropped at a flush). As the parent: `sc.exe stop OGKService`, wait until `(sc.exe query OGKService) -match 'STOPPED'` is true (a stop is not instant, and a graceful stop writes the open hourly bucket), then `sc.exe start OGKService`, wait 2 minutes for the sync, and count again. **Phase 2, locked.** Note the count with `curl.exe --cacert <work>\ca\ca.pem -H "X-Dev-Token: $env:OGK_DEV_TOKEN" "https://<dev-address>:8443/dev/events/count?subject_suffix=other.example"` (a different suffix, so Windows background lookups can never change either number). Lock the screen (`Win+L`) and run `nslookup www.other.example. 127.0.0.1` from a scheduled task (a second interactive console does not exist while the screen is locked). Confirm the task completed while the screen was still locked (Task Scheduler history, last run time), then wait for that minute to pass and unlock. Do the same stop, wait for STOPPED, start, wait 2 minutes, and count again. The row is written only after the flush, so check after the restart, not before. **Cleanup.** Remove `C:\ProgramData\OGK\public_suffix_snapshot.dat` and restart the service (the copy would shadow the bundled snapshot for later rows). | Phase 1: `by_type.domain_query` grows by at least 1. Phase 2: it does **not** grow. If no `domain_query` row ever appears and the log has `public_suffix_snapshot_unavailable`, the snapshot is missing; with the file present but without the `example` line the lookup is silently not counted. | |

## 4. Lab step: DoH hardening on and off

The wizard does **not** switch on the DoH firewall rules and browser policies, because they keep working with no tray and even with the service stopped, which would break the no-tray rows. This lab step turns them on to show F2.6 and then undoes them.

> **Only on a disposable lab VM.** Its rules outlive the tray and the service. Undo it before the VM is used for anything else, and always before row A13 or any other no-tray row. A forgotten lab step is also undone by the uninstaller (`setup remove` runs `doh-restore`).

1. Apply (elevated, parent account): `& "C:\Program Files\OGK\ogk-service\ogk-service.exe" doh-apply`. Expected: it prints the rule and policy counts.
2. Check: `& "C:\Program Files\OGK\ogk-service\ogk-service.exe" diagnose` and `Get-NetFirewallRule -Group "OGK-hard-*" | Measure-Object`. Expected: DoH, DoT and DNS rules present; the Edge, Chrome, Brave and Firefox policy values set. Run rows A09 now.
3. Undo: `& "C:\Program Files\OGK\ogk-service\ogk-service.exe" doh-restore`.
4. Check the undo: no **owned** rule is left, using the production predicate (an `OGK-hard-*` group, or an ungrouped rule named `OGK block ...`): `Get-NetFirewallRule | Where-Object { ($_.Group -like 'OGK-hard-*') -or ([string]::IsNullOrEmpty($_.Group) -and $_.DisplayName -like 'OGK block *') }` finds nothing. The browser policy values equal what they were before step 1 (a value an administrator changed in between is left and reported by the uninstaller). Write the observation in the Measured column.

| Step | Expected | Measured |
|---|---|---|
| doh-apply | Rules and policies set, counts printed | |
| diagnose and rule count | Protections present | |
| doh-restore | Counts printed | |
| Restore check | No OGK rule, policy values as before | |

## 5. Uninstall and the final checks

1. Parent account: Settings → Apps → OGK → Uninstall (or `unins000.exe` in `C:\Program Files\OGK`). Confirm. `setup remove` runs before any file is deleted and shows what it restored and what it left because it had changed.
2. Checks (**U01** to **U06**), then fill the Measured column:

| ID | Check | Command | Expected | Measured |
|---|---|---|---|---|
| U01 | Service gone | `sc.exe query OGKService` | Error 1060 | |
| U02 | DNS as before | `Get-DnsClientServerAddress` on every adapter (including disconnected ones) | Equal to the values noted before the install; none on `127.0.0.1` or `::1` | |
| U03 | No OGK firewall rule | The production ownership predicate: `Get-NetFirewallRule \| Where-Object { ($_.Group -like 'OGK-hard-*') -or ([string]::IsNullOrEmpty($_.Group) -and $_.DisplayName -like 'OGK block *') }`; then `Get-NetFirewallRule -DisplayName "OGK VPN", "OGK block VPN"` | The first command finds nothing. The second still finds both foreign rules of V24 (`OGK VPN`, and the look-alike `OGK block VPN` in another product's group), which must survive | |
| U04 | Policies | The browser policy keys under `HKLM:\SOFTWARE\Policies` | No OGK value (or the reported ones an administrator changed) | |
| U05 | Files | `Test-Path "C:\Program Files\OGK"`, `Test-Path "C:\ProgramData\OGK"` | `False` for both | |
| U06 | `prefs.json` | Look for the tray's `prefs.json` under every profile's `AppData\Roaming\OGK` | None | |

## 6. Manual recovery

Use this only if the uninstaller cannot finish (the files were damaged or quarantined). **The order matters: restore first, verify, and delete the data last.** `C:\ProgramData\OGK` holds the backups (`dns_backup.json`, `doh_backup.json`, `install_state.json`) that every restore reads; deleting it early makes a wrong state permanent. Run these in an elevated PowerShell window:

1. **Stop and disable the service**, so nothing rewrites DNS while you work:

   ```powershell
   sc.exe config OGKService start= disabled
   sc.exe stop OGKService
   ```

2. **Restore the owned settings from the saved state.**

   - **If `ogk-service.exe` still runs**, let it do the work (it reads the backups):

     ```powershell
     & "C:\Program Files\OGK\ogk-service\ogk-service.exe" dns-restore
     & "C:\Program Files\OGK\ogk-service\ogk-service.exe" doh-restore
     ```

     Then restore `HideFastUserSwitching` by hand as in the last bullet below (only `setup remove` does it for you).
   - **Otherwise, do it by hand.**
     - *Adapters:* list them with `netsh interface ip show dnsservers`, then for each adapter name:

       ```powershell
       netsh interface ip set dnsservers name="<adapter name>" source=dhcp
       netsh interface ipv6 set dnsservers name="<adapter name>" source=dhcp
       ```

       Static servers that were set before OGK are listed in `C:\ProgramData\OGK\dns_backup.json`; type them again if you need them.
     - *Firewall rules:* remove only the rules OGK owns, with the production predicate (an `OGK-hard-*` group, or an **ungrouped** rule whose display name starts with `OGK block `). Never use a wider filter such as `OGK *`: a rule such as `OGK block VPN` in another product's group is not ours.

       ```powershell
       $owned = { ($_.Group -like 'OGK-hard-*') -or ([string]::IsNullOrEmpty($_.Group) -and $_.DisplayName -like 'OGK block *') }
       Get-NetFirewallRule | Where-Object $owned | Select-Object DisplayName, Group    # look first
       Get-NetFirewallRule | Where-Object $owned | Remove-NetFirewallRule
       ```

     - *Browser policy values OGK wrote* (remove these and nothing else; if `doh_backup.json` shows that a value existed before OGK, put that value back instead of deleting it):

       ```powershell
       $values = @(
         @('Google\Chrome', 'DnsOverHttpsMode'), @('Google\Chrome', 'BuiltInDnsClientEnabled'), @('Google\Chrome', 'ProxySettings'),
         @('Microsoft\Edge', 'DnsOverHttpsMode'), @('Microsoft\Edge', 'BuiltInDnsClientEnabled'), @('Microsoft\Edge', 'ProxySettings'),
         @('BraveSoftware\Brave', 'DnsOverHttpsMode'), @('BraveSoftware\Brave', 'BuiltInDnsClientEnabled'), @('BraveSoftware\Brave', 'ProxySettings'),
         @('Mozilla\Firefox\DNSOverHTTPS', 'Enabled'), @('Mozilla\Firefox\DNSOverHTTPS', 'Locked'),
         @('Mozilla\Firefox\Proxy', 'Mode'), @('Mozilla\Firefox\Proxy', 'Locked')
       )
       foreach ($v in $values) { Remove-ItemProperty -Path "HKLM:\SOFTWARE\Policies\$($v[0])" -Name $v[1] -ErrorAction SilentlyContinue }
       ```

     - *`HideFastUserSwitching`:* read `Get-Content C:\ProgramData\OGK\install_state.json`. If it says the value did not exist (`"existed": false`), delete it; otherwise set it back to the saved data:

       ```powershell
       $key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
       Remove-ItemProperty -Path $key -Name HideFastUserSwitching -ErrorAction SilentlyContinue        # saved "existed": false
       Set-ItemProperty -Path $key -Name HideFastUserSwitching -Value <saved data> -Type DWord         # saved "existed": true
       ```

3. **Verify DNS and the policies** before anything is deleted:
   - `Get-DnsClientServerAddress` shows no adapter (disconnected ones included) on `127.0.0.1` or `::1`; `Resolve-DnsName www.wikipedia.org` works.
   - The firewall command with `$owned` above finds nothing.
   - The registry values of the list above are absent (`Get-ItemProperty` finds none of them), and `HideFastUserSwitching` matches the saved state.
4. **Only now delete the service and the files.** Take ownership first with `takeown /f <folder> /r /d y` if access is denied:

   ```powershell
   sc.exe delete OGKService
   Remove-Item -Recurse -Force "C:\Program Files\OGK"
   Remove-Item -Recurse -Force "C:\ProgramData\OGK"
   ```

   Then check that `sc.exe query OGKService` says 1060.
5. **If any check in step 3 fails, keep the backups:** do not delete `C:\ProgramData\OGK` (copy it somewhere safe first if the disk is going to be wiped), fix the failing item, and run step 3 again.

## 7. Known limits (for the report)

- A manual `sc stop` leaves the adapters on loopback and DNS failing closed until the service is started or `ogk-service.exe dns-restore` is run (by design, row V21).
- **A failed upgrade copy leaves the service stopped and DNS failing closed** until the setup is run again or `dns-restore` is run (row V14). The wizard replaces files in place; there is no folder swap.
- A saved adapter that matches no adapter at uninstall (a disabled or permanently removed network card) stops the uninstall before anything is deleted, so the data is not lost; a card that is gone for good needs the Manual recovery section (row V23b).
- An existing loopback resolver that OGK did not set is refused rather than preserved (row V11).
- A policy value an administrator changed after OGK wrote it is reported, not restored (row V24).
- Restore writes the saved DNS settings back even if an administrator changed a **disconnected** adapter's DNS after the install: the saved values win and that later change is overwritten (rows V23a, U02).
- An antivirus that quarantines the installed exe has no repair path: use Manual recovery.
- The DoH lab step is for a disposable lab VM only; its rules outlive the tray and must be undone before the VM is used for anything else.
- The parent's own Administrator session is enforced if it is the console user (see the isolation note in section 1).
- Usage rows (`app_stop`, `domain_query`) are estimates written every 5 minutes (`app_stop`), once an hour (`domain_query`), or at a graceful stop; the lab server only counts them, per event type, and can scope the count by subject suffix (rows A17 and A18). The per-program and per-site totals are checked with the real server and the parent report.
- The lab build is unsigned, so SmartScreen may warn; Windows Home may ignore `HideFastUserSwitching` (record the edition).
- Unlisted executables and DoT/DoH to unlisted resolvers (T-081/T-082 limits); a local Administrator can remove everything (by design).

## 8. Report appendix (filled from the VM run)

### 8.1 Measured values G1 to G6

| Goal | Measure | Threshold | Measured | Date, who |
|---|---|---|---|---|
| G1 | Counted time against a stopwatch over 1 hour (A14) | Within the stated tolerance | | |
| G2 | Policy change to applied, p99 over 20 changes (A10) | At most 60 s | | |
| G3 | Lock, add time, unlock, p99 over 20 commands (A11) | At most 5 s | | |
| G4 | Block rate of `dns_suite.py` (A07), with the denominator used | At least 95 %; 0 education domains blocked | | |
| G5 | CPU and RAM, 10 minutes idle (V22) | CPU below 1 %; RAM below 60 MB (service) and 80 MB (tray) | | |
| G6 | Background traffic, 1 hour idle, and the daily extrapolation (A16) | Below 3 MB/day | | |

### 8.2 Screenshots to take

| # | Screenshot | Row | Taken |
|---|---|---|---|
| 1 | Consent page (Vietnamese and English) | V02 | |
| 2 | Child account page | 2.3 | |
| 3 | Finish page | V01 | |
| 4 | `services.msc` showing the OGK service name and description | V03 | |
| 5 | `icacls` of `C:\ProgramData\OGK` | V05 | |
| 6 | `sc.exe qc` and `sc.exe qfailure` | V06 | |
| 7 | `dns_suite.py` summary | A07 | |
| 8 | SafeSearch page | A08 | |
| 9 | Wireshark conversations for the G6 hour | A16 | |
| 10 | Uninstall summary and the U01 to U06 checks | section 5 | |

### 8.3 Known limits

Copy the list of section 7 into the report and add anything found during the run.
