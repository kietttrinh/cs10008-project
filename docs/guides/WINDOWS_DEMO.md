# Windows demo and acceptance run (T-060)

This guide is the script for the installed product on a clean Windows PC: install with the wizard, walk through every mandatory acceptance row, uninstall, and fill the report appendix. Every row has exact steps, the expected observation, the host it runs on, its prerequisites and an **empty "Measured" column** that is filled during the run. Nothing here is a measured result until someone writes it in.

Related guides: [`WINDOWS_TESTING.md`](WINDOWS_TESTING.md) (how to prepare a test machine and put a branch on it) and [`WIRESHARK_LABS.md`](WIRESHARK_LABS.md) (the packet captures). Requirement rows are in `docs/en/06_TEST_PLAN.md` §2 and §5; the design is in `docs/specs/T-060.md`.

> **Machine details never go in this file.** Addresses, host names, user names and passwords belong in a private, git-ignored note.

## 1. Hosts, accounts and prerequisites

| Name | What it is | Needs |
|---|---|---|
| **Dev machine** | The computer that builds the installer and runs the Python tools (`sign_policy`, `dev_server`, `dns_suite`, `latency_run`, `demo_auto`) | Windows 10/11 for the build; any OS for the tools; the repository with `uv sync --all-packages --extra build --extra tray` |
| **Target VM** | A clean Windows 10/11 x64 VM, **no Python**, snapshot "clean" taken before anything else | Two accounts: the parent (Administrator) and the child (**Standard** account). A network the dev machine can reach |
| **Lab VM** | A Windows VM with Python (see `WINDOWS_TESTING.md` §1), used only where a row says so | The repository and `uv`; Wireshark with Npcap for the capture rows |

Rules for every run:

- Take a snapshot **before the install** and one after a successful install. Revert to the right snapshot instead of repairing a damaged state.
- **Parent isolation (T-101 O2).** The parent's own Administrator session is also a console session, so OGK enforces its rules on it if the parent stays signed in while the child's rows run. **The parent logs out before the child's rows** and only signs in again to read results or to run an Administrator command.
- Run elevated commands in an elevated PowerShell window of the parent account. The child's rows run in the child's own session.
- The tray (SV-UI) and its launcher (T-101) are separate tasks. Until PR #95 (the live tray bridge) and T-101 are merged, the F1/F2/S10 rows cannot pass and are marked **open**. This is a recorded limit, not a hidden failure.
- Python tools run on the dev machine against the Target VM's address, or on the Lab VM. The Target VM has no Python.

## 2. Build, install and first checks

### 2.1 Build (dev machine, Windows)

```powershell
uv sync --all-packages --extra build --extra tray
uv run --no-sync python apps\agent\installer\build.py
```

Expected: `dist\OGK-Setup.exe`. If the tray did not build, the output says so and S10 stays open. Inno Setup 6.4 or newer must be installed (see `apps/agent/installer/README.md`). Copy `OGK-Setup.exe` to the Target VM.

### 2.2 Prepare the lab server and the provisioning folder (dev machine)

Run these in order. The lab server holds the **only** policy signing key that the agent trusts: `provision.py` writes its public half into the provisioning folder's `keys.json`, so the first policy must be signed **by the lab server** (step 5), not by `sign_policy.py`'s own key. Do the steps in this order, with fresh output folders, so no tool meets an existing `keys.json` (the signer refuses to replace one).

Use `<work>` for a scratch folder on the dev machine (for example `$env:TEMP\ogk-lab`) and `<dev-address>` for the address the Target VM reaches the dev machine on.

1. Make the development CA, the server certificate and the pin: `uv run python apps/agent/devkit/make_dev_ca.py --out <work>\ca --host <dev-address>`. It writes `ca.pem`, `server.pem`, `server.key` and `pin.txt`.
2. Make the provisioning folder and register the device: `uv run python apps/agent/devkit/provision.py --data-dir <work>\bundle --state <work>\state.json --server-url https://<dev-address>:8443 --ca-file <work>\ca\ca.pem --pin-file <work>\ca\pin.txt --child-id 00000000-0000-4000-8000-0000000000c1`. The fixed child id is the one `sign_policy.py` uses by default, so a policy it builds fits this device. Run `provision.py` on a non-Windows dev machine, or accept that on Windows it seals the refresh token with DPAPI for the **dev machine**, which the Target VM cannot read.
3. **Copy the CA into the provisioning folder:** `Copy-Item <work>\ca\ca.pem <work>\bundle\ca.pem`. `config.toml` names the CA by the dev machine's path, which does not exist on the Target VM; the wizard takes the CA from the folder (it looks for a file with that name, then `ca.pem`).
4. Start the lab server with the same state file, and note the admin token it prints: `uv run python apps/agent/devkit/dev_server.py --host <dev-address> --port 8443 --cert <work>\ca\server.pem --key <work>\ca\server.key --state <work>\state.json`. Leave it running. Set `$env:OGK_DEV_TOKEN` to the printed token in a second window.
5. Publish the first policy through the server, so that it is signed with the server's key: build a policy body in a **separate** folder (`sign_policy.py` also writes its own `keys.json` there, which is never used), then post the body to the server.

   ```powershell
   uv run python apps/agent/devkit/sign_policy.py --version 1 --tz Asia/Ho_Chi_Minh --block-domain blocked-1.example --out <work>\policy-v1
   uv run python -c "import json,sys; p=json.load(open(sys.argv[1],encoding='utf-8')); json.dump({'body':p['body']},open(sys.argv[2],'w',encoding='utf-8'))" <work>\policy-v1\policy.json <work>\policy-v1\post.json
   curl.exe --cacert <work>\ca\ca.pem -H "X-Dev-Token: $env:OGK_DEV_TOKEN" -H "Content-Type: application/json" --data-binary "@<work>\policy-v1\post.json" https://<dev-address>:8443/dev/policy
   ```

   Expected: the server answers with the signed envelope (`"kid"`, `"sig"`). A later policy needs a higher `--version`; the server answers 409 `policy_version_must_increase` otherwise.
6. Copy `<work>\bundle` to the Target VM. Its refresh token is sealed with DPAPI **on the Target VM** during the install, so a copy of the sealed result cannot be read on another PC. The agent fetches the policy from the lab server after the install (the sync takes at most 60 s; row V04 watches for it).

### 2.3 Install (Target VM, parent account)

Run `OGK-Setup.exe` (accept the administrator prompt). Walk the pages and record what you see:

1. The consent page shows Vietnamese then English and the accept option "I am the parent or legal guardian of this child and I agree". Its text also tells the parent that **enforcement is suspended while the tray is absent** (NT1: no tray, no enforcement), which is the behaviour rows A13 and the no-tray rows check. Choose "I do not agree" and cancel once: nothing is changed (row **V02**).
2. Run the setup again, accept, enter the child's Windows account name, choose the provisioning folder.
3. Wait for the finish page. Run the first-install checks of rows **V01**, **V03**, **V04**.

## 3. The acceptance rows

"Host" is where the command runs. "Measured" is left empty on purpose: write the value, the date and who ran it. Where a row needs a capture, follow `WIRESHARK_LABS.md`.

### 3.1 Install and package rows

| ID | Behaviour | Host | Prerequisites | Steps | Expected observation | Measured |
|---|---|---|---|---|---|---|
| V01 | First install, frozen start-up | Target VM (parent) | Clean snapshot, wizard run as in 2.3 | After the finish page: `sc.exe query OGKService`, `& "C:\Program Files\OGK\ogk-service\ogk-service.exe" status` | Service `RUNNING`; `status` is healthy for every module; no hard-coded English fallback name | |
| V02 | Consent first, declining changes nothing | Target VM (parent) | Clean snapshot | Start the wizard, do not accept, cancel. Then `sc.exe query OGKService` and `Test-Path "C:\Program Files\OGK"` | Service not found (1060); folder absent; adapter DNS unchanged | |
| V03 | Frozen catalog texts | Target VM (parent) | V01 done | `sc.exe qc OGKService` or `services.msc`; `& "C:\Program Files\OGK\ogk-service\ogk-service.exe" setup texts --out "$env:TEMP\ogk-texts"` then open `messages.iss` | Display name and description equal the catalog text (not an English fallback); both files exist with Vietnamese and English text | |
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

### 3.2 Recovery, resources and cleanup rows

| ID | Behaviour | Host | Prerequisites | Steps | Expected observation | Measured |
|---|---|---|---|---|---|---|
| V20 | Restart after a crash | Target VM (parent) | V01 done | Three times: `Stop-Process -Name ogk-service -Force`, note the time until `sc.exe query OGKService` shows `RUNNING` again | Restarts after about 5 s, 5 s, 30 s (start-up time allowed) | |
| V21 | Administrator stop stays stopped; DNS fails closed | Target VM (parent) | V01 done | `sc.exe stop OGKService`; `Resolve-DnsName www.wikipedia.org`; then `& "C:\Program Files\OGK\ogk-service\ogk-service.exe" dns-restore` and resolve again | After the stop the adapters stay on loopback and the lookup fails (by design); after `dns-restore` it works. Start the service again afterwards | |
| V22 | Resources, 10 minutes idle (G5) | Target VM (parent) | V01 done; child idle | `Get-Counter '\Process(ogk-service)\% Processor Time' -SampleInterval 5 -MaxSamples 120`; Task Manager, Details, working set of `ogk-service` and `ogk-tray` | CPU below 1 %; RAM below 60 MB (service) and 80 MB (tray) | |
| V23a | Disconnected adapter (cable unplugged) | Target VM (parent) | V01 done; a second adapter whose cable or virtual link can be unplugged | Unplug the second adapter, then uninstall (section 5); plug it back | The adapter is restored while unplugged; after plugging it back it is not on loopback and has its original DNS | |
| V23b | Disabled or renamed adapter | Target VM (parent) | V01 done; a second adapter | Disable one adapter in Network Connections (it may vanish from the DNS cmdlets) and rename another; start the uninstall | The restore matches the renamed adapter by GUID. A backup entry that matches no adapter (the disabled one) is reported and the uninstall **stops before deleting anything**; re-enable the adapter, run the uninstall again, and it succeeds with none on loopback | |
| V24 | Foreign names untouched | Target VM (parent) | V01 done; lab step 4 applied | Create a foreign firewall rule named `OGK VPN`; change one browser policy value OGK wrote (for example `DnsOverHttpsMode` for Edge); uninstall | Both are left; the changed policy is reported | |
| V25 | Uninstall stops when a restore fails | Target VM (parent) | V01 done | `sc.exe stop OGKService`; save a copy of `C:\ProgramData\OGK\dns_backup.json`; overwrite the original with the text `[{}]` (a damaged backup); start the uninstall | The uninstaller shows the failure message and stops; every file is still there; after the saved copy is put back, running the uninstaller again succeeds | |
| V26 | Orphaned PowerShell write | Target VM (parent) | V01 done | `sc.exe stop OGKService` then start the uninstall at once; wait 30 s | Adapter DNS has no loopback afterwards | |
| V27 | Junction refusal | Target VM (parent) | Clean snapshot | Make `C:\ProgramData\OGK` a junction to a benign folder, run the wizard | Preflight refuses; the target folder's contents and ACL are unchanged | |

### 3.3 Mandatory acceptance rows (from `06_TEST_PLAN.md` §2 and §5)

These rows run after V01. F1, F2 and S10 rows need the tray bridge (PR #95) and the tray launcher (T-101); until then mark them **open**.

| ID | Requirement | Host | Prerequisites | Steps | Expected observation | Measured |
|---|---|---|---|---|---|---|
| A01 | F1.1 quota 3 minutes | Target VM (child session) | V01; tray bridge and launcher merged; dev server running | Build a policy with a 3-minute quota (`sign_policy.py --quota-weekday 3 --quota-weekend 3`, a higher `--version`) and publish it as in 2.2 step 5; use the PC continuously and time it | One-minute toast; lock at 3:00 plus the 60 s grace period, ± 5 s | |
| A02 | F1.2 slot 7×48 | Target VM (child) | A01 prerequisites | Mark the current 30-minute slot locked in the signed policy | Locks within 5 s of the policy arriving | |
| A03 | F1.3 idle and locked screen | Target VM (child) | A01 prerequisites | 30 min use, 10 min idle, 10 min locked screen, 10 min use | The counted time is 40 minutes ± 30 s | |
| A04 | F1.4 warnings | Target VM (child) | A01 prerequisites | Watch the toasts of A01 | Toasts at 10, 5 and 1 minute, then a 60 s countdown | |
| A05 | F1.5 clock back 3 hours | Target VM (parent for the command) | A01 prerequisites | `Set-Date (Get-Date).AddHours(-3)` as the parent | The quota does not grow; `clock_tamper` appears in the heartbeat and the audit | |
| A06 | F2.1/F2.2 renamed executable | Target VM (child) | A01 prerequisites; the notepad hash blocked | `copy C:\Windows\System32\notepad.exe C:\Users\<child>\game.exe`, start it | It is identified as Notepad; a blocked app is terminated within 1 s and the reason window shows the category and who set it | |
| A07 | F2.3 / G4 DNS filtering | Dev machine against the Target VM's address, or the Lab VM; plus `Resolve-DnsName` on the Target VM | V01; the Target VM's port 53 reachable from the dev machine, or run on the Lab VM | `uv run python apps/agent/devkit/dns_suite.py --server <target-address>`; on the Target VM `Resolve-DnsName <blocked name from data/test_domains.csv>` | At least 95 % of the domains to block are blocked and none of the education domains; the report names the denominator used (30 + 20 today; the PDD text says 50) | |
| A08 | F2.5 SafeSearch | Target VM | V01 | `nslookup www.google.com 127.0.0.1`; open a Google search in a browser | CNAME `forcesafesearch.google.com`; the page shows that SafeSearch is on (screenshot) | |
| A09 | F2.6 DoH | Target VM | Lab step 4 applied | Firefox with DoH on; `curl --doh-url https://cloudflare-dns.com/dns-query https://www.example.com` | Nothing gets through; the canary name is NXDOMAIN. Then undo lab step 4 | |
| A10 | F4.2 / G2 policy within 60 s | Dev machine (sign) + Target VM | V07 | Build and publish 20 policy versions (2.2 step 5, a higher `--version` each time); note when `ogk-service.exe status` shows each | p99 at most 60 s | |
| A11 | G3 lock, add time, unlock within 5 s | Dev machine against the lab server | V07; `OGK_DEV_TOKEN` set from the server's output | `uv run python apps/agent/devkit/latency_run.py --ca <ca.pem> --count 20` | p99 at most 5 s | |
| A12 | F4.6 offline 10 minutes | Target VM | V07 | Disconnect the network for 10 minutes, use the PC, reconnect | The server's event count equals the agent's; no duplicates | |
| A13 | S10 / NT1 tray kill and suspend | Target VM (child session) | Tray bridge and T-101 merged; lab step 4 **not** applied | End `ogk-tray.exe` from Task Manager | The tray comes back within 10 s; while it is away the gate suspends enforcement (`SUSPENDED_NO_UI`) and no restriction stays active | |
| A14 | G1 accuracy 1 hour | Target VM (child) | A01 prerequisites | 1 hour of mixed use against a stopwatch | Counted time within the stated tolerance | |
| A15 | G5 resources 10 min idle | Target VM | V01 | See V22 | CPU below 1 %; RAM below limits | |
| A16 | G6 background traffic, 1 hour idle | Lab VM or Target VM with Wireshark | `WIRESHARK_LABS.md` §0 | Capture 1 hour with the child idle; Statistics → Conversations | Policy sync and heartbeat only; below 3 MB/day extrapolated | |

## 4. Lab step: DoH hardening on and off

The wizard does **not** switch on the DoH firewall rules and browser policies, because they keep working with no tray and even with the service stopped, which would break the no-tray rows. This lab step turns them on to show F2.6 and then undoes them.

> **Only on a disposable lab VM.** Its rules outlive the tray and the service. Undo it before the VM is used for anything else, and always before row A13 or any other no-tray row. A forgotten lab step is also undone by the uninstaller (`setup remove` runs `doh-restore`).

1. Apply (elevated, parent account): `& "C:\Program Files\OGK\ogk-service\ogk-service.exe" doh-apply`. Expected: it prints the rule and policy counts.
2. Check: `& "C:\Program Files\OGK\ogk-service\ogk-service.exe" diagnose` and `Get-NetFirewallRule -Group "OGK-hard-*" | Measure-Object`. Expected: DoH, DoT and DNS rules present; the Edge, Chrome, Brave and Firefox policy values set. Run rows A09 now.
3. Undo: `& "C:\Program Files\OGK\ogk-service\ogk-service.exe" doh-restore`.
4. Check the undo: `Get-NetFirewallRule -Group "OGK-hard-*"` finds nothing; `Get-NetFirewallRule -DisplayName "OGK block *"` finds nothing; the browser policy values equal what they were before step 1 (a value an administrator changed in between is left and reported by the uninstaller). Write the observation in the Measured column.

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
| U03 | No OGK firewall rule | `Get-NetFirewallRule -DisplayName "OGK block *"` and `-Group "OGK-hard-*"` | None (foreign rules such as `OGK VPN` remain) | |
| U04 | Policies | The browser policy keys under `HKLM:\SOFTWARE\Policies` | No OGK value (or the reported ones an administrator changed) | |
| U05 | Files | `Test-Path "C:\Program Files\OGK"`, `Test-Path "C:\ProgramData\OGK"` | `False` for both | |
| U06 | `prefs.json` | Look for the tray's `prefs.json` under every profile's `AppData\Roaming\OGK` | None | |

## 6. Manual recovery

Use this only if the uninstaller cannot run `ogk-service.exe` (the files were damaged or quarantined). Run these in an elevated PowerShell window:

1. Give every adapter its DNS from DHCP again. List them with `netsh interface ip show dnsservers`, then for each adapter name:

   ```powershell
   netsh interface ip set dnsservers name="<adapter name>" source=dhcp
   netsh interface ipv6 set dnsservers name="<adapter name>" source=dhcp
   ```

   Static servers that were set before OGK are not restored by this; type them again if you know them.
2. Stop and delete the service:

   ```powershell
   sc.exe config OGKService start= disabled
   sc.exe stop OGKService
   sc.exe delete OGKService
   ```

3. Remove OGK's firewall rules: `Remove-NetFirewallRule -Group "OGK-hard-*"` and, for the older names, `Get-NetFirewallRule -DisplayName "OGK block *" | Remove-NetFirewallRule`. Never use a wider filter such as `OGK *`.
4. Delete `C:\Program Files\OGK` and `C:\ProgramData\OGK` (take ownership first with `takeown /f <folder> /r /d y` if access is denied).
5. Check: `Resolve-DnsName www.wikipedia.org` works and `sc.exe query OGKService` says 1060.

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
