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

   If `doh-apply` prints `doh_apply_failed`, note the `reason=` text if there is one (`doh_apply_timeout`: one PowerShell process took more than 120 s) and run `doh-apply` again: it builds the new rule set next to the old one, checks it and only then removes the old one, so a failure never removes protection. Do not run `doh-restore` after a failed apply; it removes all hardening and is only for switching the protections off. `doh_apply_busy` means another `doh-apply` or `doh-restore` is running.

   T-083 checks on the VM (Administrator): the rules of one apply share the group `OGK-hard-<id>` (`Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object Group -like "OGK-hard-*"`); after a second `doh-apply` only one such group is left. Read back one rule and confirm the program path and remote address spelling match the plan: `Get-NetFirewallRule -Group "OGK-hard-*" | Get-NetFirewallApplicationFilter`, `... | Get-NetFirewallAddressFilter`. Create an unrelated rule and a legacy `OGK block DoH legacy` rule without a group, run `doh-apply`, and confirm only the unrelated rule and the new group remain. Kill `doh-apply` once while it is adding rules and once while it is removing the old rules, run it again after each kill, and probe a fresh TCP and UDP connection to a blocked port throughout: the old protection must hold until the new set is enabled. Run two `doh-apply` windows at once: the second prints `doh_apply_busy`.

7. Stop the agent with Ctrl+C, then give the adapters their DNS settings back with `.\.venv\Scripts\python.exe -I -m ogk_agent.service dns-restore`. For a VM with the service installed, use `sc.exe sdshow OGKService` and `icacls "$env:ProgramData\OGK"` to confirm that the Standard child account has neither service stop rights nor write access to the data folder.

### T-092 F2.3 and F2.6 DNS suite (`dns_suite.py`)

The suite only passes when the filter itself answers. A name that the upstream resolver rejects (NXDOMAIN) does not count as blocked, and an allow name that does not exist upstream fails the run, so the VM needs working internet and a **signed policy that blocks the to-block names**. Everything runs in a **normal** PowerShell window on the VM desktop, from the repository root, after `uv sync --all-packages --python 3.12`. The suite ends with a `RESULT: PASS` or `RESULT: FAIL (<reasons>)` line that always matches the exit code (0, 1, or 2 for unusable test data).

**The negative baseline (step 4) is mandatory. A positive run without it is void.** Why: the suite counts a name as blocked when both answers are `0.0.0.0` and `::`, and it cannot tell who wrote that sinkhole. A filtering upstream resolver (a family DNS service, a router with parental control) can answer `0.0.0.0` by itself, and the run would then credit OGK with blocks it did not make. Run step 4 on the same VM and network first or right after step 3: only if every to-block row is `NOT BLOCKED` without a policy does the positive run show OGK's own work.

1. Sign a policy that blocks the to-block names and write the agent's `config.toml`. `--print-sign-args` leaves out the DoH hosts (the agent blocks them from `doh_endpoints.csv`) and subdomains (their signed parent rule must catch them) and names them on stderr. If the data is invalid (for example the five `doh` rows differ from `data/doh_endpoints.csv`) the command exits with 2 and prints the reason on stderr. The variables are set outside the script block so that they survive it; inside, `$ErrorActionPreference = 'Stop'` makes the first `throw` end the whole block, which a pasted multi-line sequence would otherwise not do.

   ```powershell
   $root = Join-Path $env:LOCALAPPDATA "OGK-T092-test"
   $data = Join-Path $root "OGK"
   & {
       $ErrorActionPreference = 'Stop'
       if (Test-Path $root) { throw "Remove $root before a new run." }
       $signArgs = (uv run python apps/agent/devkit/dns_suite.py --print-sign-args) -split ' '
       if ($LASTEXITCODE -ne 0) { throw "dns_suite.py --print-sign-args failed: fix data/test_domains.csv" }
       uv run python apps/agent/devkit/sign_policy.py --now --version 1 @signArgs --out "$data"
       if ($LASTEXITCODE -ne 0) { throw "sign_policy.py failed (a folder that already has keys.json makes it exit 2)" }
       $child = (Get-Content -Raw (Join-Path $data "policy.json") | ConvertFrom-Json).body.child_id
       "child_id = `"$child`"" | Set-Content -Encoding ascii (Join-Path $data "config.toml")
   }
   ```

2. Start the agent with the test tray in this window and leave it open. The window's `ProgramData` is redirected to `$root`, so the original value is saved first and put back in the cleanup. Expect the `DEV TRAY STAND-IN` banner and `state=running`, and `policy_activated` in `%ProgramData%\OGK\logs\agent.log` under `$root`.

   ```powershell
   $oldPD = $env:ProgramData
   $env:Path = "$(Join-Path (Resolve-Path .venv).Path 'Scripts');$env:Path"
   $env:ProgramData = $root
   python -m ogk_agent.service debug --dev-tray
   ```

3. In a **second** window run the suite (it queries `127.0.0.1:53`):

   ```powershell
   uv run python apps/agent/devkit/dns_suite.py
   ```

   Expect exit code 0 (`$LASTEXITCODE`), `Strict to-block figure (test plan): 30/30`, `DoH hosts blocked: 5/5`, `False positives: 0`, `Unresolvable allow rows: 0`, `No answer: 0 (...)`, four `PASS` lines for SafeSearch and the last line `RESULT: PASS`. Paste the whole report. A `No answer` line names the cause (timeouts, rcode errors such as `A=servfail, AAAA=refused`, or other).

4. **Mandatory baseline: prove that the suite can fail.** Stop the agent with Ctrl+C. Give the adapters their DNS settings back **first**, in the window where `ProgramData` still points at `$root` (that is where the DNS backup is), and delete the folder **only if `dns-restore` succeeded**. Deleting `$root` first, or after a failed restore, would throw the backup away and leave a statically configured adapter pointing at loopback, so the next start would answer SERVFAIL instead of the expected negative result. The check is on one line so that a pasted block cannot run the delete after a failure:

   ```powershell
   .\.venv\Scripts\python.exe -I -m ogk_agent.service dns-restore
   if ($LASTEXITCODE -eq 0) { Remove-Item -Recurse -Force $root } else { Write-Warning "dns-restore failed (exit $LASTEXITCODE): $root is kept because it holds the DNS backup. Do not delete it; see the note below." }
   ```

   Then start the agent again **in the same window, without a policy** (it only forwards). Run only this command: the PATH and `ProgramData` are still set from step 2, and repeating the whole step 2 block would overwrite `$oldPD` with the redirected value, so the cleanup could never put the real one back.

   ```powershell
   python -m ogk_agent.service debug --dev-tray
   ```

   In the second window run the suite again. Expect exit code 1, `RESULT: FAIL (...)` and all 30 to-block rows listed as `NOT BLOCKED`: the `.example` and `.test` ones with `NXDOMAIN` (the upstream answered, not the filter) and the DoH hosts with a real address. If any to-block group counts a block here (for example `social: 1/8` instead of `0/8`), the upstream resolver sinkholes that name by itself and the positive run of step 3 is void: change the upstream or the network and repeat both runs. Before T-092 this run printed 25 of 30 as blocked. With a policy active but without block names, the five DoH hosts are still sinkholed (25 `NOT BLOCKED`, `DoH hosts blocked: 5/5`), which shows that the DoH list works on its own.

   Note, not yet verified on a VM: whether `dns-restore` needs an elevated window, and that a failed restore really leaves `$root` and its backup in place. Both are checked in the VM run. If `dns-restore` prints an access error, do not delete anything. In the first window print the folder with `$root`, then open an Administrator window and paste that **absolute path** (a new window has no `$root`), for example:

   ```powershell
   $env:ProgramData = 'C:\Users\<you>\AppData\Local\OGK-T092-test'   # the value that `$root` printed
   & 'C:\<path to the repository>\.venv\Scripts\python.exe' -I -m ogk_agent.service dns-restore
   ```

   When it prints success, go back to the first window and run the two lines above again. Write the finding into this note.

5. If the suite prints `invalid test data` (exit code 2), the CSV differs from the test plan: fix `data/test_domains.csv`, never the suite. If it prints `UNRESOLVABLE`, replace that name with a real one. Clean up in this order: stop the agent, `dns-restore` (while `ProgramData` is still `$root`), delete the folder and put the variable back, the last two **only if the restore succeeded**:

   ```powershell
   .\.venv\Scripts\python.exe -I -m ogk_agent.service dns-restore
   if ($LASTEXITCODE -eq 0) { Remove-Item -Recurse -Force $root; $env:ProgramData = $oldPD } else { Write-Warning "dns-restore failed (exit $LASTEXITCODE): $root and ProgramData are left as they are so that you can retry." }
   ```

Run it on the VM and paste the results before the PR leaves Draft. The scoring rules and the exit codes are covered offline by `apps/agent/tests/devkit/test_dns_suite.py` and `apps/agent/tests/service/test_dns_suite_integration.py` (the real `DnsGuard` over UDP with an in-memory upstream, including a full `main()` run that exits 0 with the demo policy and 1 without a policy).

### T-064 DNS-over-TLS to the upstream resolver (`dot_mode`)

Goal: show on a real Windows machine that the agent's upstream queries leave inside TLS on TCP 853, that `strict` never falls back to port 53, and that the settings cannot be changed by a Standard account. Background and limits: `docs/specs/T-064.md` and `docs/en/03_NETWORK_ANALYSIS.md` §5.7.1. Use the disposable test VM and **elevated** PowerShell windows (Run as administrator) unless a step says otherwise.

Prerequisites:
- **The lab resolver runs on its own address, on an isolated network.** Run it on a second VM (or on the host through a host-only adapter) that has its own adapter address, reachable from the agent VM. A second VM with its own reachable adapter address is fine; another loopback address on the agent VM is NOT, because loopback traffic never appears on the adapter capture that steps 3 and 4 read. Both machines sit on a virtual network with **no route to the Internet** (host-only or internal switch, no NAT, no bridge), and the VM adapter's resolver list contains lab-owned addresses only, so no lookup that Windows makes in the background can reach a real third party. Run steps 2 to 4 before applying hardening so the capture tests the transport on its own. The address must be one of the resolvers of the VM's adapter. On the resolver machine open inbound **TCP 853** and **UDP 53** in its firewall. A third-party firewall that drops 853 makes the lab `INCONCLUSIVE`, not a pass.
- **Only one VM? Run the lab resolver on the host that is on the same private network as the VM** (for example the laptop on the same Tailscale network). Use the host's own address on that network as `<ip>`, and read the captures of steps 3 and 4 on the VM adapter that carries that network (in Wireshark: the Tailscale interface, which shows the inner packets, so the DoT handshake and its encrypted records are visible). The host has no isolated switch, so the isolation rule above is only met through the adapter's resolver list: the VM adapter's list must contain the lab address and nothing else, and the lab resolver answers only `.test`, `.example` and `.invalid`. On macOS an ordinary user can bind TCP 853 and UDP 53 on the wildcard address, so start it with `--listen 0.0.0.0 --allow-wildcard` (it then answers on every interface of the host: run it only for the lab and stop it afterwards). On a host with a firewall, allow inbound TCP 853 and UDP 53 for the lab only. This variant was checked on macOS for the resolver alone (pinned DoT with the right key answers, a wrong key is refused before any DNS byte); the capture on the VM side has not been run yet.
- The resolver machine has the repository and `uv sync --all-packages --python 3.12` (the tool needs `cryptography` and `dnslib`).
- Wireshark on the VM, with the capture started **before** the first query of each step (a connection that is already open is not captured from its handshake).

1. **Start the lab resolver** (Administrator PowerShell on the resolver machine, repository root). The zone file has one record per line, `name address`; only names under `.test`, `.example` or `.invalid` are accepted. Write one name per step below so every step uses a fresh name:

   ```powershell
   @"
   one.lab.test 192.0.2.10
   two.lab.test 192.0.2.11
   three.lab.test 192.0.2.12
   four.lab.test 192.0.2.13
   five.lab.test 192.0.2.14
   six.lab.test 192.0.2.15
   "@ | Set-Content -Encoding ascii lab.zone
   $env:Path = "$(Join-Path (Resolve-Path .venv).Path 'Scripts');$env:Path"
   python apps/agent/devkit/dot_test_server.py --listen <ip> --zone-file lab.zone | Tee-Object -FilePath resolver.log
   ```

   Replace `<ip>` with the resolver's own address. The tool listens on TCP 853 and UDP 53 on that address, has no upstream resolver, and prints one line per start and per question (`Tee-Object` also saves them to `resolver.log` for the automated check of step 3; on a Linux or macOS host use `| tee resolver.log`):

   ```text
   PIN <64 hex characters>
   DOT listening <ip>:853
   UDP listening <ip>:53
   QUERY dot one.lab.test A
   ```

   Copy the 64 hex characters of the `PIN` line: it is the SHA-256 of the server certificate's public key (SubjectPublicKeyInfo), the value for `dot_pin_sha256`. The certificate is self-signed and is made again at every start, so **the pin changes whenever the tool restarts**; use `--cert-file` and `--key-file` (a PEM pair) to keep one key across the restart in step 4. Without them the lab makes its own certificate and key at every start. To make a pair yourself (a shell with OpenSSL, for example Git Bash; in Git Bash set `MSYS_NO_PATHCONV=1` first):

   ```sh
   openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout lab.key -out lab.crt -days 30 -subj "/CN=lab-resolver.test"
   openssl x509 -in lab.crt -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256
   ```

   The second command prints the pin of that certificate. This is also how a parent gets the pin of a real resolver, from the running server (use a shell with `</dev/null`, such as Git Bash, WSL or Linux):

   ```sh
   openssl s_client -connect <ip>:853 </dev/null | openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256
   ```

   The pin is the **lowercase hex** of SHA-256 over the DER SubjectPublicKeyInfo (take the 64 hex characters after `=`); it is not the base64 form of RFC 7469 that some tools print. Switches: `--no-dot` serves UDP only (a stopped TLS listener), `--no-udp` serves DoT only.

2. **Make the lab address the VM's upstream and set the mode.** On the VM, point the adapter at the lab resolver (the agent takes its upstream list from the adapter's resolvers, T-031). Then create the demo data once and stop it, edit its `config.toml`, and start the demo again with `-Resume` so the file is kept:

   ```powershell
   Set-DnsClientServerAddress -InterfaceAlias "<adapter name>" -ServerAddresses "<ip>"
   .\apps\agent\devkit\demo_run.ps1 -QuotaMinutes 30      # first run: creates the data folder; stop it with Ctrl+C
   notepad "$env:LOCALAPPDATA\OGK-demo\OGK\config.toml"   # add the three lines below, keep child_id
   .\apps\agent\devkit\demo_run.ps1 -QuotaMinutes 30 -Resume
   ```

   Strict example (`dot_server` must be one of the adapter's resolvers; one or two pins; `dot_server` and a pin are refused unless the mode is `strict`):

   ```toml
   dot_mode = "strict"
   dot_server = "<ip>"
   dot_pin_sha256 = ["<PIN from the server>"]
   ```

   For the `opportunistic` runs use only `dot_mode = "opportunistic"` (no `dot_server`, no pin). A bad value or a pin without `strict` makes the agent log `dot_config_invalid`; ordinary names then get `SERVFAIL`, while the NT6 names (OGK server, emergency domains) still resolve in clear text; it never silently falls back to clear text for an ordinary name. Query through the agent with `Resolve-DnsName <name> -Server 127.0.0.1 -DnsOnly` and look for the events with `Select-String dot_ "$env:LOCALAPPDATA\OGK-demo\OGK\logs\agent.log"`. After a change of `config.toml` or of the pin, stop the demo with Ctrl+C and start it again with `-Resume`.

3. **Strict capture.** `resolver.log` must hold this run only: if the resolver already answered questions, restart it, and unless it runs with the `--cert-file`/`--key-file` pair (see the note above) put the new `PIN` it prints into `config.toml`, because a restart without the pair makes a new key. Put `dot_mode = "strict"` and the right pin in `config.toml` and stop the demo (Ctrl+C). Create the capture folder (`New-Item -ItemType Directory -Force "$env:TEMP\ogk-labs" | Out-Null`) and start the Wireshark capture on the VM adapter **with no capture filter** and full frames: a filtered or cut capture cannot prove that nothing went to port 53. Only then start the demo again with `-Resume` (the agent may open its DoT connection at once, and that handshake must be in the capture) and run `Resolve-DnsName one.lab.test -Server 127.0.0.1 -Type A -DnsOnly`. Expected: the answer `192.0.2.10`; the resolver prints `QUERY dot one.lab.test A`; the capture shows TCP 853 and a TLS handshake and no readable question. Read it with these display filters:
   - Positive: `tls.handshake.type == 1 && tcp.dstport == 853` matches a ClientHello, and `tls.handshake.extension.type == 0` (the server_name extension, even an empty one) matches none of them: the agent sends no SNI.
   - Port 53 from the agent: `(udp.dstport == 53 || tcp.dstport == 53) && !icmp && !icmpv6 && (ip.src == <vm ip> || ipv6.src == <vm ipv6>)` is empty (an ICMP error only quotes another packet's ports) (use the VM's own addresses, IPv4 **and** IPv6; the queries from `Resolve-DnsName` to `127.0.0.1` are loopback and are not part of this).
   - No readable question: do not search for the string `one.lab.test`: a name is stored as length-prefixed labels (`3one3lab4test`), so the dotted string never appears in raw DNS bytes and "not found" would always be true. Use `dns.qry.name` and `frame contains "lab"` instead, and keep a **positive control**: the clear-text query for `three.lab.test` in step 4 must match `dns.qry.name == "three.lab.test"` and `frame contains "lab"`, which shows that these filters can see a clear question in your capture. In this step they match nothing (a stray `frame contains "lab"` hit inside an encrypted packet is a coincidence; check that `dns.qry.name` is empty).
   - In TLS 1.3 the server certificate is encrypted, so the capture does not show the certificate or the pin; the agent log (`dot_connected`, or `dot_pin_mismatch` on a wrong pin) is the evidence for the pin check.

4. **Stop only the TLS listener.** On the resolver machine stop the tool and start it again with `--no-dot` (UDP/53 keeps running; add `--cert-file`/`--key-file` earlier if the pin must stay the same). With `strict`, resolve `two.lab.test`: expected `SERVFAIL` (`DNS server failure`), and **no** UDP/53 or TCP/53 packet from the VM. Then set `dot_mode = "opportunistic"` (remove `dot_server` and the pin), restart the demo and resolve `three.lab.test`: expected the clear-text answer `192.0.2.12` (the resolver prints `QUERY udp three.lab.test A`) and **exactly one** `dot_fallback` line in the agent log. A second name inside the next 10 minutes goes straight to UDP without another `dot_fallback` or a new 853 attempt.

5. **A listed upstream with firewall hardening.** Follow the T-082 VM procedure below with the lab resolver included in the provisioned DoH list. This checks that the same address can be exempt on TCP 853 while its port 443 rules remain in force.

6. **Standard account.** Sign in as a Standard (non-administrator) account and try to edit or replace `C:\ProgramData\OGK\config.toml` (the installed path that the T-053 ACL protects, not the demo copy under `%LOCALAPPDATA%`): expected access denied, so a child cannot switch DoT off or swap the pin. If the file or the ACL is not there yet on this build, record that as the result instead of a pass.

**Automated check of step 3 (`lab_check.py l2dot`).** Save the step 3 capture (Wireshark: File → Save As) as `$env:TEMP\ogk-labs\l2dot.pcapng`. Stop the resolver with Ctrl+C so that `Tee-Object` closes `resolver.log`, and copy the file to the VM as `$env:TEMP\ogk-labs\resolver.log` (outside the repository) **before** step 4 starts the resolver again and overwrites it. Then run:

```powershell
uv run python apps/agent/devkit/lab_check.py l2dot --capture "$env:TEMP\ogk-labs\l2dot.pcapng" --resolver-ip <ip> --name one.lab.test --resolver-log "$env:TEMP\ogk-labs\resolver.log"
```

PASS needs one TCP connection to `<ip>:853` with a full handshake, a TLS ClientHello without a server_name (SNI) extension and encrypted application data both ways, no packet sent to port 53 over IPv4 or IPv6, no readable question for the name, no frame cut short or dropped, and the line `QUERY dot one.lab.test A` in the resolver log. A port-53 packet, a readable question, an SNI or a `QUERY udp` line for the name is FAIL, even when other evidence is missing. A capture that starts after the handshake, runs on the wrong adapter, cuts or drops frames, a connection closed before any data, or a log that is missing or lacks the `A` line, is `INCONCLUSIVE`, never a pass. The checker runs `tshark` with TCP and TLS reassembly forced on, so a ClientHello split over several segments is still read. Step 4 is still read by hand from the capture and the resolver's output.

Known limits to report honestly: a home router rarely speaks DoT, so on most family networks `opportunistic` ends in the fallback and real value needs a DoT-capable resolver; `opportunistic` does not stop an active man-in-the-middle; DoT protects only the agent to resolver hop (the resolver still sees every question); `strict` with a roaming laptop gives `SERVFAIL` for ordinary names on another network while the NT6 names (OGK server, emergency domains) still resolve through the clear-text fallback, counted as `dot_nt6_fallback`. Also report: `strict` has no negative cache, so with port 853 silently dropped (not refused) every ordinary query waits up to 0.8 s, serialised behind a lock, before `SERVFAIL`, at or above the Windows stub's retry of about 1 s (step 4 with `--no-dot` gives an instant RST and never shows this); queries share one connection, so a slow resolver or a page load of about 100 queries over a resolver with a WAN-sized RTT can exceed the 4.0 s queueing budget: a query that only waited then gets `SERVFAIL` (`dot_busy`) in both modes and is never sent in clear text (a burst costs availability, not privacy); pipelining (RFC 7766 §6.2.1.1) is the remedy and is out of scope.

Revert after the lab (on the agent VM, elevated):

```powershell
Set-DnsClientServerAddress -InterfaceAlias "<adapter name>" -ResetServerAddresses
.\.venv\Scripts\python.exe -I -m ogk_agent.service dns-restore
```

If you ran step 5, follow the T-082 revert steps, then stop the lab resolver. Never run this lab on the child's PC or on any family PC: it changes the machine's DNS settings and firewall rules.

### T-082 Strict DoT firewall exemption

Use the installed service on a disposable VM and the isolated resolver lab from T-064. Run the procedure once with IPv4 and once with IPv6. For each run, use two lab-owned addresses, A and B, with a live TLS listener on TCP 853 at each address. Set A as the VM adapter's upstream before starting the service. Use fresh `.test` names and start a capture before each set of probes. For the upgrade check, begin with T-052's per-endpoint hardening on a separate VM snapshot and confirm that re-applying below removes its old per-endpoint 853 rules.

1. Back up the installed configuration and provisioned DoH list. In `%ProgramData%\OGK\config.toml`, keep the base settings and set the following values. Use a global or private unicast literal for A, for example an RFC 1918 address or the Tailscale IPv6 ULA (`fd7a:115c:a1e0::/48`). Link-local addresses and the carrier-grade NAT range `100.64.0.0/10` (which includes the IPv4 addresses Tailscale hands out) are ineligible: the agent refuses them and keeps the full 853 block. If the lab network only offers `100.x` addresses, use its IPv6 address for A.

   ```toml
   dot_mode = "strict"
   dot_server = "<A>"
   dot_pin_sha256 = ["<SPKI SHA-256 hex for A>"]
   ```

   Optionally add A to the provisioned `doh_endpoints.csv` with a lab-only hostname to verify the 443 rules coexist with the exemption. Keep local configuration values out of the test report.

2. Before applying hardening, run the listed-program probes from step 4 as a Standard account. Confirm the TCP handshake reaches A for both tools and reaches B for the connectivity probe. A TCP handshake is the positive control. The DoT listener can reject plain DNS from nslookup or an HTTP request from curl after the handshake. Use a lab listener and a datagram capture to show that a UDP 853 probe can reach each address before measuring a block.

3. As Administrator, run the commands below from the checkout. Read back the rules with `Get-NetFirewallAddressFilter`. The global TCP filter should cover the previous non-loopback ranges with A removed. The UDP filter should still cover A and B. Each installed port-53 executable path should have a corresponding TCP 853 block with A as its single remote address. If A is listed for DoH, its TCP and UDP 443 rules should still be present.

   ```powershell
   .\.venv\Scripts\python.exe -I -m ogk_agent.service doh-apply
   Get-NetFirewallRule -PolicyStore ActiveStore -Enabled True -DisplayName 'OGK block DoT *853' |
     ForEach-Object {
       $_.DisplayName
       $_ | Get-NetFirewallAddressFilter | Select-Object -ExpandProperty RemoteAddress
     }
   .\.venv\Scripts\python.exe -I -m ogk_agent.service diagnose
   ```

   Expect `dot_exemption=ok`. As Administrator, restart the installed service to start a fresh TLS session. From the Standard account, query a fresh lab name with `Resolve-DnsName <name> -Server 127.0.0.1 -Type A -DnsOnly`. Require a successful answer, a TCP 853 TLS handshake to A, and the matching DoT query at the resolver. Confirm the capture has no upstream port 53 traffic for that query.

4. Still as a Standard account, test the system copies of nslookup and curl against A. Use brackets around an IPv6 literal in the curl URL. Require no SYN to A from either tool and a failed connection. Check that TCP 853 to B and UDP 853 to A and B are blocked too. Compare with the positive controls from step 2.

   ```powershell
   @('set vc', 'set port=853', '<fresh-name.lab.test>', 'exit') |
     & "$env:SystemRoot\System32\nslookup.exe" - <A>
   & "$env:SystemRoot\System32\curl.exe" --verbose --connect-timeout 3 'https://<A>:853/'
   Test-NetConnection <B> -Port 853
   ```

5. As Administrator, change `dot_mode` to `off`, remove `dot_server` and `dot_pin_sha256`, and re-run elevated `doh-apply`, then run `diagnose`. Expect `dot_exemption=not_strict` (a leftover exemption would show `dot_exemption=mismatch`) and confirm a fresh TCP probe to A is blocked. After changing `dot_mode` or `dot_server`, always re-run elevated `doh-apply`. A move to a network that reuses the same private address leaves the old exemption in place until re-apply. Unlisted executables can reach A while the exemption is active.

6. Revert on the VM as Administrator. Run `doh-restore`, restore the configuration and DoH list backups, and re-apply only if the VM originally had OGK hardening. Restart the service with its original settings, restore the adapter DNS configuration, and stop the lab resolver. Keep address-filter output on the VM.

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

From the repository root on Windows, run the coordinator tests with the fake presenter.

```powershell
uv run pytest apps/agent/tests/modules/test_lock_coordinator.py -q
```

The tests cover state transitions, acknowledgement and unlock races, and the enforcement gate. The coordinator runs in `lock_mode = "overlay"` (the default since T-119). T-101 owns relaunch and give-up in both modes.

Once the real tray window is available, use a Windows VM with a Standard child account. Check that the real window appears, terminate the tray and verify that it relaunches and restores the overlay, press Ctrl+Alt+Del while the overlay is up, and verify that approving more time clears the overlay within 5 seconds. These checks require the integrated build; see also the **T-119** checklist below.

### T-015 named pipe and tray stand-in

The scripted stand-in commands below describe the original development setup. With T-101, use the installed LocalSystem service and a stand-in frozen and installed at the pinned path for positive pipe checks. A script run under the development interpreter is now a wrong-image peer. Use the T-101 checklist for launch and recovery.

Use the VM's local console (not Remote Desktop: the pipe accepts only the console session, and `OGK_DEV_ANY_SESSION` applies only to `--dev-tray`) and a Windows Standard account for the child. Run the commands from the repository folder after `uv sync --all-packages --python 3.12`; the child account needs read access to it.

1. Run the automated tests. The second file uses real pipes with random names and needs no administrator rights.

   ```powershell
   uv run pytest apps/agent/tests/platform/test_windows_pipe_logic.py -q
   uv run pytest apps/agent/tests/platform/test_windows_pipe_real.py -q
   ```

2. In an **elevated** PowerShell in the child's console session, prepare a separate data folder with a three-minute quota and one blocked program (setting `lock_mode = "windows"` explicitly so step 3 exercises `LockNow`), then start the agent **without** `--dev-tray`.

   ```powershell
   $env:ProgramData = Join-Path $env:LOCALAPPDATA "OGK-t015"
   $data = Join-Path $env:ProgramData "OGK"
   $ping = Join-Path $env:SystemRoot "System32\ping.exe"
   Copy-Item $ping (Join-Path $env:PUBLIC "game.exe") -Force
   $hash = (Get-FileHash $ping -Algorithm SHA256).Hash.ToLower()
   .\.venv\Scripts\python.exe apps\agent\devkit\sign_policy.py --now --version 1 --quota-weekday 3 --quota-weekend 3 --block-app "ping.exe:$hash" --force --out "$data"
   $child = (Get-Content -Raw (Join-Path $data "policy.json") | ConvertFrom-Json).body.child_id
   "child_id = `"$child`"", 'lock_mode = "windows"' | Set-Content -Encoding ascii (Join-Path $data "config.toml")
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

8. Overlay mode (default): change the existing `lock_mode = "windows"` line in `config.toml` to `lock_mode = "overlay"` (do not add a second `lock_mode` line), sign the policy again with `--version 2`, and restart both. Expect `received=lock_screen` instead of `received=lock`; the stand-in only acknowledges, so nothing is drawn or locked. Use the T-101 checklist to verify replacement after loss of the tray.

9. Clean shutdown: with the stand-in connected, press Ctrl+C in the agent window. It must exit within a few seconds with no `python.exe` of the agent left, and the stand-in prints `disconnected`. Repeat steps 3 and 9 with the installed service (T-013 scripts) so that the pipe is created by SYSTEM; first set `lock_mode = "windows"` in `C:\ProgramData\OGK\config.toml` (runbook section 6.2), otherwise step 3 receives `lock_screen` instead of `lock`. Finish with `.\.venv\Scripts\python.exe -m ogk_agent.service dns-restore` (same `$env:ProgramData`) and remove the test folder and `game.exe`.

Paste back: the test results, the stand-in output and the codes found in `agent.log`. Do not paste account names or session numbers.

### T-101 Tray launch and recovery

Use the Windows 10 VM's basic console with the installed LocalSystem service and live tray. RDP and enhanced sessions exercise a different desktop. For launcher and pipe debugging before the live tray is ready, freeze the repository's tray stand-in as an `asInvoker` executable and install it at the pinned path in a disposable VM. Use the admin account to prepare fixtures while the service and tray are stopped. Confirm that the build is installed in 64-bit Program Files with protected permissions and that its frozen manifest requests `asInvoker`.

| Behaviour | How | Observable pass condition |
|---|---|---|
| Logon starts the tray | Log on as the Standard child. | Icon visible in the notification area within 10 seconds of the desktop appearing. |
| Kill and relaunch in both lock modes | In each mode, end `ogk-tray.exe` with Task Manager as the Standard child. | New tray process and usable icon within 10 seconds. Record the time from kill to usable icon separately from logon. |
| Missing image | As admin, stop service and tray, move the exe aside, start the service, then log on as the child. Use a snapshot before `doh-apply` or run `doh-restore` first. | No tray. Parent sees `SUSPENDED_NO_UI` with `tray_unavailable`. Record each probe separately. The blocked app starts and stays running, a policy-denied DNS name is allowed, and a due lock leaves the desktop unlocked. |
| Recovery after restoring the image | Restore the exe at the same path. | Tray starts on the 30-second recovery cadence, the gate opens and enforcement resumes. |
| Split-token administrator | Log on as an administrator and inspect the tray in Process Explorer. | Tray runs at medium integrity with elevation disabled. |
| Split-token administrator with a full token | Log on as a split-token administrator. If `WTSQueryUserToken` returns the full token, check the launch result and enforcement state. | The service refuses the launch with `token_elevated` or `token_integrity` and suspends enforcement under NT1. This is the safe result. |
| Non-ASCII profile | Log on as the child using a profile name with accented characters. | Tray starts and connects. |
| Lookalike peer | Use a renamed tray stand-in outside the install directory in the same console session. Use `devkit/pipe_squat.py` separately to check that another server cannot claim the name while the service listens. | Lookalike client is dropped on connect, the gate stays closed while the real tray is absent, and the real tray can connect. |
| Hung tray | Suspend the tray in Process Explorer before its `Hello`. | It sends no `Hello`. The supervisor terminates and replaces it on schedule. |
| Qt plugin environment | Set `QT_PLUGIN_PATH` to a marker plugin's directory in the child's user environment, then log on again. | Process Explorer's module list shows that the marker plugin is absent from the tray process. |
| Qt offscreen environment | Set `QT_QPA_PLATFORM=offscreen` in the child's `HKCU\Environment`, then log on again. | The tray icon is visible in the notification area. |
| Logon screen | Boot to the logon screen and wait 60 seconds. | Zero launch attempts and zero `TrayUnavailable` events. |
| Explorer restart (O1) | With a healthy pipe, end and restart `explorer.exe`. | Record whether the icon returns and the state of the gate. The gate currently stays open while the icon is absent if the pipe stays healthy. |
| Parent session (O2) | Log on as the parent on the basic console. | Record that the tray starts and enforcement applies to the parent until T-084 maps accounts to profiles. |

Record only timings, event codes and pass conditions. Stop the service before upgrading the tray bundle.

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

### T-098 changes reply (`QueryView("changes")`)

Run these steps at the VM's local console from the repository root. The service accepts a pipe client only when its program is the installed `C:\Program Files\OGK\ogk-tray\ogk-tray.exe` (T-101), so `python.exe tray_stub.py` is refused. Install a build whose tray has the "Changes" tab (T-077) and use that tab for steps 3 to 6: opening it sends the query. Where a step below names a `received=changes` line, look for the same rows in the tab.

1. Run the unit and wiring tests.

   ```powershell
   .\.venv\Scripts\python.exe -m pytest packages/ogk_core/tests apps/agent/tests/modules apps/agent/tests/ipc apps/agent/tests/store apps/agent/tests/devkit/test_tray_stub.py -q
   ```

2. Follow T-015 step 2 to start the agent in elevated PowerShell without `--dev-tray`, with a signed policy active. Use `OGK-t098` in the test data folder name. Change the policy once more (for example the weekday quota) and let the agent apply it, so the log holds at least two entries.

3. In the child's console session, open the tray's "Changes" tab. Expect the newest change first. The service answers each view at most once per 5 seconds, so reopening the tab faster than that may show the previous rows.

4. Lock test. In elevated PowerShell, hold the log open without sharing and open the tab again.

   ```powershell
   $f = [System.IO.File]::Open("$data\rule_changes.jsonl", 'Open', 'Read', 'None')
   ```

   Expect no new rows while the file is held (the service sends nothing instead of an empty list), the remaining time in the tray to keep updating, and the agent log to show `pipe_changes_unavailable`. Release it with `$f.Close()` and expect the next ask to be answered again.

5. Missing-log test. Stop the agent, delete `$data\rule_changes.jsonl`, start the agent with the previously applied policy cached and ask again. Expect NO answer while a policy is active (the first commit failed or the file was lost), and an answer with `items=0` only on a fresh data folder before any policy was applied.

6. Console switch. Sign in a second account at the console while the tray of the first runs. Expect the first tray to be disconnected and the second to be answered with the same machine-wide log (one child account per PC is the known limit until T-084; record this as expected, not as a failure).

Paste back the test results, the number of rows shown, and whether steps 4 to 6 behaved as described. Omit account names, session numbers and program names.

### T-103 `app_stop` events (usage rows)

The agent writes one `app_stop` row per program every 5 minutes of use; `ts` is the start of the hour (see 03 §5.9). The interval cannot be changed, so these steps check the unit and wiring tests and then look at the rows after a graceful stop. Use a fresh test data folder.

1. Run the unit, agent and wiring tests.

   ```powershell
   .\.venv\Scripts\python.exe -m pytest packages/ogk_core/tests/test_usage_buckets.py apps/agent/tests/modules/test_screen_time_usage_events.py apps/agent/tests/modules/test_event_recorder.py apps/agent/tests/store apps/agent/tests/service/test_connected_wiring.py -q
   ```

2. Use the connected-agent setup under **T-014 / T-045 / T-053 connected agent** (the clock must have met the server once, so wait for the first heartbeat). In the child's session start a windowed program with `Start-Process "$env:SystemRoot\System32\notepad.exe"`, click into it and keep it in the foreground, moving the mouse, for about two minutes (a console program such as `ping.exe` does not work: the foreground window then belongs to the console host or the terminal, so that name would be counted instead). Then stop the agent cleanly with Ctrl+C (a graceful stop writes the open bucket).

3. Read the queued rows without a program name in your notes.

   ```powershell
   $db = "$data\outbox.sqlite3"
   & .\.venv\Scripts\python.exe -c "import sqlite3,json,sys; rows=[json.loads(b) for (b,) in sqlite3.connect(sys.argv[1]).execute('select body from outbox')]; mine=[r['duration_sec'] for r in rows if r['type']=='app_stop' and r['subject']=='notepad.exe']; print(len(mine), sum(mine))" $db
   ```

   The command prints two numbers: how many `notepad.exe` rows there are and their total seconds (it never prints another program name). Expect one row whose seconds are about the time you used the program. A 5-minute flush inside those two minutes splits it: then there are two rows, or one shorter row if the first was already uploaded; repeat the step (the row's `ts` is the start of the hour, in UTC).

4. Start the agent again, use the program for a minute, then run the purge command from the dashboard or the dev server. Expect no `app_stop` row for that minute in the outbox afterwards.

Paste back the test results, the number of `app_stop` rows and their seconds, and the purge result. Omit account names, session numbers and program names.

### T-103 stage 2 domain_query events

The agent writes one `domain_query` row per registrable domain (eTLD+1) per hourly bucket, counting distinct trusted-time minutes with at least one eligible allowed query (`A`, `AAAA` or `CNAME` of class `IN`, counted even if the answer is `NXDOMAIN` or `SERVFAIL`) × 60 (see 03 §5.8 and §5.9). A PC without a valid public-suffix snapshot silently records no site usage. Use a fresh test data folder and reserved test names (`*.example`, `*.test`, `*.invalid`) only.

1. Run the Stage 2 core and agent tests (both `test_registrable.py` and `test_query_tally.py` plus the agent tests).

   ```powershell
   .\.venv\Scripts\python.exe -m pytest packages/ogk_core/tests/test_registrable.py packages/ogk_core/tests/test_query_tally.py -q
   .\.venv\Scripts\python.exe -m pytest apps/agent/tests -k "domain_query or query_tally or reporting_gate" -q
   ```

2. Prepare the connected-agent data folder under **T-014 / T-045 / T-053 connected agent**. Before starting the agent, copy `data\public_suffix_snapshot.dat` to `$data\public_suffix_snapshot.dat` and append a single rule line `example` to that copy (the shipped snapshot has no rule for the reserved `example` TLD, and the agent loads `$data\public_suffix_snapshot.dat` before falling back to the checkout; never edit the tracked `data\public_suffix_snapshot.dat`):

   ```powershell
   Copy-Item "data\public_suffix_snapshot.dat" "$data\public_suffix_snapshot.dat"
   Add-Content -Path "$data\public_suffix_snapshot.dat" -Value "example"
   ```

   Start the dev server, agent, and tray stand-in (`tray_stub.py`). Wait for the first heartbeat (so the clock has met the server), an active policy, and fresh user input (move the mouse or press a key), then **stop the dev server** so it does not drain `outbox.sqlite3` before you inspect it. Keep the positive lookups inside one hourly bucket: resolve `www.news.example` through the agent's local DNS endpoint several minutes apart (for example two or three lookups separated by at least one full minute; allowed `A`/`AAAA`/`CNAME` lookups count even if upstream returns `NXDOMAIN` or `SERVFAIL`, or when answered by an isolated lab resolver), then wait until the last queried minute turns over before stopping (the unfinished minute at a flush is dropped):

   ```powershell
   nslookup www.news.example. 127.0.0.1
   ```

   Stop the agent gracefully with Ctrl+C so the open bucket is flushed to the outbox.

3. Read the queued `domain_query` rows for the reserved test subject `news.example` from `$data\outbox.sqlite3`:

   ```powershell
   $db = "$data\outbox.sqlite3"
   & .\.venv\Scripts\python.exe -c "import sqlite3,json,sys; rows=[json.loads(b) for (b,) in sqlite3.connect(sys.argv[1]).execute('select body from outbox')]; print([(r['type'], r['subject'], r['duration_sec']) for r in rows if r['type']=='domain_query' and r['subject']=='news.example'])" $db
   ```

   Expect one `domain_query` row for `news.example` whose `duration_sec` is a positive multiple of 60 (matching the completed minutes you queried) and whose `subject` has no host label (`news.example`, not `www.news.example`).

4. For the lock-screen check, restart the dev server and run the connected agent from the VM's **local console** with the dev tray stand-in flag (`debug --dev-tray`, without the external `tray_stub.py`): plain `debug` with `tray_stub.py` receives no Windows lock notification, whereas `--dev-tray` publishes lock and unlock events to `ReportingGate`.

   ```powershell
   $env:ProgramData = Join-Path $env:LOCALAPPDATA "OGK-connected-test"
   .\.venv\Scripts\python.exe -m ogk_agent.service debug --dev-tray
   ```

   Wait for the first heartbeat, active policy, and fresh user input, then stop the dev server so the queue is preserved. Schedule a delayed lookup for `www.news.example`, lock the screen (`Win+L`) before it runs, wait for the lookup to execute and the minute to pass, then unlock and stop the agent gracefully with Ctrl+C:

   ```powershell
   Start-Sleep -Seconds 15; nslookup www.news.example. 127.0.0.1
   ```

   Read `$data\outbox.sqlite3` again with the command from step 3. Expect no new `domain_query` row or minute for `news.example` recorded while the screen was locked (the reporting gate is closed when the session is locked).

Paste back the test results, the `domain_query` row count, reserved `subject` and `duration_sec` for `news.example` before and after the lock check. Omit account names and session numbers.

### T-116 setup wizard

The wizard is Pascal Script and only runs on Windows, so these rows are checked by hand. Build with `uv run --no-sync python apps\agent\installer\build.py`, then start `dist\OGK-Setup.exe /LOG=C:\ogk-setup.log` as the parent. Accounts: `kid` (standard), the parent (administrator), and one disabled account made with `net user t116off * /add` and `net user t116off /active:no`. Take a screenshot of every page.

| # | Do | Expect |
|---|---|---|
| W0 | Start setup, look at the first window, then run the wizard once in each language | It asks for the language; after that every page, button and refusal is in that language only |
| W1 | Open the agreement page | Headings and bullets, Vietnamese letters correct, no raw RTF codes; nothing preselected; "Next" is off |
| W2 | Scroll the box to the end | After the agreement comes the full notice in the same language; no Markdown signs; no button under the box |
| W3 | Go on to the account page | A "please wait" page, then a list with names only; the parent is grey; the "?" button explains why; `t116off` and Guest are not listed |
| W4 | "Create account…", add a standard account, "Refresh list" | A Windows account page opens; the new account appears; the earlier choice is kept |
| W5 | Choose "Another account" (the box for the name appears, and goes away for any other row) and type `t116off`, then `Guest` | Refused before anything is copied |
| W6 | Folder page with `C:\ogk-real\connection` present | The box is filled in and the server address is shown |
| W7 | Type a folder without `config.toml` | Refused on this page |
| W8 | Empty the box and click "Next" | A question; "No" is the default and goes back |
| W9 | Summary page | Program folder, data folder, account and server address |
| W10 | Press "Cancel" here | `sc.exe query OGKService` finds nothing; DNS is unchanged |
| W11 | Install and pair, then run setup again: "Update", "Pair again", "Add a child" | `kid` can be picked in the first two and is grey in the third; the summary shows "Unchanged" for "Update" |
| W12 | `Select-String` the log for the account names | Record what is found; the list step must not write them |
| W13 | `icacls C:\ogk-real\connection /grant "Users:(OI)(CI)M"`, start setup on a fresh PC | The folder is not suggested; undo with `/remove Users` |
| W14 | Install on a slow PC (each PowerShell call takes 4 s or more), then `Get-Service OGKService` and `Get-Content C:\ProgramData\OGK\logs\agent.log -Tail 20` | `Running` within 25 s; `dns_upstreams` appears in the log later, once the background read has finished (about 40 s) |
| W15 | In a VMware guest with NAT networking, after `dns_upstreams` is in the log: `nslookup wikipedia.org. 127.0.0.1` | At least one address, not only the name. The VMware DNS proxy misplaces the EDNS record; the agent asks it again without EDNS |
| W16 | Display scale 150% or 200%, run setup on a PC that has OGK, then look at the first page and the account page | Every radio button is a full circle; nothing is cut off on the left |
| W17 | On a connected PC where OGK has already pointed the adapters at itself: `Restart-Service OGKService; Start-Sleep 5; nslookup wikipedia.org. 127.0.0.1`, then `Get-Content C:\ProgramData\OGK\logs\agent.log -Tail 20`. Repeat with a restart of the PC | An address at once; `dns_quick_upstreams` is in the log before `dns_upstreams`. After a cold boot it may take a few seconds more, until the network has an address |
| W18 | With `kid` at the console and `dns_upstreams` in the log: disconnect the network for 2 minutes, connect it to the same network again, then `nslookup wikipedia.org. 127.0.0.1` every few seconds. Repeat by suspending and resuming the VM | An address within about 10 s of Windows having an IP address; `dns_quick_upstreams` appears again in the log if the guard had lost its resolvers |

Afterwards: `net user t116off /delete`, and delete the account made in W4.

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

The local rule-change log lives at `%LOCALAPPDATA%\OGK-demo\OGK\rule_changes\<child_id>.jsonl` during a demo run (`demo_run.ps1` sets `$env:ProgramData = "$env:LOCALAPPDATA\OGK-demo"`), and at `%ProgramData%\OGK\rule_changes\<child_id>.jsonl` for the installed Windows service. The saved policy sits beside it at `policies\<child_id>.json`; the `policy.json` that the signer writes into the data folder is moved there when the agent starts.

1. In an elevated PowerShell window from the repository root, start the demo (pass `-AnySession` when running over Remote Desktop) with a 30-minute quota so it does not lock while you inspect the log:

   ```powershell
   .\apps\agent\devkit\demo_run.ps1 -AnySession -QuotaMinutes 30
   ```

2. In a second PowerShell window from the repository root, inspect the child's log. Line 1 is the header (`{"v":1,"processed_version":1,"snapshot":{...}}`); line 2 is the initial `policy.first_applied` item for version 1:

   ```powershell
   $data = Join-Path $env:LOCALAPPDATA "OGK-demo\OGK"
   $log = (Get-ChildItem (Join-Path $data "rule_changes") -Filter *.jsonl | Select-Object -First 1).FullName
   Get-Content -LiteralPath $log
   ```

3. Stop the demo in window 1 with Ctrl+C. Sign a second policy (`--version 2`; the version must be strictly greater than `processed_version`, and `--force` replaces `keys.json` because `demo_run.ps1` used an ephemeral development key) into the same `$data` folder (at the next start the agent moves it over `policies\<child_id>.json`, because it is signed and newer) with another weekday quota (`--quota-weekday 45`, keeping `--quota-weekend 30`), a new blocked domain (`--block-domain blocked-2.example`), and the same `ping.exe` block rule so only the quota and domains change:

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

6. Once an installation provisions the folder (the installer is not delivered yet, so this step is still open), check its permissions with `icacls` and confirm that write access belongs to `NT AUTHORITY\SYSTEM` and `BUILTIN\Administrators` while a Standard user account cannot modify or replace `rule_changes\<child_id>.jsonl`:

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

### T-119 Default OGK lock screen and service-stall watchdog

**Environment:** Windows 11, installed build (`OGK-Setup.exe`), Standard child account on the local console. None of these checks have been run on Windows yet. The lock covers every window of the child's session, so **start the command that unlocks before each lock** (runbook section 6), or unlock from a second device. Record the actual observations in the table below before marking the PR ready.

1. **New pairing, quota ends.**
   - **Steps:** Pair a PC that has not been paired before (confirm `Select-String 'lock_mode' C:\ProgramData\OGK\config.toml` shows `lock_mode = "overlay"`). Sign in as the Standard child account, set a short quota (or let the quota run out, with a second monitor attached if available), and wait through the 60 s grace period.
   - **Expected:** The OGK full-screen lock covers every monitor and shows the lock reason, who set the rule, "Ask for more time", emergency numbers (`111`, `113`, `114`, `115`), and the help sites.

2. **Ask for more time, parent approves.**
   - **Steps:** While the OGK lock screen from check 1 is visible, click "Ask for more time" and submit a request. Approve it from a second device (the parent's dashboard on a phone or another computer), because the lock covers the console on this PC.
   - **Expected:** The OGK lock screen closes by itself without typing a Windows password.

3. **Service suspended during a lock (watchdog release and recovery).**
   - **Steps:** In an elevated PowerShell with the runbook's `ogk` function loaded, paste both blocks. Windows has no suspend command, so the first block borrows two undocumented system calls; use it only on the test PC. The script locks, suspends the service for 30 s, resumes it, and opens the schedule again.

     ```powershell
     $api = '[DllImport("ntdll.dll")] public static extern int NtSuspendProcess(IntPtr h);' +
            '[DllImport("ntdll.dll")] public static extern int NtResumeProcess(IntPtr h);'
     Add-Type -Namespace Ogk -Name Nt -MemberDefinition $api
     ```

     ```powershell
     & {
       $ErrorActionPreference = 'Stop'
       [Diagnostics.Process]::EnterDebugMode()
       $id = (Get-CimInstance Win32_Service -Filter "Name='OGKService'").ProcessId
       if (-not $id) { throw 'OGKService is not running' }
       $h = (Get-Process -Id $id).Handle
       ogk console quota An 300 300 close-now
       try {
         Start-Sleep 25
         try { "suspend: $([Ogk.Nt]::NtSuspendProcess($h))"; Get-Date; Start-Sleep 30 }
         finally { "resume: $([Ogk.Nt]::NtResumeProcess($h))"; Get-Date }
         Start-Sleep 40
       } finally { ogk console quota An 300 300 }
     }
     ```
   - **Expected:** Both codes are 0. The lock closes 9 to 15 s after the suspend (the count starts at the last status, which can be up to 6 s old). After the resume, a new tray starts and the lock returns without any parent action, then closes when the schedule opens.

4. **Service stopped during a lock.**
   - **Steps:** Paste as one line in the elevated PowerShell:

     ```powershell
     ogk console quota An 300 300 close-now; Start-Sleep 25; Stop-Service OGKService; Get-Date; Start-Sleep 15; Start-Service OGKService; Start-Sleep 30; ogk console quota An 300 300
     ```
   - **Expected:** The lock closes at once when the service stops. It returns after the service starts and closes when the schedule opens.

5. **Sleep and wake during a lock.**
   - **Steps:** Trigger a lock, press Ctrl+Alt+Del and choose Power > Sleep. Wait one minute, then wake the PC. If Windows asks for sign-in, sign in.
   - **Expected:** The lock is still visible, or returns within seconds.

6. **Manual backup (`windows` mode) and return to `overlay`.**
   - **Steps:** As Administrator, run the PowerShell block from `docs/specs/T-119.md` §3.3 (also in `docs/guides/WINDOWS_RUNBOOK.md` §6.2) with `$line = 'lock_mode = "windows"'`, verify `Select-String 'lock_mode' C:\ProgramData\OGK\config.toml` prints a single line with `"windows"`, and restart `OGKService`. Start a timed unlock, then trigger a lock. Then run the installer again, choose to update OGK, and check that the line still says `"windows"`. Afterwards, run the same block with `$line = 'lock_mode = "overlay"'` and trigger a lock again.
   - **Expected:** In `windows` mode, the Windows lock screen appears. The update keeps the choice. After returning to `overlay`, the OGK full-screen lock appears again.

7. **Escape keys and monitor hot-plug during the lock.**
   - **Steps:** While the OGK lock screen is visible, test `Ctrl+Alt+Del`, then test `Alt+Tab`, the Windows key, `Win+Ctrl+D`, and connecting an external monitor (if available).
   - **Expected:** `Ctrl+Alt+Del` always works. Record the exact observed behaviour for `Alt+Tab`, the Windows key, `Win+Ctrl+D`, and connecting a monitor.

**Results (Windows 11, installed build, Standard account):**

- Windows build (`winver`): `________________` · Commit (`git log --oneline -1`): `________________` · Date / Tester: `________________`

| # | Check | Observed result | Pass / Fail |
|---|---|---|---|
| 1 | New pairing, quota ends (all monitors, reason, 111/113/114/115, help sites) | | |
| 2 | Ask for more time, parent approves (lock closes) | | |
| 3 | Suspend `ogk-service.exe` 30 s (closes in 9 to 15 s), resume (lock returns) | | |
| 4 | Stop `OGKService` during lock (closes at once) | | |
| 5 | Sleep and wake during lock (stays or returns within seconds) | | |
| 6 | Switch to `windows` backup, then return to `overlay` | | |
| 7 | `Ctrl+Alt+Del` works; record `Alt+Tab`, Win key, `Win+Ctrl+D`, hot-plug monitor | | |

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
