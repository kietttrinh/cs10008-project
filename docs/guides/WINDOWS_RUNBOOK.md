# Windows runbook: from an empty PC to the full demo, on one machine

This is the step-by-step path for the demo: prepare the PC, start the **real** server, build the installer, pair the PC with a code, show every required feature, and put the PC back as it was. Every step says what to do, what you must see, what happens inside, and what to do when it fails.

| You want | Read |
|---|---|
| The demo, in order, with explanations | this file |
| Every acceptance row with an empty "Measured" column | [`WINDOWS_DEMO.md`](WINDOWS_DEMO.md) (rows V, A, U) |
| Packet captures with answer sheets | [`WIRESHARK_LABS.md`](WIRESHARK_LABS.md) (labs L1–L3, L8, L9) |
| Tests of one module on a development branch | [`WINDOWS_TESTING.md`](WINDOWS_TESTING.md) |

> **What was verified, and where.** The server steps, the parent's commands and the pairing exchange over TLS were run on a development machine that is not Windows, with the Windows parts replaced by fakes. **Nothing in this file was run on Windows yet.** Write what you really see into section 11; do not copy the expected values.

> **Own machines only.** Use the team's own test PC. Real children and other people's PCs are out of bounds. Machine names, addresses and passwords never go into this file.

## 1. The picture

```
 One Windows 10/11 PC
 ├─ "OGK demo server"  scheduled task   https://127.0.0.1:8443    the real FastAPI server + SQLite
 ├─ OGKService         Windows service  runs as SYSTEM            counts time, filters DNS on 127.0.0.1:53, ends blocked apps
 ├─ session [parent]   Administrator    plays the parent          real_server.py console
 └─ session [kid]      Standard user    plays the child           OGK tray icon, browser, Notepad
```

Two accounts share one screen, so you change between them with **Sign out**. The server and the service keep running meanwhile. `[parent]` and `[kid]` in front of a step say where to do it.

**Why the parent side is a console.** The dashboard pages after the login still read sample data on `main`. `real_server.py console` logs in the way a browser does (login page, session cookie, CSRF token) and calls the same `/api/v1` routes, so the server checks, signs, records and pushes exactly as in production. When the pages use real data, do the same steps in the browser at `https://127.0.0.1:8443/login`.

### 1.1 What the build must contain

| Demo step | Needs on the branch you build |
|---|---|
| Pairing with a code (section 5) | T-109 |
| "Ask for more time" (section 6.3) | T-100 (the service side) **and** T-049 (the child's dialog, which sends minutes and a reason) |
| OGK's own lock screen instead of the Windows one (section 6.2) | T-080 and the T-060 packaging fix |
| "What my parents changed" (section 6.7) | T-098 and T-077 |
| Several children (section 7) | T-084 and T-109 |

`git log --oneline -30` shows what is in. Without a part, skip its step and write "not in this build" in section 11. An old build fails in ways that look like bugs.

## 2. Prepare the PC (once, 15 minutes)

`[parent]`, PowerShell **as Administrator**:

```powershell
Enable-ComputerRestore -Drive "C:\"
Checkpoint-Computer -Description "before-ogk" -RestorePointType MODIFY_SETTINGS
Get-DnsClientServerAddress | Out-File "$HOME\dns-before.txt"; Get-Content "$HOME\dns-before.txt"
net user kid * /add
winget install --id Git.Git; winget install --id astral-sh.uv; winget install --id JRSoftware.InnoSetup
```

**Expect:** the DNS list of today, and "The command completed successfully" after you typed a password for `kid`. Sign in as `kid` once so that Windows creates the profile, then sign out.

**Why.** OGK changes the DNS servers of every adapter. `dns-before.txt` is your proof at the end that the uninstaller put them back. The child's account must be a *Standard* account: an Administrator can remove any program, so the installer refuses one. A virtual machine with a snapshot is better than a restore point if you have one.

Then get the code. Use a **new** PowerShell window (as Administrator) so that `git` and `uv` are found:

```powershell
git clone <repository> C:\ogk; Set-Location C:\ogk
uv sync --all-packages --extra build --extra tray
uv run python tools/dev.py check
```

**Expect:** `RESULT: OK`. **If not:** fix this first. A demo on a failing build proves nothing.

## 3. Start the real server (5 minutes)

### 3.1 Prepare the work folder

```powershell
Set-Location C:\ogk
New-Item -ItemType Directory C:\ogk-real | Out-Null
icacls C:\ogk-real /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" /grant:r "*S-1-5-32-544:(OI)(CI)F"
uv run python apps/agent/devkit/real_server.py prepare --work C:\ogk-real
```

**Expect:** the database migrations scroll by, then `ready. Connection folder for the installer: C:\ogk-real\connection`.

**What it did.**

| Made | Why |
|---|---|
| `keys\` with four random 32-byte keys | one key per purpose: sign access tokens, sign policies, look up e-mail addresses, encrypt names. A leak of one does not open the others |
| `ca\` with a private certificate authority and a server certificate | TLS needs a certificate for `127.0.0.1`, which no public authority issues |
| `ogk.db` | the real SQLite schema, made by Alembic like on a server |
| a demo parent with the child **An**, and the first signed policy | something to pair with |
| `connection\` with `config.toml` and `ca.pem` | what the installer needs to know the server: its address, its CA and its *pin* (the SHA-256 of the server's public key). There is **no secret** in it |

`icacls` came first because the folder holds the keys and the parent's password: after it only SYSTEM and Administrators can read them. `kid` cannot.

### 3.2 Run it so that it survives "Sign out"

```powershell
$run = '/c ""C:\ogk\.venv\Scripts\python.exe" apps\agent\devkit\real_server.py run --work C:\ogk-real >> C:\ogk-real\server.log 2>&1"'
$action = New-ScheduledTaskAction -Execute "cmd.exe" -Argument $run -WorkingDirectory "C:\ogk"
$set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask "OGK demo server" -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) -Settings $set -User "SYSTEM" -RunLevel Highest | Out-Null
Start-ScheduledTask "OGK demo server"; Start-Sleep 8
curl.exe --ssl-no-revoke --cacert C:\ogk-real\ca\ca.pem https://127.0.0.1:8443/healthz
```

**Expect:** `{"status":"ok"}`.

**Why.** A program started in your window ends when you sign out; a task of SYSTEM does not. `--ssl-no-revoke` is needed because the `curl.exe` of Windows asks whether a certificate was revoked, and a private lab CA has no service that could answer. The option skips that one question; the certificate itself is still checked against `ca.pem`.

**If not:** `Get-Content C:\ogk-real\server.log -Tail 20`. `curl: (7)` means nothing listens (read the log); `curl: (60)` means the wrong `ca.pem` or a missing `--ssl-no-revoke`; "address already in use" means that another server holds port 8443.

### 3.3 One short command for the rest of the day

Type this in every new `[parent]` window:

```powershell
Set-Location C:\ogk
function ogk($action) { & C:\ogk\.venv\Scripts\python.exe apps\agent\devkit\real_server.py $action --work C:\ogk-real @args }
function agent { & "C:\Program Files\OGK\ogk-service\ogk-service.exe" @args }
ogk console report An
```

**Expect:** `logged in as …` and a report with `"used_sec": 0` and an empty list of devices. That is the parent's view before a PC is paired.

`ogk console` without more words opens a prompt that takes many commands with **one** login (`help` lists them). Use it when you send several commands quickly: the server allows ten logins per minute and answers `429` after that, which is its protection against password guessing.

## 4. Build the installer (10 minutes)

```powershell
uv run --no-sync python apps\agent\installer\build.py
Get-Item dist\OGK-Setup.exe, dist\ogk-service\ogk-service.exe, dist\ogk-tray\ogk-tray.exe | Select-Object Name, Length
```

**Expect:** three files. **Why:** PyInstaller packs the service and the tray with their own Python, so the child's PC needs none. Inno Setup wraps both into one wizard with a normal uninstaller.

**If not:** "ISCC.exe not found" → install Inno Setup 6.4 or newer, or pass `--iscc "<path>"`. No `ogk-tray.exe` → the installer still works, but with no tray OGK enforces nothing (NT1), so stop and read the build output.

Do the rows that need a PC **without** OGK now, because they cannot be repeated later: V02, V08, V09, V10, V11 and V27 of [`WINDOWS_DEMO.md`](WINDOWS_DEMO.md) §3.1. Each one shows that the wizard refuses *before* it changes anything.

## 5. Install and pair (10 minutes)

### 5.1 Get a code

`[parent]`: `ogk code An`

**Expect:** `Pairing code: XXXX-XXXX (child …, valid 10 minutes, single use)`.

### 5.2 Run the wizard

Run `dist\OGK-Setup.exe`. SmartScreen warns because the lab build is not signed: "More info", then "Run anyway".

1. **Consent.** Vietnamese, then English. Read it to the audience: this page is where the parent's consent is recorded, and it says that the rules pause while the tray icon is missing. Accept.
2. **Child's account:** `kid`.
3. **Folder:** `C:\ogk-real\connection`.
4. **Pairing code:** type a wrong one on purpose first, for example `AAAA-AAAA`. Go on to the end of the copy.
5. **Expect** the message that the code is not correct, and a field for a new one. Type the real code.
6. Finish page.

**What happened, in order.** The copied `ogk-service.exe` opened a TLS connection, checked the certificate against `ca.pem` **and** compared the server's public key with the pin, and only then sent the code. The server answered with a device id, a refresh token and its policy key. The tool stored them sealed with DPAPI, wrote `config.toml` **last**, and started the service.

**Why the order matters.** The code works once, so the request is never repeated blindly: if the answer is lost, the wizard says that the result is unknown and asks for a new code. The settings file comes last, so a power cut in between leaves a PC that is plainly "not finished", never half paired.

**Show that the certificate check is real** (optional, 2 minutes, good for the oral exam). Copy the connection folder, change one character of the pin in the copy, get a new code, run the wizard again, choose "Pair this PC again" and give the copy. **Expect:** "The server's certificate does not match. Nothing was sent." The code still works afterwards, which proves that it never left the PC. Give the right folder to finish.

### 5.3 Check the installation

| Command `[parent]` | Expect | It shows |
|---|---|---|
| `sc.exe query OGKService` | `RUNNING` | the service lives (V01) |
| `agent status` | `"policy_version": 1` within 60 s, no `last_policy_error` | the policy came over the network **and** its Ed25519 signature was good (V04) |
| `sc.exe qfailure OGKService` | restart after 5, 5 and 30 s | Windows restarts it after a crash (V06) |
| `icacls C:\ProgramData\OGK` | only SYSTEM and Administrators | the child cannot change rules or counters (V05) |
| `Get-DnsClientServerAddress` | `127.0.0.1` and `::1` | every lookup now passes the filter |
| `ogk console report An` | one device, `"online": true` | the parent sees the PC |

**If `policy_version` stays 0:** `Get-Content C:\ProgramData\OGK\logs\* -Tail 30`. A TLS or pin error means the connection folder does not belong to this server (you prepared it again after pairing): pair again.

From now on Windows hides **Switch user**, so use Sign out. The installer sets this so that a second open session cannot be used to avoid the rules. The uninstaller puts the old value back.

## 6. The demo

Sections 6.1 to 6.8 follow the demo script of `docs/en/06_TEST_PLAN.md` §6. Practise once with a stopwatch. `[kid]` steps need the OGK icon in the tray: **no icon, no enforcement**, by design.

### 6.1 D1: quota, warnings, grace (F1.1, F1.4)

1. `[parent]` `ogk console quota An 3 3`. **Expect** `"changed": true` and a new version.
2. Sign out, sign in as `kid`. Use the PC (move the mouse) and start a stopwatch.
3. **Expect** a warning when one minute is left, then 60 seconds of grace with a countdown, then the lock. Write down the time of the lock: 3:00 of use plus 60 s, within 5 s.

With a quota of 3 minutes only the last warning can appear; the 10 and 5 minute warnings need a quota above 10.

**Inside.** The server signs policy version *n*. The service learns about it (a push on the open WebSocket, or the 60 s heartbeat at the latest), fetches it, checks signature and version, and only then uses it. Time is counted with the *monotonic* clock, which nobody can set.

**Questions.** *Why grace?* The child can save the work. *Why does idle time not count?* The brief wants real use: locked screens and more than five minutes without input are left out (row A03).

### 6.2 The lock (F1.2)

The default lock is the lock of Windows itself. The child can sign in again and is locked again at once while no time is left. With T-080 in the build, OGK's own lock screen is available, which also shows the emergency numbers. Switch it on in `[parent]`:

```powershell
Add-Content C:\ProgramData\OGK\config.toml 'lock_mode = "overlay"'; Restart-Service OGKService
```

If the file already has a `lock_mode` line, change that line instead: the same key twice makes the file invalid, and the service will not start.

For the weekly schedule: `ogk console quota An 120 120 close-now` closes the current half hour and the next one. **Expect** the lock within 5 s of the policy arriving (A02). Open it again with `ogk console quota An 120 120`.

### 6.3 The child asks, the parent answers (NT3)

1. `[parent]` set `ogk console quota An 3 3` again; `[kid]` use the time up.
2. `[kid]` tray icon → "Ask for more time", choose the minutes and a reason, send.
3. `[parent]` `ogk console requests An`: the request with its id. Then `ogk console decide An <request-id> approved`.
4. `[kid]` **Expect** the extra minutes and a message with the answer.

Changing sessions costs time here. To show the **delay** itself, use the command of 6.4, which prints it. With a second device (a phone or laptop on the same network) the parent's side can stay visible; the server then has to listen on the PC's address instead of loopback, which `real_server.py` does not do.

**Inside.** The decision travels as a signed command of its own kind. The PC checks the signature, that the command is for this PC and this child, that it is not older than its time limit, and that its id was never used before: recording a command and sending it again gives no second bonus.

### 6.4 Urgent commands under 5 seconds (F4.2)

`[parent]` in one console, while `kid` is signed in:

```
ogk console
parent> send PC An add_minutes 15
parent> send PC An lock
parent> send PC An unlock
```

**Expect** `done after 0.… s` each time. The figure is measured from the click to the PC's receipt, over the real path: HTTPS to the server, WebSocket to the PC, HTTPS receipt.

`rejected gate_closed` is a correct answer: the PC refuses because no tray is running, so `kid` must be signed in. On one PC that means you cannot type the command and watch the child's screen at the same time. Let a one-time task send it two minutes later (a program started in your window would end when you sign out):

```powershell
$do = '/c ""C:\ogk\.venv\Scripts\python.exe" apps\agent\devkit\real_server.py console --work C:\ogk-real send PC An lock > C:\ogk-real\send.log 2>&1"'
$a = New-ScheduledTaskAction -Execute "cmd.exe" -Argument $do -WorkingDirectory "C:\ogk"
Register-ScheduledTask "OGK later" -Action $a -Trigger (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(2)) -User "SYSTEM" -Force | Out-Null
```

Sign in as `kid` and wait for the lock. Later read the delay with `Get-Content C:\ogk-real\send.log`.

**Why not wait for the heartbeat?** It comes every 60 s, so the average delay would be 30 s. The WebSocket is a TCP connection that the PC opened itself and keeps open, so the server can push at once, also through NAT.

### 6.5 D1 and D2: turning the clock back, renaming a program

**Clock (F1.5).** `[parent]` `Set-Date (Get-Date).AddHours(-3)`, then `agent status`. **Expect** the same `remaining_sec` as before and `clock_tamper` in the flags of `ogk console report An`. **Undo it now:** `Set-Date (Get-Date).AddHours(3); w32tm /resync`. A wrong clock makes certificates look invalid later.

**Renamed program (F2.1, F2.2).** `[parent]`:

```powershell
$hash = (Get-FileHash C:\Windows\System32\notepad.exe -Algorithm SHA256).Hash
ogk console app An notepad.exe $hash games block
```

`[kid]`: `Copy-Item C:\Windows\System32\notepad.exe $HOME\game.exe; & $HOME\game.exe`. **Expect:** it closes within a second and a window says which program, why, and who set the rule (NT4). If Windows 11 opens the Store version of Notepad, use `charmap.exe` for the hash and the copy.

**Inside.** Windows tells the service about each new process. The service computes the SHA-256 of the file. A new name does not change the content, so the hash is the same. *Limit to say aloud:* one changed byte gives another hash, so a different build of a game needs its own rule or a rule by name.

### 6.6 D3: web filter (F2.3, F2.5, F2.6)

1. `[parent]` `ogk console domain An blocked-1.example games block`
2. `[kid]`

   ```powershell
   Resolve-DnsName sub.blocked-1.example -Type A    # 0.0.0.0: a subdomain is covered too
   Resolve-DnsName wikipedia.org -Type A            # a real address
   nslookup www.google.com 127.0.0.1                # forcesafesearch.google.com
   ```
3. Open a Google search in the browser: SafeSearch is on.
4. Block rate: `uv run python apps/agent/devkit/dns_suite.py --server 127.0.0.1` with the policy of [`WINDOWS_DEMO.md`](WINDOWS_DEMO.md) §3.3 (row A07).
5. DoH: `[parent]` `agent doh-apply`, then in Firefox with DoH on, `blocked-1.example` still fails. **Undo:** `agent doh-restore`. These firewall rules also work with no tray, so do not leave them on.

**Inside.** The PC's DNS server is OGK itself on `127.0.0.1:53`. A blocked name gets `0.0.0.0` with a TTL of 60 s, so an unblocked site works again within a minute. Other names go to the resolver that was set before.

**Say the limits:** a DNS filter sees names, not pages. It cannot block one video of a site, and a VPN or a DoH server that is not on the list goes around it.

### 6.7 D4: transparency (NT2, NT5, F6)

1. `[kid]` tray → "What I used today" and "What my parents changed": the child sees the rules you set above, with the time and who set them. Switch the tray language to English and back.
2. `[parent]` `ogk console report An` and `ogk console audit An`: the same facts from the parent's side. Point at what is **not** there: no page address, no window title, no text.
3. "Delete all my child's data": `ogk console clear-data An`. **Expect:** the report is empty; the PC gets a signed `purge` and clears its own store too. Do this **last**.

### 6.8 D5: the network (see section 8)

Unplug the network cable for a few minutes while `kid` works, then plug it in. **Expect:** the rules stay in force, and afterwards the report has the time of the offline minutes **once**.

On one PC the server is reached over loopback, so an unplugged cable does not cut it. Cut it like this instead: `[parent]` `Stop-ScheduledTask "OGK demo server"`, wait, `Start-ScheduledTask "OGK demo server"`. Check with `Get-NetTCPConnection -LocalPort 8443 -State Listen -ErrorAction SilentlyContinue` that it really stopped; if a Python process still listens, end that process.

**Inside.** Each event carries its own id (`eid`). After a lost answer the PC sends the batch again, and the server ignores the ids that it has. That is *at least once* delivery plus *idempotent* storage, which together count once.

### 6.9 No tray, no enforcement (NT1)

`[kid]` end `ogk-tray.exe` in Task Manager. **Expect:** the icon is back within 10 s. While it is away `agent status` shows `SUSPENDED_NO_UI`. **Why:** a hidden watcher would break the first principle of the brief, so visibility is a condition of enforcement and not a decoration.

## 7. Several children on one PC (F4.1)

This section needs T-084 and T-109 in the build. It is completed with the "Add a child" step of T-109.

## 8. What to show in Wireshark, and how to explain it

Install Wireshark with Npcap ([`WIRESHARK_LABS.md`](WIRESHARK_LABS.md) §0). On one PC the server traffic is on the **loopback adapter**.

| Show | Display filter | Point at |
|---|---|---|
| Blocked DNS reply | `dns.qry.name contains "blocked-1"` | the answer `0.0.0.0`, `Time to live: 60`, one question and one answer |
| TLS handshake | `tcp.port == 8443 && tls.handshake` | ClientHello, ServerHello; with TLS 1.3 the certificate is already encrypted |
| Nothing readable | `tcp.port == 8443 && tls.app_data` | "Follow TCP stream" shows noise: names and times are not visible |
| Heartbeat | the same, over 3 minutes | a small exchange every 60 s |
| Push | the same, while you `send PC An lock` | data from port 8443 **to** the PC with no request before it: the WebSocket |
| ARP and routing | lab L8 | needs the real adapter, not loopback |

**Encapsulation of the blocked reply** for `blocked-1.example`, type A, without EDNS0:

| Layer | Bytes | Content |
|---|---|---|
| DNS header | 12 | id, flags `0x8180`, counts 1/1/0/0 |
| DNS question | 23 | name 19, type 2, class 2 |
| DNS answer | 16 | pointer `c00c` 2, type 2, class 2, TTL 4, length 2, address 4 |
| UDP header | 8 | port 53 to the client's port |
| IPv4 header | 20 | `127.0.0.1` to `127.0.0.1` |
| **Total** | **79** | on Ethernet 14 more for the frame header; loopback has no Ethernet frame |

**Delay of an urgent command**, as a sum: parent to server (request on an open connection, 1 round trip) + signing and storing (a few ms) + server to PC (half a round trip) + checking and acting + receipt (1 round trip). On loopback the round trips are almost zero, so your figure is the processing time; over the Internet with 50 ms per round trip add about 125 ms. Both are far below 5 s.

**Questions a grader likes.**

| Question | Answer |
|---|---|
| Why UDP for DNS and TCP for the rest? | One small question and answer: a handshake would cost more than the data, and the client just asks again. Events and policies must arrive complete and in order. |
| TLS already protects the policy. Why sign it too? | TLS protects the way; the signature protects the *content*, also in the file on the disk of the PC. |
| What does the pin add to the CA check? | A CA can be tricked or stolen. The pin accepts only this server's key. |
| What if the server is off for days? | The last signed policy stays in force. After more than 7 days offline with an expired policy the PC goes to *degraded-safe*: site and app blocking stay on, the daily quota only warns, and the schedule keeps just the night lock. Pulling the cable gains nothing, and a broken server does not stop homework. |
| *Trap:* the PC opened the WebSocket. How can the server send first? | After the upgrade a WebSocket is two-way: either side may send at any time. Only opening it needs the client. |

## 9. When something goes wrong

| You see | Cause | Do |
|---|---|---|
| `SUSPENDED_NO_UI`, nothing is enforced | no tray in the session | sign in as `kid`; look for the icon; `Get-Process ogk-tray` |
| `rejected gate_closed` | the same | the same |
| No Internet after the service was stopped | the adapters still point at OGK's DNS (it fails closed on purpose) | `Start-Service OGKService`, or `agent dns-restore` |
| `policy_version` does not grow | server down, or the policy did not change | `curl.exe` of 3.2; `"changed": false` means that you published the same rules |
| `HTTP 429` in the console | more than ten logins in a minute | wait a minute; use the prompt instead of single commands |
| "The code was already used / has expired" | a code lives 10 minutes and works once | `ogk code An` |
| "The result is unknown" | the answer to the pairing request was lost | a new code; the server replaces the unfinished device |
| `HTTP 409` or `already prepared` from `real_server.py` | the work folder exists | keep using it; start again only after unpairing or uninstalling |
| The wizard refuses `127.0.0.1` as DNS | another local resolver, or a leftover of OGK | `agent dns-restore`, or put the adapter back to automatic |
| Nothing works any more | | [`WINDOWS_DEMO.md`](WINDOWS_DEMO.md) §6 "Manual recovery" |

## 10. Put the PC back

1. `[parent]` Settings → Apps → OGK → Uninstall. **Expect** a list of what was restored.
2. Check rows U01 to U06 of [`WINDOWS_DEMO.md`](WINDOWS_DEMO.md) §5; compare `Get-DnsClientServerAddress` with `dns-before.txt`.
3. Remove the server, its secrets and the test account:

```powershell
Stop-ScheduledTask "OGK demo server"; Unregister-ScheduledTask "OGK demo server" -Confirm:$false
Unregister-ScheduledTask "OGK later" -Confirm:$false -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force C:\ogk-real
net user kid /delete
```

If `Remove-Item` says that `ogk.db` is in use, the server still runs: find it with `Get-NetTCPConnection -LocalPort 8443 -State Listen` and end that process.

## 11. Results (fill in during the run)

| Step | Requirement | Threshold | Measured | Pass? | Evidence (file name) |
|---|---|---|---|---|---|
| 5.2 | Pairing with a code; wrong code refused | works | | | |
| 5.3 | First policy | ≤ 60 s | | | |
| 6.1 | F1.1 quota, F1.4 warnings | 3:00 + 60 s, ± 5 s | | | |
| 6.2 | F1.2 schedule | ≤ 5 s | | | |
| 6.3 | NT3 request and answer | answer shown | | | |
| 6.4 | F4.2 urgent command (20 times, worst) | ≤ 5 s | | | |
| 6.5 | F1.5 clock | quota does not grow | | | |
| 6.5 | F2.1 renamed program | identified, ended ≤ 1 s | | | |
| 6.6 | F2.3 block rate | ≥ 95 %, 0 education sites | | | |
| 6.6 | F2.5 SafeSearch, F2.6 DoH | on; filtered | | | |
| 6.7 | NT5 the child sees the changes; data deletion | shown; empty | | | |
| 6.8 | F4.6 offline, no duplicates | counted once | | | |
| 6.9 | NT1 tray ended | back ≤ 10 s | | | |
| 7 | F4.1 each child has their own rules | separate | | | |
| 10 | Uninstall | DNS as before | | | |

Record the Windows edition and build (`winver`), the commit (`git log --oneline -1`), the date and the tester next to this table.
