# Windows runbook: from an empty PC to the full demo, on one machine

This is the step-by-step path for the demo: prepare the PC, start the **real** server, build the installer, pair the PC with a code, show every required feature, and put the PC back as it was. Every step says what to do, what you must see, what happens inside, and what to do when it fails.

| You want | Read |
|---|---|
| The demo, in order, with explanations | this file |
| Every acceptance row with an empty "Measured" column | [`WINDOWS_DEMO.md`](WINDOWS_DEMO.md) (rows V, A, U) |
| Packet captures with answer sheets | [`WIRESHARK_LABS.md`](WIRESHARK_LABS.md) (labs L1–L3, L8, L9) |
| Tests of one module on a development branch | [`WINDOWS_TESTING.md`](WINDOWS_TESTING.md) |

> **What was verified, and where.** The server steps, the parent's commands, pairing, a request answered while the child is away, and the two-children flow of section 7 were run over TLS on a development machine that is not Windows, with the Windows parts replaced by fakes. **Nothing in this file was run on Windows yet.** Write what you really see into section 11; do not copy the expected values.

> **Own machines only.** Use the team's own test PC. Real children and other people's PCs are out of bounds. Machine names, addresses and passwords never go into this file.

## 1. The picture

```
 One Windows 10/11 PC
 ├─ "OGK demo server"  scheduled task   https://127.0.0.1:8443    the real FastAPI server + SQLite
 ├─ OGKService         Windows service  runs as SYSTEM            counts time, filters DNS on 127.0.0.1:53, ends blocked apps
 ├─ session [parent]   Administrator    plays the parent          real_server.py console
 └─ session [kid]      Standard user    plays the child           OGK tray icon, browser, Notepad
```

The server and the service keep running whoever is signed in. `[parent]` and `[kid]` in front of a step say where to do it:

- **`[parent]`** is a PowerShell window started with **Run as administrator**. In sections 2 to 5 you are signed in as the parent. **From section 6 on, stay signed in as `kid`** and open this window there: right-click PowerShell, "Run as administrator", type the parent's password.
- **`[kid]`** is anything done without that window: the tray, the browser, a normal PowerShell.

**Why the parent's window lives in the child's session.** OGK applies rules to the account *at the console*. When you sign out and sign in as the parent, no child is at the PC: `agent status` shows no policy, `lock` changes nothing and nothing is filtered. That is correct (a parent is never limited), but it looks like a fault in a demo. A window opened with "Run as administrator" does not change who is at the console. A script that already runs in it also goes on while the screen is locked. Close the window when you finish, because `kid` could use it.

**Why the parent side is a console.** `real_server.py console` logs in the way a browser does (login page, session cookie, CSRF token) and calls the same `/api/v1` routes, so the server checks, signs, records and pushes exactly as in production. It also prints the delay of a command, which no page shows. With T-104 in the build most steps work in the browser too: section 6.10.

### 1.1 What the build must contain

| Demo step | Needs on the branch you build |
|---|---|
| Pairing with a code (section 5) | T-109 |
| "Ask for more time" (section 6.3) | T-100 (the service side) **and** T-049 (the child's dialog, which sends minutes and a reason) |
| OGK's own lock screen instead of the Windows one (section 6.2) | T-080 and the T-060 packaging fix |
| "What my parents changed" (section 6.7) | T-098 and T-077 |
| The parent's pages with real data (section 6.10) | T-104 |
| Several children (section 7) | T-084 and T-109 |

Build from `main` after these are merged; `git log --oneline -40` shows what is in. Without a part, skip its step and write "not in this build" in section 11. An old build fails in ways that look like bugs.

## 2. Prepare the PC (once, 15 minutes)

`[parent]`, PowerShell **as Administrator**:

```powershell
Enable-ComputerRestore -Drive "C:\"
Checkpoint-Computer -Description "before-ogk" -RestorePointType MODIFY_SETTINGS
Get-DnsClientServerAddress | Out-File "$HOME\dns-before.txt"; Get-Content "$HOME\dns-before.txt"
net user kid * /add
net user minh * /add
winget install --id Git.Git; winget install --id astral-sh.uv; winget install --id JRSoftware.InnoSetup
```

**Expect:** the DNS list of today, and "The command completed successfully" after you typed a password for each account. `minh` is needed only for section 7. Sign in once as `kid` and once as `minh` so that Windows creates the profiles, then sign out. "The account already exists" on a second run is fine.

**Why.** OGK changes the DNS servers of every adapter. `dns-before.txt` is your proof at the end that the uninstaller put them back. The child's account must be a *Standard* account: an Administrator can remove any program, so the installer refuses one. A virtual machine with a snapshot is better than a restore point if you have one.

Then get the code. Use a **new** PowerShell window (as Administrator) so that `git` and `uv` are found:

```powershell
$url = Read-Host "Address of the team's repository"
git clone $url C:\ogk; Set-Location C:\ogk
icacls C:\ogk /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" /grant:r "*S-1-5-32-544:(OI)(CI)F" | Out-Null
uv sync --all-packages --extra build --extra tray
uv run python tools/dev.py check
```

**Expect:** `RESULT: OK`. **If not:** fix this first. A demo on a failing build proves nothing.

`icacls` is needed because a scheduled task of SYSTEM will run code from this folder: a folder under `C:\` can normally be changed by every signed-in user, so `kid` could otherwise replace that code.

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
Register-ScheduledTask "OGK demo server" -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) -Settings $set -User "SYSTEM" -RunLevel Highest -Force | Out-Null
Start-ScheduledTask "OGK demo server"; Start-Sleep 8
curl.exe --ssl-no-revoke --cacert C:\ogk-real\ca\ca.pem https://127.0.0.1:8443/healthz
```

**Expect:** `{"status":"ok"}`.

**Why.** A program started in your window ends when you sign out; a task of SYSTEM does not. `--ssl-no-revoke` is needed because the `curl.exe` of Windows asks whether a certificate was revoked, and a private lab CA has no service that could answer. The option skips that one question; the certificate itself is still checked against `ca.pem`.

**If not:** `Get-Content C:\ogk-real\server.log -Tail 20`. `curl: (7)` means nothing listens (read the log); `curl: (60)` means the wrong `ca.pem`; `curl: (35)` with a text about revocation means a missing `--ssl-no-revoke`; "address already in use" means that another server holds port 8443.

### 3.3 One short command for the rest of the day

Type this in every new `[parent]` window:

```powershell
Set-Location C:\ogk
function ogk($action) { & C:\ogk\.venv\Scripts\python.exe apps\agent\devkit\real_server.py $action --work C:\ogk-real @args }
function agent { & "C:\Program Files\OGK\ogk-service\ogk-service.exe" @args }
ogk console report An
```

**Expect:** `logged in as …` and a report with `"used_sec": 0` and an empty list of devices. That is the parent's view before a PC is paired.

Then open the hours: `ogk console quota An 300 300`. The first policy closes the PC from 22:00 to 06:00, so an evening rehearsal would lock `kid` at the first sign-in.

`ogk console` without more words opens a prompt that takes many commands with **one** login (`help` lists them). Use it when you send several commands quickly: the server allows ten logins per minute and answers `429` after that, which is its protection against password guessing. The name `PC` is looked up when the console starts, so start it again after pairing.

## 4. Build the installer (10 minutes)

```powershell
uv run --no-sync python apps\agent\installer\build.py
Get-Item dist\OGK-Setup.exe, dist\ogk-service\ogk-service.exe, dist\ogk-tray\ogk-tray.exe | Select-Object Name, Length
```

**Expect:** three files. **Why:** PyInstaller packs the service and the tray with their own Python, so the child's PC needs none. Inno Setup wraps both into one wizard with a normal uninstaller.

**If not:** "Inno Setup 6.4 or newer was not found" → install it, or pass `--iscc "<path>"`. No `ogk-tray.exe` → the installer still works, but with no tray OGK enforces nothing (NT1), so stop and read the build output.

Do the rows that need a PC **without** OGK now, because they cannot be repeated later: V02, V08, V09, V10, V11 and V27 of [`WINDOWS_DEMO.md`](WINDOWS_DEMO.md) §3.1. Each one shows that the wizard refuses *before* it changes anything. V11 and V27 prepare the PC in a special way: undo each preparation before section 5.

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

**Show that the certificate check is real** (optional, 2 minutes, good for the oral exam). Copy the connection folder, change one letter in the **middle** of the pin in the copy, get a new code, run the wizard again, choose "Pair this PC again" and give the copy. **Expect:** "The server's certificate does not match. Nothing was sent." Choose **Give up**, because the retry box takes only a new code and not another folder. OGK is stopped now. Run the wizard once more with "Pair this PC again", the **right** folder and the **same** code: it still works, which proves that it never left the PC.

### 5.3 Check the installation

Sign out, sign in as **`kid`**, look for the OGK icon in the tray, and open the `[parent]` window there ("Run as administrator"). Type the three lines of 3.3 again.

| Command `[parent]` | Expect | It shows |
|---|---|---|
| `sc.exe query OGKService` | `RUNNING` | the service lives (V01) |
| `agent status` | `policy_version : 2` or higher within 60 s, `last_policy_error : none`, `gate_open : yes` | the policy came over the network **and** its Ed25519 signature was good (V04); the tray is there |
| `sc.exe qfailure OGKService` | restart after 5, 5 and 30 s | Windows restarts it after a crash (V06) |
| `icacls C:\ProgramData\OGK` | only SYSTEM and Administrators | the child cannot change rules or counters (V05) |
| `Get-DnsClientServerAddress` | `127.0.0.1` and `::1` | every lookup now passes the filter |
| `ogk console report An` | one device, `"online": true` | the parent sees the PC |

**If `policy_version` is 0:** first check who is at the console. Signed in as the parent it is always 0, because no child is there. As `kid`, read `Get-Content C:\ProgramData\OGK\logs\* -Tail 30`. A TLS or pin error means the connection folder does not belong to this server (you prepared it again after pairing): pair again.

From now on Windows hides **Switch user**, so use Sign out. The installer sets this so that a second open session cannot be used to avoid the rules. The uninstaller puts the old value back.

## 6. The demo

Sections 6.1 to 6.8 follow the demo script of `docs/en/06_TEST_PLAN.md` §6. Practise once with a stopwatch. You are signed in as `kid`; the `[parent]` window is open beside the child's programs. The child's part needs the OGK icon in the tray: **no icon, no enforcement**, by design.

> **Never lock yourself out.** A locked child session cannot be unlocked by typing the password: it locks again at once, and "Switch user" is hidden. So every step that locks also starts the way back *before* the lock, as shown below. Emergency exit: restart the PC from the lock screen, sign in as the parent and run `ogk console send PC An unlock` (it also works for a child who is not at the PC), then `ogk console quota An 300 300`.

> **The used time stays.** The quota counts the whole day, also from a rehearsal. Before a step with a small quota read `used_sec` in `agent status` and take *used minutes + 3*.

### 6.1 D1: quota, warnings, grace (F1.1, F1.4)

`[parent]`, all in one go, so that the way back is running before the lock:

```powershell
$used = [math]::Ceiling([int]((agent status | Select-String '^used_sec').Line -replace '\D') / 60)
ogk console quota An ($used + 3) ($used + 3); Get-Date
Start-Sleep 330; ogk console quota An 300 300
```

Use the PC (move the mouse) and start a stopwatch.

**Expect:** `"changed": true` and a new version. The "10 minutes" and "5 minutes" messages come together at once, because less than that is left. "1 minute" follows about two minutes later. Then 60 seconds of grace with a countdown, then the lock. Write down the time of the lock: the end of the quota plus 60 s, within 5 s. After the sleep the quota is 300 minutes again, and you can sign in.

To see each warning on its own, use a quota of *used + 12* minutes.

**Inside.** The server signs policy version *n*. The service learns about it (a push on the open WebSocket, or the 60 s heartbeat at the latest), fetches it, checks signature and version, and only then uses it. Time is counted with the *monotonic* clock, which nobody can set.

**Questions.** *Why grace?* The child can save the work. *Why does idle time not count?* The brief wants real use: locked screens and more than five minutes without input are left out (row A03).

### 6.2 The lock (F1.2)

**The weekly schedule:** close the current half hour and the next one, and open them again after 30 seconds:

```powershell
ogk console quota An 300 300 close-now; Start-Sleep 30; ogk console quota An 300 300
```

**Expect** the lock within 5 s of the policy arriving (A02). A new schedule has no grace: the hours are closed, not used up.

**Which lock you see.** The default is the lock of Windows itself. Only with **T-080** in the build OGK has its own lock screen, which also shows the emergency numbers. Without T-080 leave the setting alone: the PC would show no lock at all. With it:

```powershell
$file = 'C:\ProgramData\OGK\config.toml'
(Get-Content $file) -replace '^lock_mode = .*', 'lock_mode = "overlay"' | Set-Content -Encoding ascii $file
Restart-Service OGKService
```

The line exists already, so it is replaced. A second `lock_mode` line would make the file invalid and the service would not start.

### 6.3 The child asks, the parent answers (NT3)

1. `[kid]` tray icon → "Ask for more time", choose 30 minutes and a reason, send. **Expect** "waiting for an answer". Ask while time is left: after the lock only the button on the countdown card is left.
2. `[parent]` `ogk console requests An`: the request with its `id`. Then `ogk console decide An <id> approved`, with the id you see.
3. `[kid]` **Expect** 30 more minutes and a message with the answer.

**The child may leave.** Repeat it, but let `kid` sign out after asking, and answer from the parent's own session. The minutes go into the child's saved day, and the tray shows "approved" when `kid` is back. This exact sequence was run against the real server with a simulated PC: 30 minutes were added, and the answer was delivered.

**Inside.** The decision travels as a signed command of its own kind. The PC checks the signature, that the command is for this PC and this child, that it is not older than its time limit, and that its id was never used before: recording a command and sending it again gives no second bonus.

### 6.4 Urgent commands under 5 seconds (F4.2)

`[parent]`:

```powershell
ogk console send PC An add_minutes 15
ogk console send PC An lock; Start-Sleep 20; ogk console send PC An unlock
```

**Expect** `done after 0.… s` each time, and the PC locked for 20 seconds. The figure is measured from the click to the PC's receipt, over the real path: HTTPS to the server, WebSocket to the PC, HTTPS receipt. The windows of `kid` are still open after the unlock.

| Answer | Meaning |
|---|---|
| `done` | the PC checked the signature and carried it out |
| `rejected gate_closed` | the child is at the PC but no tray is running, so OGK enforces nothing (NT1) |
| `rejected not_applied` | the child already got the most extra minutes of the day |
| `done`, but no lock | that child is not at the PC. A lock for an absent child does nothing; `unlock` and `add_minutes` change the saved day |

For the figure of section 11 send 20 commands. The server allows 5 at once and then one every 30 seconds for each PC, so this takes about eight minutes; `HTTP 429` means that you were faster.

**Why not wait for the heartbeat?** It comes every 60 s, so the average delay would be 30 s. The WebSocket is a TCP connection that the PC opened itself and keeps open, so the server can push at once, also through NAT.

### 6.5 D1 and D2: turning the clock back, renaming a program

**Clock (F1.5).** Do this at least 3 hours after `prepare`: the lab certificate is not valid earlier than that, and the PC would refuse the server. `[parent]`:

```powershell
agent status; Set-Date (Get-Date).AddHours(-3); Start-Sleep 5; agent status
Set-Date (Get-Date).AddHours(3); Start-Service w32time; w32tm /resync
```

**Expect** the same `remaining_sec` as before (less the seconds that passed) and `clock_tamper` in `flags`. The last line puts the clock back at once. Server and PC share this clock here; with a server on another machine the parent would also see the flag in the report.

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
4. Block rate (F2.3, row A07). `[parent]` opens **one** console and pastes the lines that this prints:

   ```powershell
   Get-Content data\test_domains.csv | Where-Object { $_ -match ',(simulated|social|games|entertainment),block' } | ForEach-Object { "domain An $(($_ -split ',')[0]) games block" }
   ogk console
   ```

   Then, still with `kid` at the console: `& C:\ogk\.venv\Scripts\python.exe apps\agent\devkit\dns_suite.py --server 127.0.0.1`. **Expect** `RESULT: PASS`: at least 29 of 30 blocked and all 20 education sites open. The five DoH hosts need no rule, because the agent brings that list with it.
5. DoH: `[parent]` `agent doh-apply`, then in Firefox with DoH on, `blocked-1.example` still fails. **Undo:** `agent doh-restore`. These firewall rules also work with no tray, so do not leave them on.

**Inside.** The PC's DNS server is OGK itself on `127.0.0.1:53`. A blocked name gets `0.0.0.0` with a TTL of 60 s, so an unblocked site works again within a minute. Other names go to the resolver that was set before.

**Say the limits:** a DNS filter sees names, not pages. It cannot block one video of a site, and a VPN or a DoH server that is not on the list goes around it.

### 6.7 D4: transparency (NT2, NT5, F6)

1. `[kid]` tray → "What I used today" and "What my parents changed": the child sees the rules you set above, with the time and who set them. Switch the tray language to English and back.
2. `[parent]` `ogk console report An` and `ogk console audit An`: the same facts from the parent's side. Point at what is **not** there: no page address, no window title, no text.

### 6.8 D5: the network (see section 8)

On one PC the server is reached over loopback, so an unplugged cable does not cut it. Stop the server for 10 minutes instead (F4.6) and go on using the PC as `kid`. `[parent]`:

```powershell
function stop-server { Stop-ScheduledTask "OGK demo server"; Get-NetTCPConnection -LocalPort 8443 -State Listen -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id $_.OwningProcess -Force } }
stop-server; Start-Sleep 600; Start-ScheduledTask "OGK demo server"
```

`stop-server` also ends the Python process, which can outlive the task. **Expect:** the rules stay in force while the server is away (try a blocked site). Wait 6 minutes after the start, then `ogk console report An` has the offline minutes **once**.

**Inside.** Each event carries its own id (`eid`). After a lost answer the PC sends the batch again, and the server ignores the ids that it has. That is *at least once* delivery plus *idempotent* storage, which together count once.

### 6.9 No tray, no enforcement (NT1)

`[kid]` end `ogk-tray.exe` in Task Manager. **Expect:** the icon is back within 10 s. While it is away `agent status` shows `gate_open : no`, and the parent's report shows that the PC is not enforcing. **Why:** a hidden watcher would break the first principle of the brief, so visibility is a condition of enforcement and not a decoration.

### 6.10 The parent's pages (needs T-104)

`[parent]` in the parent's **own** session, because a browser trusts a certificate authority per account:

```powershell
Import-Certificate -FilePath C:\ogk-real\ca\ca.pem -CertStoreLocation Cert:\CurrentUser\Root
(Get-Content C:\ogk-real\env.json | ConvertFrom-Json).OGK_DEMO_PASSWORD | Set-Clipboard
Start-Process msedge https://127.0.0.1:8443/login
```

Sign in as `demo-parent@ogk.example` with the password from the clipboard. Use the address with `127.0.0.1`: with `localhost` the server refuses the login, because it compares the address of the page with its own (protection against forged forms).

| Page | Shows or does |
|---|---|
| Today | time used, top programs and sites, the PC, open requests with Approve and Decline, Lock, Unlock, +15 minutes |
| Schedule | daily minutes and the 7×48 grid, saved as a new signed policy |
| Rules | sites, programs by name, SafeSearch |
| By week | the week as charts |

Still only in the console: the pairing code, a program by its hash (6.5), the audit list, deleting data, and the exact delay.

### 6.11 Delete everything (NT2). Do this last

`[parent]` `ogk console clear-data An`. **Expect:** the report is empty. The PC gets a signed `purge` and clears its own store too. The minutes used today stay, otherwise deleting would give the child a new quota.

## 7. Several children on one PC (F4.1)

**What it shows.** An and Minh share the PC, each with their own Windows account. Each has their own quota, sites and counters; the parent's account is not limited.

**Why with the lab server.** The real server cannot add a second child to a PC yet (`POST /devices/{id}/profiles` is SV-Server's part of T-084). With the real server the wizard says so. `siblings_lab.py` runs the small lab server on the same address with the same certificate, so the wizard, the PC and the connection folder are used unchanged. It keeps everything in memory: if you stop it, pair again.

### 7.1 Start it and pair An

`[parent]`, signed in as the parent. `stop-server` is the function of 6.8:

```powershell
stop-server
function lab($action) { & C:\ogk\.venv\Scripts\python.exe apps\agent\devkit\siblings_lab.py $action --work C:\ogk-real @args }
$run = '/c ""C:\ogk\.venv\Scripts\python.exe" apps\agent\devkit\siblings_lab.py run --work C:\ogk-real >> C:\ogk-real\lab.log 2>&1"'
$action = New-ScheduledTaskAction -Execute "cmd.exe" -Argument $run -WorkingDirectory "C:\ogk"
Register-ScheduledTask "OGK lab server" -Action $action -User "SYSTEM" -Settings (New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries) -Force | Out-Null
Start-ScheduledTask "OGK lab server"; Start-Sleep 5
lab code An
```

Run the wizard, choose **Pair this PC again**, account `kid`, folder `C:\ogk-real\connection`, and the code. Then give An some rules: `lab policy An 60 blocked-1.example`.

### 7.2 Add Minh

1. `lab add-code Minh`
2. Run the wizard, choose **Add a child to this PC**, account `minh`, and the code. There is no folder page: the PC knows its server.
3. `lab policy Minh 90 blocked-2.example`

**Expect** the finish page. Two traps to show: a code typed for the account `kid` is refused with "belongs to another child" before the code is used, and a code works once.

**Inside.** The wizard does not call the server. Only the service may use the PC's secret, and a second user of it would look like a thief. So the wizard leaves a request in a folder that only administrators can open; the service reads it within 2 seconds, deletes it, makes the call and answers with a short code.

### 7.3 Each child has their own rules

Wait up to a minute after the last `lab policy`. For each account sign in, open the `[parent]` window there ("Run as administrator") and compare:

| | `kid` (An) | `minh` (Minh) | the parent |
|---|---|---|---|
| `agent status` → `quota_sec` | 3600 | 5400 | no quota (a very large number) |
| `Resolve-DnsName blocked-1.example -Type A` | `0.0.0.0` | not blocked (the name does not exist) | not blocked |
| `Resolve-DnsName blocked-2.example -Type A` | not blocked | `0.0.0.0` | not blocked |
| `used_sec` | An's minutes | Minh's minutes | 0 |

Go back to `kid`: the used time goes on from where An left. Then `lab send Minh lock` while `kid` is at the PC: `lab acks` says `done`, and An is **not** locked. A command names its child inside the signature.

**Inside.** Windows tells the service that the console changed. The service reads the account's SID, looks it up in `profiles.json` and closes the gate until the answer is certain. A few seconds without rules are better than another child's rules. The SID stays on the PC; the server knows only its own child id.

### 7.4 Remove Minh

`lab remove Minh`. **Expect** within a minute, in `C:\ProgramData\OGK`: no file with Minh's id in `policies`, `state` and `rule_changes`, and `lab acks` with one more `done`. An's files are untouched, and the account `minh` has no rules any more.

**Inside.** The PC first writes down *what it is about to delete*. After a power cut it reads that note and finishes. It answers `done` only when everything is gone.

### 7.5 Back to the real server

```powershell
Stop-ScheduledTask "OGK lab server"; Unregister-ScheduledTask "OGK lab server" -Confirm:$false
Get-NetTCPConnection -LocalPort 8443 -State Listen -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id $_.OwningProcess -Force }
Start-ScheduledTask "OGK demo server"; Start-Sleep 8; ogk code An
```

Run the wizard with "Pair this PC again". "Pair again" makes a new device, so other children have to be added again.

**Questions.** *How do you know which child is there?* From the Windows account, read by the service; the child cannot claim to be someone else. *Why one version number per child?* The server counts each child's versions separately, so An's version 10 must not make Minh's version 2 look old. *Trap: is the data gone when the parent clicks "remove"?* Only when the PC was online and answered.

## 8. What to show in Wireshark, and how to explain it

Install Wireshark with Npcap ([`WIRESHARK_LABS.md`](WIRESHARK_LABS.md) §0). On one PC the server traffic is on the **loopback adapter**.

| Show | Display filter | Point at |
|---|---|---|
| Blocked DNS reply | `dns.qry.name contains "blocked-1"` | the answer `0.0.0.0`, `Time to live: 60`, one question and one answer |
| TLS handshake | `tcp.port == 8443 && tls.handshake` | ClientHello, ServerHello; with TLS 1.3 the certificate is already encrypted |
| Nothing readable | `tcp.port == 8443 && tls.app_data` | "Follow TCP stream" shows noise: names and times are not visible |
| Heartbeat | the same, over 3 minutes | a small exchange every 60 s |
| Push | the same, while you `send PC An lock` | follow the TCP stream of the **service**, not of the console: data from port 8443 to the PC with no request before it, the WebSocket |
| ARP and routing | lab L8 | needs the real adapter, not loopback |

**Encapsulation of the blocked reply** for `blocked-1.example`, type A, without EDNS0, over IPv4 (`sub.blocked-1.example` has 4 bytes more; an IPv6 header has 20 more; the loopback capture of Npcap adds 4 of its own):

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
| `gate_open : no`, nothing is enforced | no tray in the session | sign in as `kid`; look for the icon; `Get-Process ogk-tray` |
| `policy_version : 0` and a huge `remaining_sec` | the parent is at the console, not a child | normal; look again as `kid` |
| `kid` is locked again after every sign-in | no time left, closed hours or a parent's lock | the emergency exit at the top of section 6 |
| `rejected gate_closed` | the same | the same |
| No Internet after the service was stopped | the adapters still point at OGK's DNS (it fails closed on purpose) | `Start-Service OGKService`, or `agent dns-restore` |
| `policy_version` does not grow | server down, or the policy did not change | `curl.exe` of 3.2; `"changed": false` means that you published the same rules |
| `HTTP 429` in the console | more than ten logins in a minute, more than 60 requests a minute, or more than 5 urgent commands at once | wait a minute; use the prompt instead of single commands |
| "The code was already used / has expired" | a code lives 10 minutes and works once | `ogk code An` |
| "The result is unknown" | the answer to the pairing request was lost | a new code; the server replaces the unfinished device |
| "is already prepared" from `real_server.py` | the work folder exists | keep using it; start again only after unpairing or uninstalling |
| The wizard refuses `127.0.0.1` as DNS | another local resolver, or a leftover of OGK | `agent dns-restore`, or put the adapter back to automatic |
| Nothing works any more | | [`WINDOWS_DEMO.md`](WINDOWS_DEMO.md) §6 "Manual recovery" |

## 10. Put the PC back

1. `[parent]` Settings → Apps → OGK → Uninstall. **Expect** a list of what was restored.
2. Check rows U01 to U06 of [`WINDOWS_DEMO.md`](WINDOWS_DEMO.md) §5; compare `Get-DnsClientServerAddress` with `dns-before.txt`.
3. Remove the server, its secrets and the test account:

```powershell
Stop-ScheduledTask "OGK demo server"; Unregister-ScheduledTask "OGK demo server" -Confirm:$false
Unregister-ScheduledTask "OGK lab server" -Confirm:$false -ErrorAction SilentlyContinue
Get-NetTCPConnection -LocalPort 8443 -State Listen -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id $_.OwningProcess -Force }
$ca = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 'C:\ogk-real\ca\ca.pem'
Get-ChildItem Cert:\CurrentUser\Root | Where-Object Thumbprint -eq $ca.Thumbprint | Remove-Item
Remove-Item -Recurse -Force C:\ogk-real
net user kid /delete; net user minh /delete
```

The two `$ca` lines take the lab authority out of the parent's trusted list again; Windows asks once. If `Remove-Item` says that `ogk.db` is in use, the server still runs: repeat the line with `Get-NetTCPConnection`.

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
