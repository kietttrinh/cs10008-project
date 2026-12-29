<!-- source: docs/06_TEST_PLAN.md sha256: 2a18d0fcf68b178b1803d418169bb64e6d0953c7cffc8c16ee4ad96c02f9728c — update this file whenever the source changes -->
# 06 — Test plan and demo script

## 1. Test pyramid

| Level | Tools | Runs on | Scope | Goal |
|-----|---------|--------|---------|----------|
| Unit | pytest, hypothesis | Linux CI, < 30 s | `ogk_core` (schedule, time counting, trie, sign/verify), server use cases with fake repos | ≥ 80% domain coverage |
| Contract | pytest + shared Pydantic schema | CI | Agent and server both use `ogk_core.protocol` → no format drift | 100% of messages have serialize/parse tests |
| Integration | pytest-asyncio, TestClient, respx, dnspython | Linux CI | API + real SQLite (temporary file); DnsGuard on a high port with a fake upstream | Every endpoint, every 7.x flow |
| Windows integration | pytest on `windows-latest` | Windows CI | pywin32 adapters (pipe, DPAPI, registry) — the parts that do not need SYSTEM | No import errors, pipe framing |
| System (E2E) | PowerShell + Python scripts, VM snapshot | Lab | Everything on the Windows VM + server | Acceptance F1–F5 |
| Security | Internal attack scripts, mitmproxy, `bandit` (ruff S) | Lab + CI | IDOR, CSRF, brute force, MITM, policy tampering | 0 High issues |
| Performance | `tools/latency_probe.py`, Performance Monitor, Wireshark | Lab | Command latency, CPU/RAM, bandwidth | Meet G2–G6 |

## 2. Acceptance matrix (checked against the assignment brief)

| ID | Test | How | Expected | Automated? |
|----|------|---------|---------|----------|
| F1.1 | `test_f1_1_quota_3_minutes_locks_after_grace` + E2E | Set a 3-minute quota, use continuously, time it | 1-minute toast; locks at 3:00 + 60 s grace period ± 5 s | Unit ✅ / E2E manual |
| F1.2 | `test_schedule_*` + E2E | Set the current cell = locked on the dashboard | Locks within ≤ 5 s | Unit + semi-automated |
| F1.3 | `test_f1_3_idle_not_counted` + 1-hour measurement | Use for 30 minutes, leave for 10 minutes, lock the screen for 10 minutes, use for 10 minutes | Counts 40 minutes ± 30 s | Unit ✅ / E2E |
| F1.4 | `test_f1_4_warnings` | — | 3 toasts at 10/5/1 + 60 s countdown | Unit ✅ |
| F1.5 | `test_f1_5_clock_rollback…` + E2E | `Set-Date (Get-Date).AddHours(-3)` (with the Admin account) | Quota does not grow; `clock_tamper` flag in the heartbeat; audit | Unit ✅ / E2E |
| F1.6 | `test_budget_independent` | Play a game for 45 minutes, then open a study app | Game blocked, study app runs | Unit |
| F2.1 | E2E | `copy C:\Windows\System32\notepad.exe C:\Users\An\game.exe`, block the notepad hash | `game.exe` is identified as Notepad and handled under Notepad's rule | Semi-automated |
| F2.2 | E2E | Open a blocked app | Process terminated within ≤ 1 s; reason window shows category + who set it | Manual (record a video) |
| F2.3 | `apps/agent/devkit/dns_suite.py` | Run `data/test_domains.csv` (60 rows) through `127.0.0.1` under the signed demo policy | ≥ 95% of the 30 domains to block (10 simulated + 8 social + 7 games + 5 DoH; strict: ≥ 29/30) blocked; 0/20 educational blocked | Automated |
| F2.4 | `test_categories_csv` | Check the file | ≥ 200 rows, 6 valid categories, no duplicates | Automated |
| F2.5 | `test_safesearch` + manual | `nslookup www.google.com 127.0.0.1`; open a Google search | CNAME `forcesafesearch.google.com`; the page shows "SafeSearch is on" | Automated + screenshot |
| F2.6 | `tools/doh_check.py` | Firefox with DoH on; `curl --doh-url https://cloudflare-dns.com/dns-query` | Nothing gets through; canary NXDOMAIN | Semi-automated |
| F3.1 | `test_event_schema_forbids_extra` | Send a `window_title` field | 422 | Automated ✅ |
| F3.2 | `test_report_top10` + Lighthouse mobile | Seed 90 days of data | Renders < 1 s; correct top 10 | Automated |
| F3.4 | `test_purge_all_child_data` + E2E | Press "Delete everything" | 0 rows on the server; agent outbox empty after ack | Automated + E2E |
| F3.4 | `test_retention_90_days` | Insert events from 91 days ago, run the worker | Deleted; 89-day-old ones remain | Automated |
| F4.1 | `test_1_parent_n_children_m_devices` | 2 children × 2 PCs | Reports split correctly | Automated |
| F4.1 | `test_f4_1_unbind_records_removal_and_pushes`, `test_f4_1_last_unbind_makes_device_idle_end_to_end`, `test_f4_1_unbind_heartbeat_ack_revokes_end_to_end`, `test_idle_device_expires` (T-094) | Unbind one of two children from a PC; then unbind the last one; the PC acks the signed `deprovision` `done`; an idle PC silent for 30 days | Sibling kept; idle PC: empty policy map, its `deprovision` first, no policy, events refused; after `done` the next request is 401 and the socket closes 4403; 29 d 23 h kept, 30 d revoked | Automated ✅ |
| F4.2 | `tools/latency_probe.py` | Change the policy 20 times, send lock 20 times, measure until the agent acks | p99 policy ≤ 60 s; p99 command ≤ 5 s | Automated |
| F4.3 | `test_policy_tamper_rejected`, `test_policy_rollback_rejected` | Change 1 byte / send an old version | Rejected, old policy kept | Automated |
| F4.4 | `test_audit_chain_detects_edit` | Modify 1 audit row in the DB | `verify_chain()` reports the position | Automated |
| F4.4 | `test_f4_4_audit_update_refused`, `…_delete_refused`, `…_replace_refused` | `UPDATE`, `DELETE`, `INSERT OR REPLACE` on `audit_log` | Refused by the triggers, row unchanged (T-047) | Automated |
| F4.4 | `test_f4_4_cli_verify_anchor` | Cut the tail after noting `seq:hash` | `ogk_admin verify-audit --anchor` exits 1 (T-047) | Automated |
| F4.4 | `test_f4_4_audit_page_not_owner_404`, `test_f4_4_audit_page_child_view_hides_ip` | Another family's child; the child's view | 404; no IP for the child (T-047) | Automated |
| F4.5 | `test_enroll_code_expiry_and_single_use` | Use the code after 10 minutes / use it twice | 410 / 409 | Automated |
| F4.6 | `test_offline_sync_no_duplicates` + E2E | Unplug the network for 10 minutes, use the PC, plug back in | Server event count = events generated by the agent; resending creates no duplicates | Automated ✅ (idempotent) + E2E |
| F4.7 | `test_degraded_safe_after_7_days` | Simulate 8 days | Filtering kept; soft quota; night schedule kept | Automated |
| NT3 | `test_nt3_end_to_end_more_time_approved`, `test_nt3_end_to_end_wrong_block_rejected`, `test_nt3_end_to_end_more_time_expired` + E2E | Child presses "more time" (15 min, homework) on the tray; parent approves on the phone; repeat with reject, with no answer for 30 minutes, and with a "blocked by mistake" report that is approved | Request on the dashboard ≤ 5 s; tray gets the answer ≤ 5 s (+15 min, or "rejected"/"expired"); an approved report allows the site from the next policy (≤ 60 s) | Automated ✅ (server, over a real WebSocket) / E2E manual (T-049, T-100) |
| F6.1–F6.7 | `test_f6_*` (7 tests, reference) + `check_i18n.py` | Switch language, plurals, block reason per viewer, fallback, `Accept-Language`, formatting | As in [08 §7](08_I18N.md) | Automated ✅ |
| F6.2 | E2E tray + dashboard | Open the grace-period window → switch to EN; dashboard filtered by week → press EN | Text changes immediately, countdown/filter unchanged | Manual / Playwright |
| F5 | See §4 | | | |

## 3. Domain-name test data set

`data/test_domains.csv` (columns: `domain, group, expected`). **Only public, safe domains**; the "to block" groups use domains reserved for testing:

| Group | Count | Valid examples | Expected |
|------|----|-------------|---------|
| Education | 20 | `moet.gov.vn`, `olm.vn`, `hocmai.vn`, `wikipedia.org`, `khanacademy.org`, `vdict.com`, `thuvienso.example.edu.vn` (the team's school domain)… | **Allowed** (0 false positives) |
| Age-appropriate entertainment | 10 | Public children's video/story channels | **Allowed** (`expected` = `allow`; not part of the 30 domains to block) |
| Social media | 8 | Popular social networks | Blocked under the signed demo policy |
| Games | 7 | Popular online game portals | Blocked under the signed demo policy |
| DoH endpoints | 5 | `dns.google`, `cloudflare-dns.com`, `dns.quad9.net`, `doh.opendns.com`, `dns.adguard-dns.com` | Blocked |
| Simulated to-block | 10 | `blocked-1.example`, `adult-sim.test`, `gambling-sim.test`, `sub.blocked-2.example`… (RFC 2606/6761) or domains the team registers itself | Blocked (including subdomains) |

In total **60 rows** = 20 + 10 + 8 + 7 + 5 + 10. The `expected` column holds only `allow` (30 rows: education + entertainment) or `block` (30 rows: social + games + DoH + simulated). The latter is the "30 domains to block" of F2.3.

> Never use or visit domains with real adult content — violations will cost points.

The test script is `apps/agent/devkit/dns_suite.py` (a development tool, never packaged into the installer). Run it with `uv run python apps/agent/devkit/dns_suite.py` while DnsGuard listens on `127.0.0.1:53` under the signed demo policy (`--print-sign-args` prints the `--block-domain <domain>` pairs to sign; it leaves out the DoH group, which the `data/doh_endpoints.csv` list blocks rather than a signed rule, and rows already covered by a parent block row). Before any query the script validates the data: exactly 60 rows split 20/10 allow and 8/7/5/10 block, the five DoH rows equal to `data/doh_endpoints.csv` and not covered by another block row; invalid data, an unreadable file or a file that is not UTF-8 exits with code 2. The script asks for both `A` and `AAAA` for every row. A row to block counts as blocked only when both families return exactly the sinkhole (`0.0.0.0` and `::`); an upstream NXDOMAIN, a real address in either family, an error code (`servfail`, `refused`, …), a timeout or a socket error does not count and is reported by name. An allow row that the upstream cannot resolve is a data error (`UNRESOLVABLE`) and fails the run. The run passes when: the strict figure is ≥ 29/30, 0/20 education domains are blocked, every name resolves, no answer is inconclusive, the five DoH hosts are sinkholed and the four SafeSearch checks return NOERROR with the expected CNAME. The report ends with a `RESULT: PASS` or `RESULT: FAIL (reasons)` line that matches the exit code (0 pass, 1 fail, 2 unusable data). The script cannot tell who returned a sinkhole, so the control run with filtering off (Windows testing guide, T-092 section) is mandatory.

## 4. Security testing

| # | Attack | Tool / method | Expected |
|---|---------|--------------------|---------|
| S1 | MITM agent ↔ server | `mitmproxy --mode transparent` + ARP spoofing inside a separate lab VLAN (team machines only) | The agent refuses the connection, `tls_pin_mismatch` flag |
| S2 | Login brute force | Script with 20 wrong attempts | 6th attempt: 423 Locked; IP over the threshold: 429 |
| S3 | IDOR | Account A calls `/children/{B's_id}/report`, `/devices/{id_B}/commands`, `DELETE /devices/{id_B}/profiles/{cid}` | 404 |
| S4 | CSRF | An HTML page on another origin POSTs to `/web/devices/x/unlock` | 403 |
| S5 | Policy cache tampering | Admin edits `policy.json` in ProgramData | `PolicyRejected` |
| S6 | Command replay | Resend an already-used `add_minutes` command | Ignored (cmd_id already executed / past `not_after`) |
| S7 | Stolen refresh token | Use the same refresh token twice | The whole token family is revoked |
| S8 | XSS via `subject` | Send `subject="<img onerror=…>"` | 422 |
| S9 | Child sends commands over the pipe | A home-made pipe client sends `{"type":"unlock"}` | Ignored, warning logged |
| S10 | Child kills the tray | Task Manager (Standard account) kills `ogk-tray.exe` | Tray comes back within ≤ 10 s; the service cannot be killed |
| S11 | DB leak | Open `ogk.db` with sqlite3 | Email/name/hostname are ciphertext |
| S12 | Dodging the rate limit with a header | Send a fake `X-Forwarded-For` directly to Uvicorn | Uvicorn only listens on 127.0.0.1 → unreachable; through Caddy the header is overwritten |
| S13 | Registration abuse | Script: 11 signup requests from one IP within an hour; a signup request for an email that has an account; a request with someone else's email, then trying to create the account without the link; reuse a signup link, use one after 16 minutes; finish registration with the names "OGK", U+200B, `ОGК` (Cyrillic letters), `ΟGΚ` (Greek letters), "OGK Support", "Hệ thống OGK"; POST without the pre-session cookie or from another origin | 11th request → 429; existing email → 202 like any other request, no mail; no link, no account; used or expired link → 400 `signup_link_invalid` and the server does not hash the password; bad name → 422 and the link still works; no cookie or foreign origin → 403 |
| S14 | Password-reset abuse | Request a reset for an email with and without an account; reuse a token; use a token after 6 minutes; send a malformed token; send a forged `Host`; 20 requests in a row for one account while the owner holds a link; reset the password of an account with TOTP enabled | Same 202 for both; used, expired or malformed token → 400 and the server does not hash the password; the link always uses `OGK_PUBLIC_ORIGIN`; the owner's link still works, one mail per 5 minutes, at most 20 mails per day; the TOTP code is still required after the reset |
| S15 | Leftover admin branches | Call `get_owned`, create a pairing code and revoke a device with an `admin` actor; log in with a `parent` row whose `role = "admin"` | An `admin` actor cannot be built (`ValueError`), so no call reaches a repository, and no repository has an `admin` branch left; the login fails like a wrong password (T-050) |
| S16 | Draining the mail quota and bots submitting forms | Script registering 60 different emails from several IPs; 10 signup requests for one address; submit a form with the hidden `homepage` field filled in; submit a form 1 s after the page loads; then request a password reset for a real account | Only 50 signup mails are sent, with one `mail.quota_exhausted` audit row; one address gets 1 mail (at most 3 a day); trapped submits → 202, no mail; the reset mail is still sent |
| S17 | Another PC closes a removal (T-094) | PC B acks with `done` the `cmd_id` of a `deprovision` sent to PC A (`test_deprovision_ack_from_other_device_ignored`) | 204 (no oracle); A's removal stays open and A is not revoked |
| S18 | Child requests abused (T-048) | With PC A's token, post a request for a child bound only to PC B; reuse PC B's `eid`; post 7 requests in a row; as parent A, list and decide a request of parent B's child; approve and expire one request at the same moment | 404 `child_not_bound`; 409 `eid_conflict`; 7th → 429; 404 for parent A; exactly one outcome reaches the PC |
| S19 | Getting past the TOTP step (T-099) | With an account that has TOTP on and a known password: send the value of `__Host-ogk_mfa` as `__Host-ogk_sid`; reuse a TOTP code and a recovery code; type 5 wrong codes, then a right one; reset the password by email between the two steps; from an open session, turn TOTP off with the password only | 401 `not_authenticated`; 401 `mfa_code_invalid`; 423 for 15 minutes, even for the right code; 401 `mfa_session_expired` and the next login still asks for a code; 422, TOTP stays on |

## 5. Performance and resource measurement

| Metric | How to measure | Threshold |
|--------|--------|--------|
| Idle service CPU | `Get-Counter '\Process(ogk-service)\% Processor Time' -SampleInterval 5 -MaxSamples 120` | < 1% |
| Service / tray RAM | Task Manager → Details (Working set) | < 60 MB / < 80 MB |
| DNS latency (cache hit / miss) | `dnspython` measuring 1 000 queries | +≤ 2 ms / +≤ 10 ms compared with querying directly |
| Background bandwidth | Wireshark Statistics → Conversations, 24 h (or 1 h × 24) | < 3 MB/day |
| Urgent-command latency | `latency_probe.py`: record `t0` at POST, `t1` at ack | p99 < 5 s |

## 6. Demo script (≈ 15 minutes)

| Demo | Content | Duration |
|------|---------|-----------|
| **D1** — Time | 3-minute quota: warning, 60 s grace period, lock; the child taps "Ask for more time" → the parent approves on the phone → unlocks in < 5 s (show a stopwatch); turning the clock back → no effect | 4' |
| **D2** — Applications | Rename notepad → game.exe is still identified; open a blocked game → reason window | 2' |
| **D3** — Web | Run `apps/agent/devkit/dns_suite.py` live (block rate); `nslookup` SafeSearch; Firefox with DoH on is still filtered | 3' |
| **D4** — Transparency & language | The child's "What I used today" screen; the "What my parents changed" tab; the child switches the tray to English while the parent uses the dashboard in Vietnamese → the same block shows in 2 languages; the parent deletes all data | 3' |
| **D5** — Network & security | Wireshark: TLS handshake, WebSocket ping, DNS block reply with TTL 60; mitmproxy rejected; unplug the network cable → offline → plug back in, no duplicates | 4' |

Preparation: a "before demo" VM snapshot, a data-reset script, a backup video for each demo.

## 7. UX checklist

**Both languages (F6):**
- [ ] Screenshot every screen in VI and EN; no text overflow, no clipped text.
- [ ] A child-friendly tone in the English version **too** (a team member proofreads it, no raw machine translation).
- [ ] Language names in the menu are written in their own language ("Tiếng Việt", "English").
- [ ] App names, domain names and names typed by the parent are not translated.

**Child screens:**
- [ ] Sentences ≤ 15 words, no jargon ("domain name" → "website").
- [ ] Every block clearly says: what, why, who set the rule, what you can do (request/appeal button).
- [ ] No threatening tone; praise when studying well.
- [ ] The remaining-time clock is always visible within 1 click.
- [ ] Color is not the only channel carrying information (there are icons/text).

**Parent dashboard:**
- [ ] Usable at 360 px; buttons ≥ 44 px.
- [ ] "Lock now" / "Add 15 minutes" on the first screen of each child.
- [ ] Child requests get a prominent notification, 1-tap approval.
- [ ] Every rule change shows the confirmation "Your child will see this change in the log".
