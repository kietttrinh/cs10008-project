<!-- source: docs/04_SECURITY_CIA.md sha256: 878e68fdba0e54d0c27d34243b15cdfb1000fb2bc60035b497da4503023e15a2 — update this file whenever the source changes -->
# 04 — Security through the CIA model and the threat model

> **C**onfidentiality · **I**ntegrity · **A**vailability. Each measure below states which letter it protects, which threat it counters, and how it is tested. Lecture Chapter 1 `[1-60]`…`[1-64]` introduces the "bad guys": eavesdropping, identity spoofing, denial of service — we use them as the frame.

---

## 1. Assets to protect

| Asset | C | I | A | Why |
|--------|---|---|---|--------|
| The child's usage data (events, reports) | ★★★ | ★★ | ★ | Sensitive personal data of a child (Decree 356/2025/NĐ-CP Article 4) |
| Policies (rules) | ★ | ★★★ | ★★ | Tampered = the child bypasses the rules or is locked out unfairly |
| Urgent commands | ★ | ★★★ | ★★★ | Forged unlock command / command not delivered |
| Parent account | ★★★ | ★★★ | ★★ | Account takeover = control over everything |
| Server signing key (Ed25519 private) | ★★★ | ★★★ | ★★ | Leaked = every policy can be forged |
| Audit log | ★★ | ★★★ | ★★ | Evidence of transparency (NT5) |
| The child's PC (ability to study) | — | ★★ | ★★★ | OGK must not break the PC |

## 2. Trust boundaries

```mermaid
flowchart LR
  subgraph TB1["Child's PC — the child is a Standard user"]
    T[Tray<br/>NOT trusted<br/>the child can kill/modify it]
    SV[SYSTEM service<br/>partially trusted]
  end
  subgraph TB2["Network — NOT trusted"]
    N((LAN / Wi-Fi / Internet))
  end
  subgraph TB3["Server — trusted"]
    C[Caddy] --> API[API] --> DB[(DB)]
  end
  P["Parent's browser<br/>trusted after authentication"]
  T <-->|"① pipe ACL + session token"| SV
  SV <-->|"② TLS + pin + device token"| N <--> C
  P <-->|"③ TLS + cookie + CSRF + TOTP"| C
```

Every arrow that crosses a boundary = must have authentication + input validation.

## 3. STRIDE threat model

| STRIDE | Concrete threat | Attacker | CIA | Countermeasure | Test |
|--------|------------------|------------|-----|-----------|---------|
| **S**poofing | Fake server (rogue Wi-Fi, ARP spoofing) | Someone on the LAN | C, I | TLS 1.3 + **SPKI pinning** | Run mitmproxy → the agent refuses |
| S | Fake agent sending false events | Someone holding an old token | I | 15-minute access, rotating refresh, **reuse detection** → revoke the whole token family | Use a refresh twice → both are revoked |
| S | Guessing the parent's password | Anyone | C, I | Argon2id, ≥ 10 characters, 15-minute lock after 5 attempts, IP rate limit, TOTP | Brute-force script → 423/429 |
| S | A display name that is invisible or imitates the system ("OGK", "Hệ thống"), so the child cannot tell who set a rule (NT4) | Anyone who registers | I | `validate_display_name` on the server and on the agent: NFC, only Latin letters (Vietnamese, English), digits, spaces and a few punctuation marks, so no hidden or filler characters and no lookalike letters from other scripts (Cyrillic `ОGК`); a letter or digit required; names that **contain** a reserved word are refused ("OGK Support"), also when spelled with digits that read as letters ("5ys7em", "H3th0ng"). The agent never drops a signed policy because of its display name; it shows "Your parent" instead (T-085) | Register the name U+200B, "OGK", `ОGК` or "Hệ thống OGK" → 422 |
| S | The child fakes the tray to send "unlock" over the pipe | Child | I | The pipe only accepts **requests** (asking for time), not commands; every unlock must be a command **signed by the server** | Send `{"cmd":"unlock"}` over the pipe → ignored |
| **T**ampering | Modifying the policy cache in `C:\ProgramData\OGK` | Child (if they have the rights) | I | ACL: only SYSTEM/Admins can write + **Ed25519 signature** + version anti-rollback | Change 1 byte → `PolicyRejected` |
| T | Turning the clock back to extend time | Child (needs Admin to change the time — but guarded anyway) | I | Count with `monotonic`; the day is determined by server time; time "high-water mark" | Go back 3 h → the quota does not grow |
| T | Renaming game.exe → notepad.exe | Child | I | Compare the **SHA-256** of the executable | Acceptance test F2.1 |
| T | Hiding the owner or the content of a copied program from AppGuard with `icacls` (R1, R2) | Technically skilled child with a recipe | I | Today: Standard account; AppGuard needs no owner for programs outside `%SystemRoot%`; name rules as a second layer. **Residual risk:** a copy under `%SystemRoot%\Tasks` with an unreadable owner stays protected (fail closed), and a file whose content is unreadable cannot be hashed. Planned fix: read the owner and the content with backup semantics (see `docs/specs/T-030.md` §8c) | Windows guide T-030 step 10 (today: the copy is NOT ended) |
| T | Modifying the server DB to fake the audit | Someone with server access | I | Append-only audit enforced by **database triggers** (UPDATE, DELETE of a row younger than 364 days, SQLite `INSERT OR REPLACE` through `recursive_triggers`, PostgreSQL TRUNCATE) + **hash chain** + **anchor**: `ogk_admin verify-audit` prints `anchor to note: seq:hash:date`, the organization keeps it outside the server (cron to a host or immutable store it owns) and passes it later as `--anchor` (T-047). **Residual:** someone who can drop the triggers and rewrites every row from one point to the end (or cuts the tail) is caught only by an anchor recorded before | Change 1 row → `verify_chain()` reports the position; `UPDATE audit_log` → refused; rewritten tail → `verify-audit --anchor` exits 1 |
| **R**epudiation | A parent denies having changed the rules | Parent | I | Audit: who, when, IP, old/new; visible to the child | — |
| **I**nformation disclosure | Eavesdropping on the wire | Someone on the LAN/ISP | C | TLS 1.3; upstream DNS over DoT (`dot_mode`, T-064: `opportunistic` hides the questions from a passive observer; `strict` with a pinned key also resists an active attacker; protects only the agent → resolver hop). DoT hides the DNS question text only: destination IPs, the SNI of the child's own TLS connections, timing, volume and the existence of a DoT session to the resolver remain visible | Wireshark lab L2; L2-DoT (`l2dot`) is pending #69 (not on this branch), until then the manual procedure in `docs/guides/WINDOWS_TESTING.md` |
| I | Downgrade or forged answers when DoT is on (`opportunistic`) | Active attacker on the path to the resolver | C, I | `strict` never uses port 53 for ordinary names; the SPKI pin is checked before the first DNS byte; invalid DoT settings fail closed (`SERVFAIL`, never clear text, except the NT6 names and the exact OGK server name, which still resolve in clear text); `opportunistic` documents that it does not authenticate | `test_t064_strict_never_uses_port_53`, `test_t064_wrong_key_server_receives_zero_dns_bytes`, `test_t064_invalid_dot_config_fails_closed_through_service_startup`; lab `l2dot` (pending #69) |
| I | **IDOR**: parent A reads the report of B's child by changing `child_id` | Another parent | C | The repository always filters `WHERE child.parent_id = :current_user` at the **query layer**; returns 404 | Automated test with 2 accounts |
| S | A PC files a request for a child of another family, or for a sibling not bound to it (NT3) | Someone holding a device token | I | `device_id` only from the token; `child_id` must be bound to that device (table `device_profile`, read in the write transaction itself), otherwise 404 `child_not_bound`; an `eid` already used by another device → 409 `eid_conflict`, nothing revealed (T-048) | `test_nt3_post_request_child_must_be_bound`, `test_nt3_post_request_for_an_unbound_child_is_404`, `test_nt3_eid_of_other_device_is_409` |
| I | IDOR on requests: parent A lists or decides a request of B's child by changing `cid` or `rid` | Another parent | C, I | The request is read by `eid`, `child_id` and the parent's ownership in one query; anything else gets the same 404 (T-048) | `test_nt3_pending_list_idor_404`, `test_nt3_decision_idor_404` |
| T | The parent and the expiry worker close the same request at once, so the child gets both "approved" and "expired" | — (race) | I | Every decision is a conditional `UPDATE … WHERE status = 'pending'`; the loser rolls back, including its command; a late approve after the expiry time → 409 `request_closed` (T-048) | `test_nt3_concurrent_decisions_one_wins`, `test_nt3_expiry_that_loses_the_race_stores_no_command`, `test_nt3_late_approve_is_refused` |
| D | A child or a buggy agent floods the parent with requests | Child | A | Per-device bucket (6 in a row, then 6/minute), at most one pending `more_time` per child, at most 20 pending reports, idempotent by `eid` (T-048) | `test_nt3_post_request_rate_limited`, `test_nt3_pending_wrong_block_cap` |
| D | The answer is lost (PC offline, socket down, ack lost) and the child waits forever | — | A | The command is stored and redelivered by the heartbeat; `request_decided` lives 12 hours; an approval never acknowledged gets one `not_delivered`; an unanswered request expires after 30 minutes (reports: 24 hours) (T-048) | `test_nt3_undelivered_approval_sends_not_delivered_once`, `test_nt3_end_to_end_more_time_expired` |
| E | Approving an `.exe` report opens the door to another program: the child renames some other file to the name just allowed (NT3) | Child | I | The approval only changes (or adds) the **by-name** rule of that exact file name; a **by-hash** rule set by the parent is never touched and keeps winning on the PC. **Residual risk, accepted:** a by-name allow lets another file renamed to that name through, like any by-name rule the parent adds. Approving by hash needs the agent to send `sha256` with the request (a contract change, left to a later task) (T-048) | `test_nt3_allow_app_changes_the_name_rule_never_a_hash_rule`, `test_nt3_approve_wrong_block_allows_app_by_name` |
| I | Account enumeration through registration | Anyone | C | The signup and forgot-password requests always answer the same 202; the handler touches no database; no mail goes to an email that already has an account (T-085) | Register an existing email → 202, no mail |
| I | Server DB leak | Someone with server access | C | AES-256-GCM for email/name/birth year/hostname; key in a separate file outside the DB (`OGK_DATA_KEY_FILE`); session/refresh tokens hashed | Read the DB file → no clear-text data |
| I | The operator (shell on the server) reads children's data | Operator | C | No admin account; the application gives the CLI no children's data; only the `ogk` user reads the DB and key files (mode 600); one Linux account per operator, CLI run through `sudo -u ogk`; sudo log + `operator` in the audit. **Residual:** root or the `ogk` user can still read everything (T-085) | A user without the sudo right runs the CLI → cannot read the DB |
| I | Logs containing personal data | Operator | C | structlog keeps only allowlisted keys (`keep_allowed_keys`, T-050); SQLAlchemy engine with `hide_parameters=True`, so DB error tracebacks hold no values; the email for `ogk_admin unlock-parent` is read from stdin, so it is not in the sudo log | Test that the log contains no email; test that a DB error holds no values |
| I | XSS on the dashboard | Someone injecting a malicious domain into `subject` | C, I | Jinja2 autoescape; CSP `default-src 'self'`; `subject` only allows valid domain-name characters | Send subject `<script>` → 422 |
| **D**enial of service | API spam | Anyone | A | Token-bucket rate limit per IP and per device; 256 KB body limit; pagination | `hey`/`locust` 1 000 rps |
| D | Mass account creation through open registration | Anyone | A | Each account needs a link read from that email's mailbox; 10 signup requests per hour per IP, 50 signup mails a day, 256 KB body limit, `OGK_REGISTRATION=closed` (T-085) | Script → 429 |
| S | Account takeover through password reset: guessing a token, or a forged `Host` header so the link points to the attacker's site | Anyone | C, I | 256-bit token stored as SHA-256 only, 5-minute lifetime, single use; link built only from `OGK_PUBLIC_ORIGIN` (a canonical HTTPS origin, validated at startup); every session destroyed on reset (T-085) | Wrong or expired token → 400; forged `Host` → the link still uses the right origin |
| S | Password reset used to get past TOTP | Whoever reads the parent's mailbox | C, I | The reset changes only the password: TOTP stays enabled, the TOTP failure counter is separate from `failed_logins` and is not cleared, and the confirm creates no session (T-085) | Reset, then log in with the new password only → the TOTP code is still required |
| S | Guessing the 6-digit code with a known password | A child or stranger who knows the password | C, I | 5 wrong codes → 15-minute lock with its own counter, plus 10 requests/minute/IP: at most ≈ 480 tries a day, each matching 3 in 10⁶ ≈ 0.14 % a day. **Residual risk, accepted**: the parent should change a leaked password (T-099) | 5 wrong codes → 423, even for a right code |
| S | A fake page relaying the TOTP code while it is valid | A phisher | C, I | **Residual risk, accepted**: TOTP is not bound to the domain name; WebAuthn is, but it is out of scope (T-099) | — |
| S, D | TOTP turned on with the phone of someone who already knows the password, or wrong codes sent on purpose to lock the second step | A child or stranger who knows the password | I, A | The password is the only condition for turning it on, and a password reset keeps TOTP. **Residual risk:** the parent is not told and needs the operator; the parent resets the password **first**, then the operator runs `disable-totp`. For a locked second step: reset the password and wait at most 15 minutes (T-099) | Turn on → every other session ends, audit row `account.totp_enabled` |
| S, D | Changing the password in the parent's open browser to take over or lock the account | A child at the parent's computer | I, A | The current password is required (a wrong one uses the login's counter and lock); at most 10 attempts an hour per account, because each change can send a mail; a TOTP setup not confirmed yet is dropped; every other session and every unused pairing code is deleted; audit row with the IP; notice mail without a link (T-114). **Residual risk:** someone who already knows the password and has an open session can change it, even with TOTP on; the parent recovers with "forgot password" | Wrong current password → 403, the 5th → 423; after a change → other sessions get 401 |
| S, D | Deleting the account in the parent's open browser, to destroy data or to escape the rules | A child at the parent's computer, someone with a stolen session | I, A | The password is always asked again, and a TOTP or recovery code when TOTP is on; a wrong password counts towards the login lock, a wrong code towards the second step's own lock; CSRF and `Origin`; at most 5 attempts an hour per account; audit row with the IP; notice mail (T-125). **Residual risk, accepted:** someone who knows the password (and has the code, if on) can delete it, and that cannot be undone; the notice does not go through Gmail, so the demo sends none | Wrong password or missing code → 403, no row deleted |
| I | Data left over after an account deletion: the server stops midway, or a PC that was off uploads its old queue | — (fault, power cut) | C | The state of the erasure is in the database and the hourly job finishes it; bindings are removed and histories marked in the first step, so old uploads are refused; a PC gets its signed `deprovision` for up to 30 days (T-125). **Residual risk:** a PC off for longer keeps its local copy; backups hold the data until rotated | Stop after each step, then one retention round → a scan of every table finds no email or name |
| I, D | Downloading another family's child, finding a secret in the file, or using downloads to overload the server | Another parent, a script | C, A | Every query filters by `actor`, 404 when not owned; a fixed list of fields without keys, hashes, signatures or fingerprints; `no-store`; 5 an hour and 1 at a time per account; pages of 1 000 rows; audit row before the first byte (T-125). **Residual risk, accepted:** the password is not asked again, since an open session already shows most of this data on the dashboard; the downloaded file is not encrypted | Another family's child → 404, no audit row; the 6th in an hour → 429 |
| S | Pre-hijacking: an account registered with the victim's email before them, then TOTP enabled so the victim's reset leads nowhere | Anyone | C, I | The email is proven before the account exists: only someone who reads the mailbox can create it (15-minute single-use link). A reset still deletes unused pairing codes and every session, and a login in flight cannot create a session afterwards (`pw_hash` compared in the transaction, T-050), in case the password had leaked earlier (T-085) | Signup request with someone else's email → no account is created |
| D | Denying recovery to the owner: repeated reset requests that kill the link or use up the quota | Someone who knows the email (often the child, on the same IP as the parents) | A | A new request never deletes a live link; one live link per account; the quota only stops new mails. **Residual:** the 20 mails of a day can be used up (T-085) | 20 requests in a row → the owner's link still works |
| I | Account enumeration through the timing of "forgot password" | Anyone | C | The handler only checks the input and puts a job in the background queue (at most 100 jobs); it touches no database, so known and unknown emails take the same path (T-085) | Test: the handler calls no repository |
| D | Mail bombing a parent's inbox with reset requests | Anyone | A | One live link per account (so at most one mail every 5 minutes) and 20 mails per day; 5 requests per minute per IP (T-085) | Script → at most one mail every 5 minutes, 20 per day |
| D | Burning CPU and holding the write lock with bad tokens | Anyone | A | Token shape and a read-only lookup before the Argon2 hash; the token is claimed with a conditional `UPDATE` inside the transaction (T-085) | Bad token → 400, the hasher is not called |
| D | Draining the server's mail quota so nobody can register or reset a password | Anyone | A | Separate quotas per flow (signup 50 mails a day, reset 100 mails a day), so signup spam cannot use up the reset mails; 10 signup requests per hour per IP; audit `mail.quota_exhausted` so the operator can close registration. **Residual:** many IPs can still use up the 50 signup mails of a day (T-085) | Script registering many emails → the 50 mails run out, reset mails are still sent |
| D | Using the server to mail people who never asked (harms the sending account) | Anyone | A | One live link and at most 3 signup mails per address per day; no "you already have an account" mail; link-only content (T-085) | 10 requests for one address → 1 mail |
| D | Bots submitting the registration or forgot-password form | Anyone | A | Hidden `homepage` trap field and a 2-second time trap, answered with the same 202 but no job queued; the pre-session CSRF needs a page load first. **Residual:** a script written for OGK passes both; the quotas still hold (T-085) | Filling the trap field or submitting after 1 s → 202, no mail |
| S | The parent's mailbox is taken over, or the child reads it on a shared phone | Whoever reads the mailbox | C, I | **Accepted** (the mailbox is the root of trust of every reset by email): the reset keeps TOTP, destroys every session and sends a "password changed" mail; 5-minute link; the parent guide advises not to leave the mail app open on a device the child uses (T-085) | Reset → TOTP still required; notice mail sent |
| I | The sending Gmail account is compromised (demo): its Sent folder holds the live links of **every** family | Holder of the App Password, whoever takes over the server or the account | C, I | Dedicated account with 2-Step Verification, held by one member; App Password in a mode-600 file; Sent emptied after each session; App Password revoked and account deleted at the end of the course. **Residual:** for 5 or 15 minutes after each mail, the account holder can use the link first (T-085) | The server refuses to start if the SMTP password file is readable by others |
| D | Gmail files the mails as spam or blocks the sending account (demo) | Google | A | Neutral subject and sender name, link always to `OGK_PUBLIC_ORIGIN` (a host name, not an IP address), no URL shortener, at most 150 mails a day; the pages say to check spam and try again; rehearse the day before; fallback to a local sink by settings only. Not a security failure: a mail that does not arrive leaves the account unchanged (T-085) | Manual test with real Gmail and Outlook inboxes |
| D | The agent cuts the child's network when DnsGuard fails | — (software bug) | A | Supervisor restart < 5 s; the installer restores DNS on uninstall | Kill the module → Internet back in < 5 s |
| D | Server down → the child is locked forever | — | A | Degraded-safe mode after 7 days (PDD §7) | Simulate 8 days offline |
| **E**levation of privilege | The child has Admin rights | Misconfiguration | all | The installer checks: the child's account is **not** in Administrators, warns the parent | — |
| E | Tray commands execute arbitrary actions | Child | I | IPC only has a predefined message set (Pydantic, `extra=forbid`), no `eval`, no file paths from the tray | Fuzz the pipe |
| E | CSRF: a malicious page makes the parent's browser send "unlock" | Malicious website | I | SameSite=Lax + **CSRF token** (synchronizer) for every POST/PUT/DELETE + `Origin` check | Form from another origin → 403 |

## 4. Mapping measures → CIA (summary for the oral defense)

### 4.1 Confidentiality

| Measure | At which layer | Details |
|----------|-----------|----------|
| TLS 1.3 + pinning | 5/6 | Content cannot be read on the wire |
| Data minimization (NT2) | Design | Not collected = cannot leak. eTLD+1 instead of URLs |
| AES-256-GCM for sensitive fields | Storage | Random 96-bit nonce every time; AAD = `table:column:row_id` so ciphertext cannot be "moved" to another row or column; stored as `base64(nonce 12 B ‖ ciphertext ‖ tag 16 B)`; 32-byte key in the file `OGK_DATA_KEY_FILE` (mode 600, different from the lookup key), backed up separately from the DB backups; a value that fails to decrypt gives a 500, the stored text is never returned instead; no key rotation in this version (T-051) |
| Email lookup via HMAC | Storage | `email_hash = HMAC(k_lookup, normalise_email(email))` (NFKC → strip → casefold → NFKC again so that it is idempotent, one function for login, registration and password reset; T-050) to log in without decrypting the whole table |
| Anti-IDOR at the query layer | Application | Not just hiding buttons |
| 90-day retention (hourly job, T-046) + deletion on request | Lifecycle | Data that does not exist cannot leak |
| Agent: DPAPI (machine scope) for the device private key + refresh token | Host | Copying the file to another PC does not allow decryption |

### 4.2 Integrity

| Measure | Details |
|----------|----------|
| **Ed25519** signing of policies and commands | The agent only has the public key → even if the child's PC is reverse-engineered, rules cannot be forged. With HMAC the *secret key sits on the child's PC* → anyone who extracts the key can forge — this is why we switched to digital signatures ([ADR-0002](adr/0002-ed25519-policy-signing.md)) |
| JCS (RFC 8785) | Canonicalizes JSON before signing → no "same content, different bytes" |
| Increasing version + `not_after` for commands | Prevents **rollback** and **replay** |
| SHA-256 of executables | Identifies applications by content, not by name |
| Audit hash chain | Detects modified/deleted rows |
| AEAD (GCM) | Tampered ciphertext → decryption fails |
| `eid` idempotency | No double counting on resend |
| Monotonic clock + server time | Integrity of *time* |

### 4.3 Availability

| Measure | Details |
|----------|----------|
| Offline-first agent | Policy cache, outbox, keeps enforcing |
| Supervisor + SCM Recovery | Module dies → restart; process dies → SCM restart (5 s, 5 s, 30 s) |
| Backoff + jitter | No stampede on the server after an incident |
| Rate limit + size limits | Prevents application-layer DoS |
| SQLite WAL + backup | Reads do not block writes; recovery on corruption |
| NT6 allowlist | Emergency services always reachable |
| Degraded-safe | A broken server does not turn into a "broken PC" |

## 5. Implementation details of the key mechanisms

### 5.1 Password hashing

```python
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

# OWASP 2024+: Argon2id, m=19 MiB, t=2, p=1 is the minimum; the lab uses m=64 MiB, t=3
ph = PasswordHasher(time_cost=3, memory_cost=64 * 1024, parallelism=1)


def verify(stored: str, password: str) -> tuple[bool, str | None]:
    try:
        ph.verify(stored, password)
    except VerifyMismatchError:
        return False, None
    return True, (ph.hash(password) if ph.check_needs_rehash(stored) else None)
```

When the email does not exist, `ph.verify` still runs against a dummy hash → identical response time (prevents account enumeration through timing).

**Second step (TOTP, T-099, optional).** RFC 6238 (SHA-1, 6 digits, 30 seconds), a 160-bit secret under AES-256-GCM (the AAD binds it to that account's row). Codes of the current step ±1 are accepted; `totp_last_step` only increases, so a used code, the enabling one included, never works again. Ten 80-bit recovery codes are stored only as SHA-256 and deleted once used. A right password only creates an `mfa_pending` row (5 minutes, its own cookie); the repository never returns that row as a session, so every present and future route refuses it. A right code gives the row a new id and `csrf_secret`, in the same transaction that uses up the code. Turning it on needs the password; turning it off or renewing the codes needs the password **and** a code, so a child at the parent's open browser cannot turn it on with their own phone or turn it off. With both the phone and the recovery codes lost, the operator runs `ogk_admin disable-totp` after checking who is asking by a means other than email.

### 5.2 Temporary lockout and rate limiting

- Per **account**: `failed_logins ≥ 5` → `locked_until = now + 15 minutes` → 423 Locked (with `Retry-After`); 5 failures in a row lock the account, and a successful login resets the count. The 5th failure already answers 423. The lock is checked again inside the statement that creates the session (`INSERT … SELECT … WHERE` not locked), and a failure during the lock is not counted, does not extend the lock and also answers 423: a burst of guesses that all passed the first check gets 423 for the right password and the wrong ones alike, so it learns nothing. An email with no account is counted the same way, but only in RAM (`UnknownAccountThrottle`, keyed by the email's HMAC; at most 10,000 entries, and a locked entry is pushed out only when every entry is locked), so a 423 does not reveal which emails have an account (T-050). A confirmed signup drops the email's entry from that table, so wrong logins sent before the account existed do not lock the new account (T-085). Wrong TOTP codes have their **own** counter and lockout (`totp_failures`, `totp_locked_until`: 5 wrong codes in a row, TOTP or recovery, → 423 for 15 minutes; a right password does not clear this counter, only a right code does; T-099). Repeating the password while logged in (turning TOTP on or off, new recovery codes) uses the password's counter and lock. A password reset by email and the `unlock-parent` command clear only the password lockout, never the TOTP lockout (T-085).
- Per **IP** (IPv6 counted per /64, since one machine usually holds a whole /64): token bucket of 10 requests/minute for `POST /auth/login`, checked before the body is read; 300/minute for every parent-API request before authentication (enough for a family or office NAT; stops guessing session cookies or flooding the server from one IP); `/enroll` 5/minute; `/token/refresh` 60/minute (enough for ~40 PCs behind one NAT refreshing at once; for both, the limit is checked before the body is read, and a 429 on refresh means the token was not rotated). `/auth/register` has its own bucket of 10/hour (`OGK_SIGNUP_PER_IP_HOUR`), separate from login (a burst of 10, then one more every 6 minutes, because each request can cost a mail); `/auth/register/confirm` 10/minute. One live signup link per address and at most 3 signup mails per address per day (T-085). Password reset: `request` 5/minute/IP; one live link per account (a new request never deletes it, so at most one mail every 5 minutes) and at most 20 mails/day; `confirm` 10/minute/IP (T-085). Server-wide mail quotas, separate per flow: 50 signup mails and 100 reset mails in 24 hours; past a quota nothing is sent, the answer is still 202, and a WARNING and the audit row `mail.quota_exhausted` are written (T-085).
- Per parent **session**: 60 requests/minute per session, taken right after the session is recognised and before the CSRF check (T-050). Both the IP and the session buckets live only in the RAM of one process.
- Per **password-hash queue**: one Argon2id call takes ~64 MiB, so only 2 run at once. When 16 calls already wait, `POST /auth/login`, `/auth/register/confirm` and `/auth/password-reset/confirm` answer 503 `server_busy` with `Retry-After: 5` before hashing (after the rate-limit and CSRF checks), instead of queueing without bound (T-085 D6). `POST /auth/change-password` and the TOTP routes that ask for the password again give the same 503, from the hash call itself (T-099, T-114). Every hash call checks again just before it queues, so this is a hard cap: a burst that passed the route's check together still cannot queue more than 16.
- Per **device** (by the token's `device_id`, not by IP, since many PCs can share one NAT): heartbeat 12/minute, burst 6 (the agent retries every 10 s while its WebSocket is down, so 2/minute was too strict); `GET /policy` 6/minute, burst 3 (its own bucket, so a download never costs a heartbeat); child requests `POST /requests` 6/minute, burst 6 (T-048); `GET /notices` 6/minute, burst 3 (T-108); events 10/minute, burst 10, plus at most 60 000 accepted events per device per UTC day (429 `event_quota_exceeded` until midnight, one audit row `device.event_quota_exceeded` per day): the bucket bounds how often a device uploads, the quota how much it can store on the shared server. Upper bound: one stolen device token can store at most 60 000 × 90 ≈ 5.4 M rows over the 90-day retention window (automatic deletion is T-046), until the parent removes the device (the token is revoked).
- Note behind a reverse proxy: the real IP is taken from `X-Forwarded-For` **only when** the request comes from Caddy (127.0.0.1) — otherwise an attacker sets the header themselves to dodge the rate limit. If the real proxy is not in `OGK_TRUSTED_PROXIES`, every client shares one bucket: the first `X-Forwarded-For` from an untrusted peer logs one WARNING `forwarded_for_untrusted_peer` (no address), unless the peer is the header's right-most untrusted hop (Uvicorn's `--proxy-headers` already replaced the peer with the client's address, the correct setup) (T-085).

### 5.3 Device tokens

| Token | Lifetime | Stored on the agent | Stored on the server |
|-------|-----|-------------|--------------|
| Access (JWT EdDSA: `sub=device_id`, `aud=ogk-agent`, `exp`, `jti`) | 15 minutes | RAM | No (stateless) + revocation list `device.status` checked on every request (cheap, 30 s cache) |
| Refresh (256 random bits) | 30 days, rotated on every use | DPAPI | `SHA256(token)`, `family_id`, `used` |

Reuse detection: a refresh already `used=true` is sent again → the thief and the real owner are using it in parallel → **revoke the whole `family_id`**, mark the device as needing re-pairing, notify the parent.

### 5.4 Signing and verifying policies

```python
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from ogk_core.protocol.canonical import jcs  # RFC 8785


def sign_policy(sk: Ed25519PrivateKey, body: dict, kid: str) -> dict:
    return {"body": body, "alg": "Ed25519", "kid": kid, "sig": b64e(sk.sign(jcs(body)))}


def verify_policy(pinned: dict[str, Ed25519PublicKey], doc: dict, current_version: int, child_id: str) -> dict:
    pk = pinned.get(doc["kid"]) or raise_(PolicyRejected("unknown_kid"))
    pk.verify(b64d(doc["sig"]), jcs(doc["body"]))  # raises InvalidSignature
    b = doc["body"]
    if b["child_id"] != child_id:
        raise PolicyRejected("wrong_child")
    if b["version"] <= current_version:
        raise PolicyRejected("rollback")
    return b
```

Server private key: a `0600` file or an environment variable, never committed (pre-commit `detect-secrets`). Key rotation: publish a new `kid` in the policy (the agent pins at most 2 keys).

### 5.5 Anti-IDOR at the query layer

```python
class ChildRepository:
    async def get_owned(self, child_id: UUID, actor: Actor) -> Child:
        stmt = select(ChildRow).where(ChildRow.id == child_id)
        if actor.role == "parent":
            stmt = stmt.where(ChildRow.parent_id == actor.id)
        elif actor.role == "child-view":
            stmt = stmt.where(ChildRow.id == actor.child_id)  # T-084: ChildRow.id.in_(actor.allowed_child_ids), the children this device may serve (the service asks for the one child at the keyboard, derived from the tray's OS session)
        else:
            raise NotFound()  # T-085: no admin bypass; the operator gets no children's data through the app
        row = (await self.s.execute(stmt)).scalar_one_or_none()
        if row is None:
            raise NotFound()  # 404, not 403 — does not reveal that child_id exists
        return row.to_domain()
```

There is **no** `get(child_id)` function without an `actor` → developers (and coding agents) cannot forget the check. This is "secure by construction".

**PC + child (`GET /notices`, T-108).** A `child-view` actor carries only the child's id, so the repository also takes the PC id from the token and checks the PC ↔ child binding in the same transaction as the query. A child not bound to the PC always gets the same 404 `child_not_bound`. On a shared PC, notices about the PC start when the child was bound to it, so a new child does not see an earlier user's events. The `seq` number never leaves the server: its gaps would show other families' activity. Residual risk: siblings sharing a PC both see that PC's notices; they describe the PC, not who did it.

### 5.6 CSRF

Synchronizer token: each session has a `csrf_secret`; templates embed `<meta name="csrf-token">`; HTMX sends the `X-CSRF-Token` header via `hx-headers`; the `current_parent` dependency (shared by every parent route, T-050) compares in constant time with `hmac.compare_digest` for every method ≠ GET/HEAD/OPTIONS and checks that `Origin` (or `Referer` when there is none) equals `OGK_PUBLIC_ORIGIN`; otherwise 403 `csrf_failed`. The session is checked first, so a request without a session always gets 401. The real dashboard pages (T-104) embed the session's `csrf_secret` in the `<meta>` of a `no-store` page; they are `GET` only and write nothing, and `GET /api/v1/auth/session` gives the same token to other clients. `POST /web/prefs/locale` changes the account only with the session's token and `Origin`; the pre-session token of an anonymous page (`/complete-signup`, `/reset-password`…) only sets the `ogk_lang` cookie, even in a browser that has a session. With that token the route does not check `Origin`: the pages opened from a mailed link are `no-referrer`, so their form post without JavaScript carries `Origin: null`; the token is still bound to the `__Host-ogk_pre` cookie. Any session cookie value costs a database lookup, so this route and `/login` take from the 300/min/IP bucket before looking it up (§5.2). `/login` does the same for a `__Host-ogk_mfa` cookie, one token per request (T-112). `/login?next=` accepts only dashboard pages, so it is no open redirect. Agent routes use a Bearer token, not a cookie, so they have no CSRF check.

**Before login** there is no session. The login form (T-050) uses a pre-session token with `purpose` `login`, issued by the `/login` page; `POST /auth/login` checks the token and `Origin` before reading the body, and on success clears the `__Host-ogk_pre` cookie and issues a new session with its own `csrf_secret` (a session cookie the browser sent is never reused, which prevents session fixation). Registration and forgot password (T-085): the four pages `/register`, `/complete-signup`, `/forgot-password`, `/reset-password` set the cookie `__Host-ogk_pre` (random nonce; `Secure; HttpOnly; SameSite=Strict; Path=/`, 1 h) and embed the token `issued.HMAC-SHA256(csrf_key, purpose|nonce|issued)`, where `issued` is the server's monotonic time when the page was served and `purpose` names the form (a token for one form is not accepted by another). The POST recomputes it and compares with `hmac.compare_digest`, refuses a token older than 3600 s, and checks `Origin`/`Referer`: the `Origin` must equal `OGK_PUBLIC_ORIGIN`, the same value the mailed links are built from. The two forms that send mail use `issued` as a time trap (a submit less than 2 s after the page was served is dropped silently). `csrf_key` is generated at startup and kept only in RAM (a restart expires the pages that are open). After registration the new session gets its own `csrf_secret`.

### 5.7 Security headers (app and Caddy)

```caddy
header {
  Strict-Transport-Security "max-age=31536000"
  Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'"
  X-Content-Type-Options nosniff
  Referrer-Policy no-referrer
  Permissions-Policy "camera=(), microphone=(), geolocation=()"
  -Server
}
```

The app sends these headers itself too, on every HTTP response including the 500 page (T-124, `infra/security_headers.py`), plus `X-Frame-Options: DENY` for browsers that do not know `frame-ancestors`; a mistake in the Caddy configuration therefore does not remove the protection. Caddy's `header` block overwrites the app's values, so each header reaches the browser once; a test compares the two. HSTS is sent only when `OGK_PUBLIC_ORIGIN` is https. Caddy's block is still needed for the error page Caddy serves while the app is down.

**The session cookie** is named `__Host-ogk_sid` (T-124): the browser refuses a cookie of that name from another subdomain or over plain HTTP, so nobody can plant their own session in a parent's browser.

Self-host HTMX/Alpine/Chart.js (no CDN) → matches the CSP and the "no data sent to third parties" principle (a CDN also sees the parent's IP and Referer).

### 5.8 Local protection on the child's PC

```powershell
# installer: data folder ACL — only SYSTEM and Administrators can read or write (T-084: no "Users" entry,
# because on a shared PC a Standard child account would otherwise read a sibling's policy, outbox, rule log and profiles.json;
# the tray gets everything it shows over the named pipe)
# /grant:r does not remove a grant that already exists, so an upgrade from the old ACL must remove "Users" explicitly
icacls "C:\ProgramData\OGK" /inheritance:r /remove:g "Users" "Authenticated Users" /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" /T
icacls "C:\ProgramData\OGK\secrets" /inheritance:r /grant:r "SYSTEM:(OI)(CI)F"
# Service recovery
sc.exe failure OGKService reset= 86400 actions= restart/5000/restart/5000/restart/30000
```

The named pipe is created with a security descriptor: SYSTEM full, `INTERACTIVE` read/write only (cannot create instances) → no other process can "grab the pipe name" before the service (pipe squatting). The service derives the client's session from its PID (`GetNamedPipeClientProcessId` → `ProcessIdToSessionId`) and never trusts a session number the client reports (T-084: on a shared PC the pipe accepts one tray per interactive session, so "the active session" is no longer the only valid one; what matters is that the session is derived from the OS).

### 5.9 Abuse prevention (the product could be misused to monitor adults)

- No hidden mode: tray missing → the service stops enforcing and sends the `tray_unavailable` flag.
- The "What my parents changed" screen is always available.
- The installer shows the computer's user an explanation screen + a checkbox "I am the parent/legal guardian of this device's user".
- `README`/`PRIVACY.md` state the lawful scope of use clearly.

### 5.10 Audit log integrity (T-047)

- **Two lines of defence.** Database triggers refuse `UPDATE`, `DELETE`, SQLite `INSERT OR REPLACE` and PostgreSQL `TRUNCATE`; if someone drops them, the hash chain `hash = SHA256(prev_hash || JCS(row))` shows the first edited row. `verify-audit` also reports a dropped trigger by name (exit 1).
- **SQLite `INSERT OR REPLACE`** fires the DELETE trigger only with `PRAGMA recursive_triggers=ON`, which the server sets on its own connections. Another SQLite writer (a manual `sqlite3` shell) does not, so it can replace a row; the chain then shows the break at the next `verify-audit`.
- **The chain has no key.** Someone who can write the database can rewrite every row from one point to the end with new hashes. Only an anchor (`seq:hash:date` printed by an earlier `verify-audit`) kept **off the server** catches that, and only for rows up to that `seq`.
- **1-year pruning (T-046).** The `DELETE` trigger lets a row go only once it is older than 364 days by the database clock; the retention job deletes rows older than 365 days, oldest first, never the newest row, and appends a chained `audit.retention_pruned` row `{through_seq, through_hash, rows}`. `verify_chain` then accepts a first row other than genesis only if its `prev_hash` equals the newest anchor row's `through_hash`; cutting the head without such a row shows as `bad_genesis`, and an anchor row that does not parse counts as none (fail closed). There is no `seq == through_seq + 1` check, because PostgreSQL sequences can leave gaps; the hash link already ties the first row to the pruned prefix. An external anchor whose row was pruned is reported as "pruned by retention" only when the date noted with it (outside the server) is more than 364 days old: the database's own `audit.retention_pruned` row is never trusted for that, since someone who can drop the triggers could forge it (security review M2). An anchor without a date, or a younger one, whose row is gone is a mismatch (exit 1). Residual: the hourly job's step fails, logged as `retention_step_failed`, when the server's clock runs far ahead of the database's.
- **`chain_valid` on a page** checks only the shown rows and the rows just before and after them in `seq`. The chain is shared by all families, so tampering with a neighbouring row of another family also shows as "not intact" on this family's page; a row far from the shown ones is checked only by `verify-audit`. The page text must say that the log may have been altered near these rows, not that this family's data was changed (UI text: T-077).
- **`seq` is one counter for the whole server**, so the gap between two of a family's rows tells roughly how many rows other families wrote meanwhile. Accepted: it reveals a count, no content; hiding it would need one chain per family.
- **A row that no longer loads** (a float, text that is not JSON, a timestamp that does not parse: values `append` never writes) is reported as `hash_mismatch` at its `seq`, on the page as `chain_valid = false`; the value is never printed.
- **Deployment.** Run the T-047 migration with the server stopped: building the `(target, seq)` index and the triggers holds the database write lock. PostgreSQL is not tested live yet; dropping `audit_log` there leaves the function `audit_log_refuse_change()` behind.

## 6. Security review checklist (used by the `security-auditor` agent)

- [ ] Every write endpoint has CSRF (dashboard) or Bearer (agent), never both on the same route.
- [ ] Every query by `child_id`/`device_id` goes through a repository with an `actor`.
- [ ] No logging of tokens, passwords, emails, or `subject` at INFO level.
- [ ] Every input Pydantic model has `extra="forbid"` and length limits.
- [ ] Every display name shown to the child goes through `validate_display_name` (T-085).
- [ ] Links sent by email are built only from `OGK_PUBLIC_ORIGIN`, never from the `Host` header; `OGK_PUBLIC_ORIGIN` is validated at startup (T-085).
- [ ] Notification mails (for example "password changed") contain no link (T-085).
- [ ] Mail goes only through the configured SMTP server; Gmail only in the demo (the only third-party exception, `PRIVACY.md`); tests and CI use only `FakeMailSender` (T-085).
- [ ] Every form that sends mail has per-address and per-flow quotas, a hidden trap field and a time trap; no mail goes to someone who did not ask, other than the signup link (T-085).
- [ ] The agent never drops a signed policy only because its display name is invalid; the name is replaced by a localised fallback (T-085).
- [ ] No `admin` branch remains in repositories or use cases; login refuses a role other than `parent` (T-050, T-085).
- [ ] No `verify=False`, no `ssl._create_unverified_context`.
- [ ] No comparing secrets with `==` (use `hmac.compare_digest`).
- [ ] No `random` for secrets (use `secrets`).
- [ ] No string-concatenated SQL.
- [ ] No new fields in the event schema.
- [ ] No calls to external services (telemetry, CDN, Google fonts…).
- [ ] No secrets in the repo (`detect-secrets` clean).
