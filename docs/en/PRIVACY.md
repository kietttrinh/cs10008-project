<!-- source: PRIVACY.md sha256: a34d3567065166e1752e6cd7e479c9bf38f9ef45a2ed80092c578f5650950ebf — update this file whenever the source changes -->
# PRIVACY.md — What data OGK collects, why, for how long, and who can see it

> Principle: **a field whose purpose cannot be explained must not exist.** Every change to these tables must be approved in a PR labelled `privacy` (the coding agent is configured to refuse adding fields without updating this file).
>
> Rows tagged *(T-084)* describe data of the approved multi-profile design in `docs/specs/T-084.md`; it exists only once the design is implemented.
>
> Basis: Decree 13/2023/NĐ-CP on personal data protection — children's data is processed with the consent of the parent/guardian (recorded at the device pairing step). Data lives only on a server operated by the family/school; **it is never sent to any third party**. The project's **only** exception, decided by the whole team: in the **demo**, the parent's signup and password-reset mails are sent through Gmail (see "Sending mail through Gmail" in section 2); children's data is never in these mails. The parent's own account data (email, display name, password hash, language) is processed to provide the account the parent registered for, with their consent when they create it; the organization or company that operates the server is responsible for the data on that server.

## 1. Usage events (table `usage_event`)

| Field | Example | Purpose | Retention | Who can see it |
|--------|-------|---------|--------------|-------------|
| `ts` | `2026-10-27T09:15:00Z` | Draw daily/weekly charts; determine the time slot | 90 days, deleted automatically | The child's parent; the child ("What I used today" screen) |
| `device_id` | UUID | Distinguish PCs when the child has several; send commands to the right PC | 90 days (events); until the device is removed (device table) | Parent; child |
| `child_id` | UUID | Attach the event to the right child (1 parent : n children) | 90 days | Parent; that child |
| `type` | `blocked_domain` | Classify the activity (9 fixed values) | 90 days | Parent; child |
| `subject` | `youtube.com` / `minecraft.exe` | Top 10 apps/sites; explain a block. **Only the application name or the registrable domain (eTLD+1), no URL, no window title** | 90 days | Parent; child |
| `duration_sec` | `1260` | Compute total time; for `domain_query` it is an *estimate of active seconds in that hour* (number of minutes with queries × 60) | 90 days | Parent; child |
| `policy_id` | UUID | Know which rule the event happened under (explains "why was this blocked" — NT4) | 90 days | Parent; child |
| `eid` *(transport metadata)* | UUIDv7 | Deduplication key when resyncing after a network outage; **contains no personal information** | Same as the event | Not displayed |

## 2. Accounts and devices

| Field | Purpose | Protection | Retention | Who can see it |
|--------|---------|--------|----------|--------|
| Parent email | Login | AES-256-GCM + HMAC for lookup | Until the account is deleted | The parent themselves; the operator, through the server CLI (only when providing support) |
| Parent's display name (`parent.account_name_enc`, e.g. "Mẹ") | Tell the child who set a rule / locked the PC (NT4: "Rule set by **Mom**") **without revealing the email or the id** | AES-256-GCM | Until the account is deleted | Parent; child |
| Command issuer (`command.created_by`) | Know who sent a lock / add-time command (NT4, accountability) | Internal account id (not the email); NULL once the account is deleted | Same as the command | Not displayed (the child only sees the display name above) |
| The child's signed rules on the server (table `policy`: quotas, 7×48 schedule, per-category budgets, allowed or blocked applications (name, hash) and domains, category verdicts, SafeSearch level, the parent's display name in `set_by`, the publisher `created_by`) | Send the signed rules to the child's PC (`GET /policy`); know which rule an event happened under (NT4). Every edit by a parent is a new version; old versions are never modified. About every 4 days the server also stores a renewal version with exactly the same rules so the policy does not expire (F4.7); a renewal is not audited | Ed25519 signature (tamper-evident); `created_by` is an internal account id, not the email | Latest version: until the child is deleted. Older versions: 90 days after a newer version replaced them (matches event retention), then deleted automatically (planned for T-046, not coded yet: until then the older versions stay in the table) | Parent; child (the rules on their PC and the change log) |
| Password hash | Authentication | Argon2id (irreversible) | Until the account is deleted | Nobody |
| Parent login session (`session`: SHA-256 of the session id, account id, expiry time, the session's CSRF secret) | Keep a parent logged in for 12 hours on one device; CSRF protection for every write (T-050) | Only the SHA-256 of the session id is stored (only the cookie holds the id); the CSRF secret is random and different for each session | 12 hours. Logout deletes the row at once; an expired row is deleted when its cookie is sent again or at the parent's next login (no periodic clean-up job yet) | Nobody |
| Failed-login counter (`parent.failed_logins`, `parent.locked_until`) | Lock login for 15 minutes after 5 wrong passwords (04 §5.2) | No encryption needed (one number and one time) | Back to 0 after a correct login; the operator can unlock with the CLI (`unlock-parent`) | Nobody |
| TOTP secret | Two-factor authentication | AES-256-GCM | Until 2FA is turned off | Nobody |
| Child's display name | Shown on the dashboard | AES-256-GCM | Until the child is deleted | Parent; child |
| Parent's UI language (`parent.locale`: `vi`/`en`) | Show the dashboard in the chosen language on every device | No encryption needed (not sensitive) | Until the account is deleted | The parent themselves |
| Child's year of birth | Choose the age preset (6–11, 12–15) — **the date of birth is not stored** | AES-256-GCM | Until the child is deleted | Parent |
| Device fingerprint | Recognize paired devices, prevent duplicate pairing | `SHA256(MachineGuid ‖ salt)` — MAC/serial not stored | Until the device is removed | Not displayed |
| Machine name (hostname) | The parent recognizes "Laptop của An" (An's laptop) | AES-256-GCM | Until the device is removed | Parent |
| Device public key | Device authentication | Public by nature | Until the device is removed | Not displayed |
| Refresh token hash | Device session | SHA-256 | 30 days | Nobody |
| Pairing code hash (`enroll_code`) | Pair a new device with the right child, or add another child to a paired PC | SHA-256 (the code itself is not stored) | Valid 10 minutes, single use; deleted with the child | Nobody |
| Signup request (`signup_request`: encrypted email, HMAC of the email, token hash, language, creation, expiry, use times) | Check that the person registering can read that mailbox before the account is created, so nobody can register with someone else's email (T-085) | Email: AES-256-GCM, looked up by HMAC; token: SHA-256 only | The link expires after 15 minutes and works once; the encrypted email is removed as soon as the link is used; the row is kept 24 hours after creation (to count the limits of 3 mails per address and 50 mails per day), then deleted within the following day, with the encrypted email if the link was not used | Nobody |
| Password reset token (`password_reset`: token hash, creation, expiry, use times) | Let the parent reset their password through an emailed link (T-085) | SHA-256 only (the link itself is not stored on the server) | The link expires after 5 minutes and works once; the row is kept 24 hours after creation (to count the limit of 20 mails per day), then deleted within the following day | Nobody |
| Last time the device was seen (`device.last_seen`) | "Device silent for N minutes" alert | No encryption needed (a timestamp) | Overwritten at each heartbeat; deleted with the device | Parent |
| Policy version running on the device (`device.last_policy_version`) | Detect a device stuck on an old policy | No encryption needed (a number) | Overwritten at each heartbeat; deleted with the device | Parent |
| Agent version (`device.agent_version`) | Support: know which build is installed | No encryption needed | Overwritten at each heartbeat; deleted with the device | Parent |
| Warning flags of the last heartbeat (`device.last_flags`, e.g. `clock_tamper`, `tray_unavailable`) | Tell the parent when the PC clock was changed or the tray was closed | Fixed codes only, no content | Overwritten at each heartbeat, no history; deleted with the device | Parent (the flags come from the child's own PC) |
| *(T-084)* Device owner (`device.parent_id`) | A PC belongs to the parent who paired it, so removing one child never removes the PC or a sibling's data | Internal account id | Until the device or the account is removed | Not displayed |
| *(T-084)* Pending removal of a child from a device (`device_removal`: `device_id`, `child_id`, `created_at`, the id of the last command sent, `done_at`) | Make sure a PC deletes a child's local data after an unbinding or a deletion, even when the PC was offline, through a signed command | Internal ids only | Until the PC reports the clean-up done (done rows are deleted by the daily retention job), or until the device is revoked; a new bind of the same child deletes a pending row at once | Parent |
| *(T-084)* Link between a device and a child (`device_profile`: `device_id`, `child_id`, `created_at`) | Several children can use one PC and one child can use several PCs; checks that an event or command names a child that really uses that PC. **Contains no Windows account name or SID** | Internal ids only | Until the child, the device or the link is removed | Parent |
| *(T-084)* Child targeted by a command (`command.child_id`) | A lock, extra-time or purge command acts on one child only (part of the signed command) | Internal id | Same as the command | Not displayed |

**Temporarily, until T-051 is done:** the email, the parent's display name, the child's display name and the child's birth year are stored **in clear text** in the database, not yet encrypted with AES-256-GCM as the "Protection" column says. Passwords are still hashed with Argon2id, and emails are looked up by HMAC-SHA256 with a separate key kept outside the database (`OGK_LOOKUP_KEY_FILE`, T-050). Every write of these fields goes through one encryption layer (`FieldCipher`), so T-051 only has to swap that layer and migrate the existing rows.

To enforce rate limits (04 §5.2), the server keeps **in RAM** (never written to disk, lost on restart): client IP addresses (IPv6 counted per /64 block) and the hashed session id of a logged-in parent, each only until its counter has refilled (at most 1 minute after the last request of that IP or session; the entry is removed at the next request the server receives); and the HMAC of emails **without an account** that were tried with a wrong password (so an unknown email is locked like a real one and nobody can probe which emails are registered). This email-HMAC counter does not expire with time, because then it would differ from a real account's counter (stored in the database) and reveal which emails are registered: it is kept until the server restarts, or pushed out when the table is full (at most 10,000 entries, the oldest unlocked entry first).

The heartbeat (about once a minute) also sends `state`, `used_today_sec`, `budget_used`, `outbox_len`, `mono_uptime_sec` and `wall_clock_skew_sec`: the server validates them, then drops them; they are **not stored**. Daily usage is computed from events (§1). When the `clock_tamper` flag is newly raised, the server appends one audit row `device.clock_tamper_detected` (no clock skew, no IP; §4).

The `ogk_lang` cookie (`vi`/`en`, 1 year) only stores the language choice on the login page; it is not used for tracking.

The `__Host-ogk_pre` cookie (a random value, 1 hour) is only used against CSRF on the pages used before login: the login page (T-050) and the four pages of T-085 (registration, finishing registration, forgot password, new password); it is deleted once login or registration succeeds. The time the page was served (used to stop bots that submit too fast) is inside the page's token and stored nowhere else. The session cookie `ogk_sid` (`HttpOnly; Secure; SameSite=Lax`, 12 hours) only holds a random session id. No cookie is used for tracking.

There is no self-service account deletion yet (T-085): an account and its data are kept until the server operator deletes them. Deletion has two steps: first every child profile is removed from the PCs, so each PC cleans up its local data and acknowledges; then the account and its data on the server are deleted, once every PC has acknowledged or has not connected for 30 days (T-046, T-084). The server's technical logs contain no email, password, display name or `subject`: the application log keeps only the keys of an allowlist (internal ids, error codes, counts; the `keep_allowed_keys` filter), and database error messages in tracebacks carry no statement values. Only uvicorn's access log records each request's client IP address, method, path (which can hold a child's or device's internal id) and status code; the operator can turn it off with `--no-access-log`. All logs are kept according to the operator's log rotation.

When a parent registers or asks for a password reset (T-085), their email address and the link (signup: 15 minutes; reset: 5 minutes; single use) go through an SMTP server: Gmail in the demo (below), the operating organization's mail server in a real deployment. The email contains no child data and no IP address. Then, like any email, the message also passes through the parent's own mailbox provider (for example Gmail or Outlook, chosen by the parent when they registered with that address). The "password changed" mail, and the "two-step verification turned off" mail (when the operator turns it off at the parent's support request), hold only the time and the operator's contact, no link. The server sends no other mail (no "you already have an account" mail, no marketing).

**Sending mail through Gmail (only in the course demo; the only third-party exception).** In the demo, the signup and password-reset mails are sent through Google's SMTP server (`smtp.gmail.com`), from a Gmail account that the team created for the project and uses for nothing else.
- *Reason:* a lab machine cannot deliver mail to real inboxes (Internet providers block outbound port 25, and mail from a home address is treated as spam). Without Gmail the parent never receives the link on their phone, so they cannot register or reset their password.
- *Data sent:* the parent's email address, the link (with a single-use token that expires after 15 minutes for signup, 5 minutes for a reset), the time of sending and the language of the mail. No child data, no IP address, no password.
- *Who can read it:* Google; the parent's own mailbox provider; the team member who holds the sending Gmail account (Gmail keeps a copy of every mail in its Sent folder).
- *Protection:* the account uses 2-Step Verification and is held by one member; the App Password is only in a file that only the server can read; at most 50 signup mails and 100 reset mails per day.
- *Retention:* the Sent folder is emptied after each test or demo session; the App Password is revoked and the Gmail account deleted at the end of the course. A link stops working after its lifetime or after one use, because the server keeps only a hash of the token. Mails in the parent's own mailbox are managed by the parent.
- *Real deployment:* the operating organization's mail server, not the team's Gmail account.

## 3. Child requests (table `child_request`)

| Field | Purpose | Retention | Who can see it |
|--------|---------|----------|--------|
| `kind` (`more_time` / `wrong_block`) | NT3 — the child has a voice | 90 days | Parent; child |
| `subject` (blocked domain/application) | The parent knows what the child is appealing | 90 days | Parent; child |
| `minutes` | Number of extra minutes requested | 90 days | Parent; child |
| `reason` (one of `homework` / `unfinished` / `other`, only for `more_time`) | Why more time is requested — **the child picks from a list and types no text**, so no free-form text is collected | 90 days | Parent; child |
| `device_id` | Know which device receives the extra time when the parent approves | 90 days | Not displayed |
| `eid` *(transport metadata)* | UUIDv7 generated by the agent — prevents duplicate requests when resent after a network loss; **contains no personal information** | Same as the request | Not displayed |
| `status`, `decided_at` | Feedback to the child | 90 days | Parent; child |

## 4. Audit log (table `audit_log`)

| Field | Purpose | Retention | Who can see it |
|--------|---------|----------|--------|
| `ts`, `actor_id`, `actor_role`, `action`, `target` | Two-way transparency (NT5), accountability | 1 year (longer than events because it is evidence of rule changes; contains no usage data) | Parent; **the child can see changes to their own rules**; the operator (through the CLI) |
| `ip` | Detect unusual access to the parent account; record where a parent created a pairing code (`device.enroll_code_issued`) and a child profile (`child.created`), where a device was paired (proof of consent `consent_recorded`, Decree 13/2023) and where a suspected device-token theft came from (`token_reuse_detected`); **not** recorded when an account is created (`parent.registered` leaves `ip` empty, T-085) | 1 year | Parent; the operator, through the CLI (the child does not see IPs) |
| `old_value`, `new_value` | Know how the rule changed | 1 year | Parent; child |
| `prev_hash`, `hash` | Detect modified/deleted log entries | 1 year | Not displayed |

The `device.clock_tamper_detected` row is written by the system when the child's PC reports that its clock was changed: it holds only the device id and the time (no clock skew, no IP), at most 1 row per hour per device. Like every audit row it is kept 1 year, even after the device is removed. The child is meant to see it together with the changes to their own rules (NT5); no tray or audit-page screen shows it yet, so until a task delivers that the child cannot see what is reported.

The `device.event_quota_exceeded` row is written by the system when a PC has had more than 20 000 events accepted in one day (server UTC day; about 300 a day is normal), i.e. a broken agent or a device token used to upload fake data (T-040): it holds only the device id and the time (no event, no IP), at most 1 row per day per device. Events past the cap are **not stored**. Like every audit row it is kept 1 year, even after the device is removed, and no screen shows it yet (as for the row above).

The `policy.quota_updated` and `policy.schedule_updated` rows are written when a parent edits the rules (T-020): each holds the old and new quota or schedule grid, the parent's account id and IP, and the new version number. Like every audit row they are kept 1 year even after the child is deleted, because they are the evidence of who changed the rules and when (NT5). The IP is kept for the same reason as the `ip` column above: to notice a stranger using a parent account to change the rules. The child can see these rows but not the IP.

*(T-084, T-094)* The `device.deprovisioned` row will be written by the system when the server revokes an idle PC, that is a PC with no child profile left whose every signed `deprovision` command has the result `done`, or that has been idle for 30 days (T-084 §3.10). No heartbeat revokes a device. It holds only the device id and the time (no IP, no usage data), one row per device. Like every audit row it is kept 1 year, even after the device is removed; the parent can see it.

The `child.created` row (T-050) is written when a parent creates a child profile: the parent's account id and IP, the child's id, the age group (`age_preset`) and the number of the first policy version; **no name and no birth year** of the child. The `device.enroll_code_issued` row (T-050) is written when a parent creates a pairing code: the parent's account id and IP, the child's id, when the code expires and the version of this document the parent read before consenting (`consent_version`, Decree 13/2023); **not the pairing code**. The child sees both rows but not the IP. A successful login is **not** written to the log, so the parent's login times and IPs do not end up in a log the child can partly see.

For actions run through the server CLI, the audit records `actor_role = system` and the operator's Linux user name (`operator`, with `via = "cli"`), so it is known who is responsible (T-085). The two commands that exist write `device.revoked` (revoke a device) and `account.unlocked` (unlock a parent's login; it only clears the wrong-password counter and never touches the child's PC). `list-devices` only prints the id, status and last-seen time of each device and writes no log row. There is no admin account.

When the server has used up a daily mail quota, the audit records one `mail.quota_exhausted` row (`actor_role = system`) with only the flow (signup or reset), so the operator knows; the row holds no email and no IP (T-085).

IPC `PolicyChanges` and the child view of the audit page show only signed policy changes and the display name (`actor_display`); no IP, e-mail or extra usage data.

## 5. Data that stays only on the child's PC

| Data | Purpose | Retention |
|---------|---------|----------|
| Latest signed policy of **each child** bound to this PC (`policies\<child_id>.json`) and its anti-rollback floor (`<child_id>.floor`) | Keep working while offline; several children can use the PC, each with their own rules | Until a new policy arrives; removed for a child when the child is unbound or the PC is uninstalled |
| *(T-084)* Account-to-child mapping (`profiles.json`: Windows account SID → `child_id`) | Know which child's rules apply when a Windows account is at the keyboard. **Never sent to the server, never written to any log, readable only by SYSTEM and Administrators**; the account name is not stored at all | Removed when the profile is unbound or at uninstall |
| *(T-084)* Counters per child (`state.json`: day, used seconds, category budgets, and the other fields the agent already keeps there — trusted-time anchor, warning state, extra minutes, the name of the parent who locked, schedule override) | Keep the daily quota correct across reboots and when children switch accounts. A `purge` does not reset them (that would grant free time) | Until the child is unbound or the PC is uninstalled |
| Per-program usage ledger for today (`state.json`), with the executable file name, category code and seconds used today, up to 100 entries | Shown to the child in the tray (“What I used today”). Until the account-to-child mapping exists (T-084), whichever Windows account is at the console can see it, so the PC should be used by one child only. Never sent to the server or written to a log or the status file. The `state.json` file is readable only by SYSTEM and Administrators once the installer hardens the data folder (T-060/T-053); until then other local accounts may be able to read it | Cleared at the day change and by `purge` (counters are kept). *(Planned: when the child is unbound, T-084, and at uninstall, T-060; until then the development removal script keeps the file.)* |
| *(T-084)* Clean-up marker (`deprovision.json`: the `child_id`s being removed, whether the whole PC is being unpaired, the start time) | Finish removing a child's data even after a crash or reboot, and never re-activate a child that is being removed | Deleted as soon as the clean-up is complete |
| *(T-084)* Previous value of the Windows fast-user-switching setting (saved by the installer) | Restore the PC's setting at uninstall; machine-wide, not per child | Until uninstall |
| Event outbox (`outbox.sqlite3`, WAL/SHM files, and quarantined copies) | Sync events once the network is back | Queue capped at 50,000 events. Each event is deleted when the server confirms it. A `purge` clears the queue and quarantined copies *(T-084: every row carries its `child_id`, and a `purge` for one child deletes only that child's rows)* |
| Used command IDs and expiry times (`seen_commands.json`) | Prevent replay of signed commands. The file holds only command IDs, their expiry times (`not_after`) and two replay cutoffs (set when the file is found damaged, or when old IDs are pruned); no data about the child | Each ID is kept at least until `not_after` + 1 h and is pruned the next time a command is recorded after that. At most 512 IDs; when full, a new command is refused rather than an old ID dropped. The two cutoffs stay in the file. A `purge` keeps the file, otherwise old commands could be replayed. Removed at uninstall by the installer planned in T-060 (the current development removal script keeps the data folder) |
| Refresh token and hash marking an in-flight rotation (`secrets/refresh_token.bin` and `secrets/refresh_uncertain.bin` on Windows, encrypted with DPAPI) | Authenticate the device and prevent token reuse after an uncertain rotation | Replaced on successful rotation. The hash is cleared once the outcome is known to be safe and retained if the outcome is uncertain. The access token stays in memory. Removed at uninstall by the installer planned in T-060 (the current development removal script keeps the data folder). A `purge` keeps both files, because they are a device credential and not child data |
| SHA-256 cache of executables (`path, size, mtime, hash`) | Avoid rehashing large files | Until uninstall |
| DNS cache (RAM) | Speed | Per TTL, lost on shutdown |
| Technical logs (no `subject`; fixed event codes only, for example `dot_fallback`, `dot_pin_mismatch`, `dot_connected`; never query names, resolver addresses or pins) | Debugging | 5 files × 2 MB, rotated |
| Optional DNS-over-TLS settings in `%ProgramData%\OGK\config.toml` (`dot_mode`, `dot_server` = the resolver's IP address, `dot_pin_sha256` = hash of its public key) | Encrypt the hop to the family's resolver and pin its key (T-064); set by the parent or administrator, a Standard account cannot edit the file (T-053); **never sent to the server** | Until uninstall; visible to the parent/administrator |
| "No DoT" memory (per resolver address) | Do not retry a resolver that did not answer DoT on every query | 10 minutes, RAM only, lost on restart |
| The child's tray language (`%APPDATA%\OGK\prefs.json`) | Show the language the child chose; **never sent to the server**, the parent cannot force it | Until uninstall |
| Rule change log, one file per child (`rule_changes\<child_id>.jsonl`): rule codes, numbers, blocked domain and app names, category verdicts and the SafeSearch level, the parent's display name, policy issue times, and a rule snapshot for comparison (including executable hashes) | Let the child see what their parents changed, even while offline | Keep up to 100 newest entries per child. The `purge` command keeps this file because it holds rules. A child's tray reads only that child's file. Removed when the child is unbound or at uninstall |
| Messages between the tray and the service over the local channel (named pipe): status, remaining time, seconds per program today, reason codes, blocked app or domain names, idle seconds, the file name of the program in use, the child's requests | Show them to the child and count time correctly; **this channel sends nothing off the PC** | Memory only; this channel stores nothing |

## 6. What OGK **NEVER** collects

Windows account names (only an account's SID is kept, on the PC, in the mapping of §5; neither ever leaves the PC) · full URLs · window titles · content of messages/emails/documents · keystrokes · screenshots · camera/microphone · location · contacts · detailed browser history · raw device MAC/serial numbers · search query contents.

DNS questions go to the resolver that the family's network uses; optional DoT (§5) encrypts only that hop, the resolver still sees the questions, and OGK has no built-in resolver.

## 7. Rights of the parent and the child

- **View:** both see the same set of reports (the child sees a friendly version).
- **Delete:** the "Delete all of my child's data" button deletes immediately on the server (1 transaction) and sends a cache-deletion command (for that child only) to every device the child is bound to. The binding itself is kept; the child's history is cleared. A `purge` clears today's per-program usage ledger on the child's PC.
- **Remove a device:** revoke tokens, delete the device's data; children bound to it are not deleted; uninstalling restores the network configuration.
- **Unbind a child from a PC:** the PC deletes that child's policy, counters (including the per-program usage ledger), outbox rows, rule-change log and account mapping; the child's data on the server and on other PCs stays.
- **Export data:** (nice to have) download all of the child's data as JSON.
