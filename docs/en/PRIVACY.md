<!-- source: PRIVACY.md sha256: f3e4451450acf035746878e5b3c62bab680834dd489f6fd847e4171275a1df2b — update this file whenever the source changes -->
# PRIVACY.md — What data OGK collects, why, for how long, and who can see it

> Principle: **a field whose purpose cannot be explained must not exist.** Every change to these tables must be approved in a PR labelled `privacy` (the coding agent is configured to refuse adding fields without updating this file).
>
> Rows tagged *(T-084, proposed)* describe data that exists only after the multi-profile design of `docs/specs/T-084.md` is approved and implemented.
>
> Basis: Decree 13/2023/NĐ-CP on personal data protection — children's data is processed with the consent of the parent/guardian (recorded at the device pairing step). Data lives only on a server operated by the family/school; **it is never sent to any third party**.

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
| Parent email | Login | AES-256-GCM + HMAC for lookup | Until the account is deleted | The parent themselves; admin (only when providing support) |
| Parent's display name (`parent.account_name_enc`, e.g. "Mẹ") | Tell the child who set a rule / locked the PC (NT4: "Rule set by **Mom**") **without revealing the email or the id** | AES-256-GCM | Until the account is deleted | Parent; child |
| Command issuer (`command.created_by`) | Know who sent a lock / add-time command (NT4, accountability) | Internal account id (not the email); NULL once the account is deleted | Same as the command | Not displayed (the child only sees the display name above) |
| Password hash | Authentication | Argon2id (irreversible) | Until the account is deleted | Nobody |
| TOTP secret | Two-factor authentication | AES-256-GCM | Until 2FA is turned off | Nobody |
| Child's display name | Shown on the dashboard | AES-256-GCM | Until the child is deleted | Parent; child |
| Parent's UI language (`parent.locale`: `vi`/`en`) | Show the dashboard in the chosen language on every device | No encryption needed (not sensitive) | Until the account is deleted | The parent themselves |
| Child's year of birth | Choose the age preset (6–11, 12–15) — **the date of birth is not stored** | AES-256-GCM | Until the child is deleted | Parent |
| Device fingerprint | Recognize paired devices, prevent duplicate pairing | `SHA256(MachineGuid ‖ salt)` — MAC/serial not stored | Until the device is removed | Not displayed |
| Machine name (hostname) | The parent recognizes "Laptop của An" (An's laptop) | AES-256-GCM | Until the device is removed | Parent |
| Device public key | Device authentication | Public by nature | Until the device is removed | Not displayed |
| Refresh token hash | Device session | SHA-256 | 30 days | Nobody |
| Pairing code hash (`enroll_code`) | Pair a new device with the right child, or add another child to a paired PC | SHA-256 (the code itself is not stored) | Valid 10 minutes, single use; deleted with the child | Nobody |
| *(T-084, proposed)* Device owner (`device.parent_id`) | A PC belongs to the parent who paired it, so removing one child never removes the PC or a sibling's data | Internal account id | Until the device or the account is removed | Not displayed |
| *(T-084, proposed)* Link between a device and a child (`device_profile`: `device_id`, `child_id`, `created_at`) | Several children can use one PC and one child can use several PCs; checks that an event or command names a child that really uses that PC. **Contains no Windows account name or SID** | Internal ids only | Until the child, the device or the link is removed | Parent |
| *(T-084, proposed)* Child targeted by a command (`command.child_id`) | A lock, extra-time or purge command acts on one child only (part of the signed command) | Internal id | Same as the command | Not displayed |

The `ogk_lang` cookie (`vi`/`en`, 1 year) only stores the language choice on the login page; it is not used for tracking.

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
| `ts`, `actor_id`, `actor_role`, `action`, `target` | Two-way transparency (NT5), accountability | 1 year (longer than events because it is evidence of rule changes; contains no usage data) | Parent; **the child can see changes to their own rules**; admin |
| `ip` | Detect unusual access to the parent account; record where a device was paired (proof of consent `consent_recorded`, Decree 13/2023) and where a suspected device-token theft came from (`token_reuse_detected`) | 1 year | Parent; admin (the child does not see IPs) |
| `old_value`, `new_value` | Know how the rule changed | 1 year | Parent; child |
| `prev_hash`, `hash` | Detect modified/deleted log entries | 1 year | Not displayed |

IPC `PolicyChanges` and the child view of the audit page show only signed policy changes and the display name (`actor_display`); no IP, e-mail or extra usage data.

## 5. Data that stays only on the child's PC

| Data | Purpose | Retention |
|---------|---------|----------|
| Latest signed policy of **each child** bound to this PC (`policies\<child_id>.json`) and its anti-rollback floor (`<child_id>.floor`) | Keep working while offline; several children can use the PC, each with their own rules | Until a new policy arrives; removed for a child when the child is unbound or the PC is uninstalled |
| *(T-084, proposed)* Account-to-child mapping (`profiles.json`: Windows account SID → `child_id`) | Know which child's rules apply when a Windows account is at the keyboard. **Never sent to the server, never written to any log, readable only by SYSTEM and Administrators**; the account name is not stored at all | Removed when the profile is unbound or at uninstall |
| *(T-084, proposed)* Counters per child (`state.json`: day, used seconds, category budgets, and the other fields the agent already keeps there — trusted-time anchor, warning state, extra minutes, the name of the parent who locked, schedule override) | Keep the daily quota correct across reboots and when children switch accounts. A `purge` does not reset them (that would grant free time) | Until the child is unbound or the PC is uninstalled |
| Per-program usage ledger for today (`state.json`), with the executable file name, category code and seconds used today, up to 100 entries | Shown to the child in the tray (“What I used today”). Until the account-to-child mapping exists (T-084), whichever Windows account is at the console can see it, so the PC should be used by one child only. Never sent to the server or written to a log or the status file. The `state.json` file is readable only by SYSTEM and Administrators once the installer hardens the data folder (T-060/T-053); until then other local accounts may be able to read it | Cleared at the day change and by `purge` (counters are kept). *(Planned: when the child is unbound, T-084, and at uninstall, T-060; until then the development removal script keeps the file.)* |
| *(T-084, proposed)* Previous value of the Windows fast-user-switching setting (saved by the installer) | Restore the PC's setting at uninstall; machine-wide, not per child | Until uninstall |
| Event outbox (`outbox.sqlite3`, WAL/SHM files, and quarantined copies) | Sync events once the network is back | Queue capped at 50,000 events. Each event is deleted when the server confirms it. A `purge` clears the queue and quarantined copies *(T-084, proposed: every row carries its `child_id`, and a `purge` for one child deletes only that child's rows)* |
| Used command IDs and expiry times (`seen_commands.json`) | Prevent replay of signed commands. The file holds only command IDs, their expiry times (`not_after`) and two replay cutoffs (set when the file is found damaged, or when old IDs are pruned); no data about the child | Each ID is kept at least until `not_after` + 1 h and is pruned the next time a command is recorded after that. At most 512 IDs; when full, a new command is refused rather than an old ID dropped. The two cutoffs stay in the file. A `purge` keeps the file, otherwise old commands could be replayed. Removed at uninstall by the installer planned in T-060 (the current development removal script keeps the data folder) |
| Refresh token and hash marking an in-flight rotation (`secrets/refresh_token.bin` and `secrets/refresh_uncertain.bin` on Windows, encrypted with DPAPI) | Authenticate the device and prevent token reuse after an uncertain rotation | Replaced on successful rotation. The hash is cleared once the outcome is known to be safe and retained if the outcome is uncertain. The access token stays in memory |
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
