<!-- source: PRIVACY.md sha256: 76619fd60a7797bb6f029264adac1becc1aa26eb62ef6448a4a7224c85fa8d6f — update this file whenever the source changes -->
# PRIVACY.md — What data OGK collects, why, for how long, and who can see it

> Principle: **a field whose purpose cannot be explained must not exist.** Every change to these tables must be approved in a PR labelled `privacy` (the coding agent is configured to refuse adding fields without updating this file).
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
| Pairing code hash (`enroll_code`) | Pair a new device with the right child | SHA-256 (the code itself is not stored) | Valid 10 minutes, single use; deleted with the child | Nobody |
| Last time the device was seen (`device.last_seen`) | "Device silent for N minutes" alert | No encryption needed (a timestamp) | Overwritten at each heartbeat; deleted with the device | Parent |
| Policy version running on the device (`device.last_policy_version`) | Detect a device stuck on an old policy | No encryption needed (a number) | Overwritten at each heartbeat; deleted with the device | Parent |
| Agent version (`device.agent_version`) | Support: know which build is installed | No encryption needed | Overwritten at each heartbeat; deleted with the device | Parent |
| Warning flags of the last heartbeat (`device.last_flags`, e.g. `clock_tamper`, `tray_unavailable`) | Tell the parent when the PC clock was changed or the tray was closed | Fixed codes only, no content | Overwritten at each heartbeat, no history; deleted with the device | Parent (the flags come from the child's own PC) |

The heartbeat (about once a minute) also sends `state`, `used_today_sec`, `budget_used`, `outbox_len`, `mono_uptime_sec` and `wall_clock_skew_sec`: the server validates them, then drops them; they are **not stored**. Daily usage is computed from events (§1). When the `clock_tamper` flag is newly raised, the server appends one audit row `device.clock_tamper_detected` (no clock skew, no IP; §4).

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

The `device.clock_tamper_detected` row is written by the system when the child's PC reports that its clock was changed: it holds only the device id and the time (no clock skew, no IP), at most 1 row per hour per device. Like every audit row it is kept 1 year, even after the device is removed. The child can see it together with the changes to their own rules (NT5).

## 5. Data that stays only on the child's PC

| Data | Purpose | Retention |
|---------|---------|----------|
| Latest signed policy | Keep working while offline | Until a new policy arrives |
| Event outbox | Sync once the network is back | Deleted as soon as the server confirms; deleted on a `purge` command |
| SHA-256 cache of executables (`path, size, mtime, hash`) | Avoid rehashing large files | Until uninstall |
| DNS cache (RAM) | Speed | Per TTL, lost on shutdown |
| Technical logs (no `subject`) | Debugging | 5 files × 2 MB, rotated |
| The child's tray language (`%APPDATA%\OGK\prefs.json`) | Show the language the child chose; **never sent to the server**, the parent cannot force it | Until uninstall |
| Rule change log (`rule_changes.jsonl`): rule codes, numbers, blocked domain and app names, category verdicts and the SafeSearch level, the parent's display name, policy issue times, and a rule snapshot for comparison (including executable hashes) | Let the child see what their parents changed, even while offline | Keep up to 100 newest entries. The `purge` command keeps this file because it holds rules. Removed at uninstall |

## 6. What OGK **NEVER** collects

Full URLs · window titles · content of messages/emails/documents · keystrokes · screenshots · camera/microphone · location · contacts · detailed browser history · raw device MAC/serial numbers · search query contents.

## 7. Rights of the parent and the child

- **View:** both see the same set of reports (the child sees a friendly version).
- **Delete:** the "Delete all of my child's data" button deletes immediately on the server (1 transaction) and sends a cache-deletion command to every device of the child.
- **Remove a device:** revoke tokens, delete the device's data; uninstalling restores the network configuration.
- **Export data:** (nice to have) download all of the child's data as JSON.
