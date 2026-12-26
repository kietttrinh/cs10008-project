# SPEC — T-108 (Server part) `GET /notices`: a PC fetches the server's notices for its child

- **Requirement ID:** NT5 (two-way transparency), F4.4 (audit log, "the child can view it")
- **Owner:** SV-Server. **Contract change** (one additive agent route, two additive models in `packages/ogk_core/ogk_core/protocol/messages.py`): label `contract`, skill `ogk-protocol-change`, **SV-Client must review**. No SV-Client or SV-UI file is edited.
- **Status:** Approved 2026-12-26 (D1–D3 as recommended)
- **Issue / Branch:** no server issue yet (#143 is the Client part) · `feat/T-108-child-notices-route` from `main` (`d38cfd44`)
- **Depends on (merged):** T-047 (audit log), T-094 (`device_profile`, `device.profile_unbound`), T-012 (`device.clock_tamper_detected`), T-040 (`device.event_quota_exceeded`), T-011 (device token).
- **Contract source:** §3.1 of the Client spec `docs/specs/T-108.md` (PR #147, approved by SV-Client, not merged). This file has another name so that the two PRs do not add the same path.

## 1. Goal
The server records three facts the child's PC cannot know by itself: its clock was reported as changed, it exceeded its daily event quota, and a parent removed the child from a PC. This route gives the PC those three notices for a child bound to it, as a time and a code, so the tray can show them in "What my parents changed".

**Out of scope:** the agent feed and the merge into `PolicyChanges` (SV-Client, #143, #147); the tray strings (SV-UI); every other audit code (rule changes and commands already reach the tray from the PC's own log, T-075); paging.

## 2. Acceptance criteria
- [ ] **AC1 Notices.** Given a child bound to the PC and one row of each of the three codes, when the agent calls `GET /api/v1/notices?child_id=<cid>`, then 200 `{"entries": [{"ts", "action_code"}, …]}`, newest first by log order, with `Cache-Control: no-store`.
- [ ] **AC2 Nothing else on the wire.** Each entry has exactly `ts` and `action_code`: no `seq`, IP, actor, name, target, device id or old/new value, even when the stored row has them.
- [ ] **AC3 Filter before limit.** Given a tamper notice followed by 60 policy edits of the same child, then the notice is still returned.
- [ ] **AC4 This PC only.** A `device.*` notice of another PC is not returned, even if that PC is bound to the same child or to a sibling.
- [ ] **AC5 Not before the binding.** A clock or quota notice written before the child was bound to this PC is not returned; one written at or after that time is.
- [ ] **AC6 Unbinding.** Given a child removed from PC 1 and still bound to PC 2, then PC 2 gets `device.profile_unbound` for that child, and never a sibling's.
- [ ] **AC7 Binding.** A child not bound to the authenticated PC (unknown, another family's, a sibling, or removed) → 404 `child_not_bound`, the same body in every case.
- [ ] **AC8 No `child_id`.** One bound child → its notices; several → 400 `child_id_required`; none (idle PC) → 404 `child_not_bound`.
- [ ] **AC9 Query.** `limit` is 1–50, default 50. An unknown parameter, a repeated one, a malformed UUID or a `limit` out of range → 422.
- [ ] **AC10 Auth and rate.** No token, a bad one or a revoked PC → 401. More than 3 at once, then more than one per 10 s, per PC → 429 with `Retry-After`; this bucket is separate from the policy and heartbeat ones.
- [ ] **AC11 Empty is a real answer.** No notice → 200 `{"entries": []}`; `entries` is always present, because the agent refuses `{}`.
- [ ] **AC12 Read-only.** The call writes no row and never waits for the write lock.

## 3. Design
| Piece | File | Change |
|---|---|---|
| Wire models | `ogk_core/protocol/messages.py` | `ChildNotice {ts: ServerTime, action_code: 1–64 chars}`, `ChildNoticesPage {entries: ≤ 50, required}`, both `extra="ignore"` (D1) |
| Port | `application/ports.py` | `AuditRepo.notices_for_child(actor, device_id, child_id, limit) -> tuple[ChildNoticeRow, ...]` |
| Repository | `infra/audit.py` | The query below; only a `child-view` actor of that child, anyone else `NotFound` |
| Use case | `application/child_notices.py` (new) | `GetChildNotices(uow)`: resolves the child among the bound ones, then reads |
| Route | `api/v1/agent.py` | `GET /notices`, strict query, bucket checked after the token signature and before the database |
| Limiter | `main.py` | `notices_limiter`: 6/min, burst 3 |

**Query.** Everything runs in one read transaction: read the binding (`device_profile.created_at`, PC active; no row → `NotFound`), then

```
WHERE (target = 'device:<authenticated PC>' AND action IN (clock_tamper, event_quota) AND ts >= bound_at)
   OR (target = 'child:<cid>' AND action = profile_unbound)
ORDER BY seq DESC LIMIT n
```

written as one query per target, like `page_for_child`, so each reads one index range (`ix_audit_log_target_ts` for the PC, `ix_audit_log_target_seq` for the child); the two short lists are merged by `seq` in Python. Only `seq`, `ts` and `action` are selected. No migration and no new index.

- **The three codes** are imported from the modules that write them, so a rename cannot silently empty the list.
- **No integrity flag:** `chain_valid` stays on the parent's page. The child cannot act on it and the contract has no field for it.
- **No `ETag`** in v1 (Client spec §3.1 item 5): the body is a few hundred bytes.
- **Protocol change?** Yes, additive. Old agents never call the route; a new agent on an old server gets 404 and shows "unavailable". No `schema_version` bump, because no signed body changes.
- **Change to collected data?** No. Existing rows are read, nothing is written.

### 3.1 Documents
VI + EN with `--fix-hash`: `02` §6 (route row; the `/audit` row's "child-view: planned"), `03` §10 (short budget), `04` §5.5 (device + child scope). `tasks/BACKLOG.md` row T-108: the answer is `ChildNoticesPage`, not `AuditPageVM`. `PRIVACY.md` §4: one paragraph on the route (D2, revised).

## 3b. UI strings (VI/EN)
None. The server sends codes; the four tray strings are proposed in the Client spec §3b.

## 4. Network analysis
| Layer | Protocol | Size / frequency | Impact |
|---|---|---|---|
| Application | HTTPS `GET /api/v1/notices`, device Bearer | Response body ≈ 90 B per notice: usually < 1 KB, at most ≈ 4.1 KB (50 rows) | Background; not on the heartbeat, policy or command path |
| Transport | TCP 443, TLS 1.3, the agent's kept-alive connection | Fits the initial window of 10 segments (≈ 14 KB) | 1 RTT warm; about 3 RTT cold (TCP, TLS, HTTP) |
| Frequency | Client spec §2.2: once after start, then when the tab is opened and the copy is over 5 min old | No idle polling | Negligible next to 1 440 heartbeats a day |

Reliability: a GET without side effects, so a retry after a lost answer is safe. 429 carries `Retry-After` in seconds.

## 5. Security (CIA)
| Threat | C/I/A | Countermeasure | Test |
|---|---|---|---|
| A PC reads another child's notices (IDOR) | C | PC from the token; binding checked in the same transaction; one 404 body for every case | AC7 |
| A child learns about a sibling's or an earlier user's PC use | C | Authenticated PC only, from the binding time on | AC4, AC5 |
| Activity of other families leaks through `seq` gaps | C | `seq` never leaves the repository | AC2 |
| The parent's IP or account id leaks to the child | C | The columns are not selected | AC2 |
| A notice is pushed out by newer rows | I (NT5) | Filter before `LIMIT` | AC3 |
| A stolen token or a broken agent floods the route | A | Per-PC bucket before the database, read-only unit of work, `limit` ≤ 50 | AC10, AC12 |

Logs: device id and row count at DEBUG; never a code or a child id.

Residual: on a shared PC, both siblings see that PC's clock and quota notices. They describe the PC, not who did it, and the Client wording says "this PC".

## 6. Test plan
- Contract (`packages/ogk_core/tests/test_protocol_child_notices.py`, the same file as in #147): round trip, unknown field ignored, `{}` and a `ts` without offset refused, 51 entries refused.
- Repository (`tests/infra/test_child_notices_repo.py`): AC3–AC6, wrong actor → `NotFound`, order and limit across both targets.
- Use case (`tests/application/test_child_notices.py`): AC7, AC8.
- Route (`tests/api/test_agent_notices.py`): AC1, AC2, AC7–AC12 with real tokens; one test produces the clock notice through a real `POST /heartbeat`.
- Names start with `test_nt5_`. Then `python tools/dev.py check`.

## 7. Implementation plan (one commit each, test first)
1. `ChildNotice`, `ChildNoticesPage` + contract tests.
2. Port, repository query + tests.
3. `GetChildNotices` + tests.
4. Route, strict query, limiter + tests.
5. Docs of §3.1.
6. `sec-review`, `net-review`, fixes, full check.

## 8. Risks / open questions
| # | Question | Recommended | Alternative |
|---|---|---|---|
| D1 | #147 also adds the two models | **Add the same block, same text and same place, here**: whichever PR merges second has a trivial or no conflict, and this route does not wait for #147 | Wait for #147 to merge |
| D2 | Who edits `PRIVACY.md` §4 ("T-108, not built") | **#147**, as its spec plans: the child sees the notices only once the Client part ships, and `CONSENT_VERSION` changes once instead of twice | Edit it here too |
| D3 | 404 code | **`child_not_bound`**, already used by `POST /requests` | `no_policy` as in `/policy` (misleading here) |

- **Risk:** if #147 changes the models in review, this PR must follow. SV-Client reviews both.
- **Risk:** the BACKLOG row still says the whole team must confirm T-108. SV-Client accepted its part; SV-UI has not yet.

## Progress log
- 2026-12-26: spec drafted from `main` `42759ae4` and the Client contract.
- 2026-12-26: approved. Steps 1–5 done, test first. The model tests are the file of #147, byte for byte, so the two PRs merge without a conflict.
- 2026-12-26: checklist of 04 §6 walked by hand on the diff, no finding; the `sec-review` and `net-review` agents have not run yet (before the PR). Open for the PR: CI runs `check_privacy.py --base`, which wants `PRIVACY.md` in any PR that changes `messages.py`, so D2 cannot stay as it is unless #147 merges first.
- 2026-12-26: **D2 revised by the owner:** this PR edits `PRIVACY.md` §4 too (the route exists, no screen yet), because of that guard. #147 still updates it when the child can see the notices, so `CONSENT_VERSION` changes twice.
- 2026-12-26: security, privacy and network reviews run on `dd5a8be9`: no defect in the code. Fixed: AC7 now has tests for a sibling bound only to another PC and for a child removed from a PC still in use (they fail when the check is weakened to "same family"); 03 §10.11 sizes, slide reference and daily cost.
