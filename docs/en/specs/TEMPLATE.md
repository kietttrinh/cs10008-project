<!-- source: docs/specs/TEMPLATE.md sha256: c4a7763640a15dc23127e940b17412b6aa78d328cfbb514486828508eaa3e254 — update this file whenever the source changes -->
# SPEC — <ID> <Feature name>

> The coding agent **must** create this file (copy the template) before writing code for a story. The reviewer approves the spec first, the code afterwards.

- **Requirement ID:** F?.? (from `docs/01_PDD.md`)
- **Owner:** SV?
- **Status:** Draft | Approved | Implemented | Verified

## 1. Goal
One paragraph: which user gets what.

## 2. Acceptance criteria (copied from the PDD + made concrete)
- [ ] Given … When … Then …
- [ ] …

## 3. Design
- New or changed modules/classes: …
- Related Ports/Adapters: …
- Protocol change (message, endpoint, policy field)? Yes/No → if yes: bump `schema_version`, update `docs/02_ARCHITECTURE.md §6`.
- Change to collected data? Yes/No → if yes: update `PRIVACY.md` (mandatory).

## 3b. UI strings (VI/EN)
| Key | Vietnamese | English | Parameters |
|------|-----------|---------|---------|

## 4. Network analysis (if there is network traffic)
| Layer | Protocol | Size/frequency | Impact on latency/bandwidth |
|------|-----------|--------------------|-----------------------------|

## 5. Security (CIA)
| Threat | C/I/A | Countermeasure | Test |
|-----------|-------|-----------|------|

## 6. Test plan
- Unit: `test_<id>_...`
- Integration: …
- E2E / manual: …

## 7. Implementation plan (small steps, one commit each)
1. Write a failing test …
2. …

## 8. Risks / open questions
