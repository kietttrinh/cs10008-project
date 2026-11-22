Closes #<!-- issue number -->

## Story
- Task: T-___ · Requirement: F_._ · Spec: `docs/specs/T-___.md`
- **Role:** <!-- Client | Server | UI --> · Machine/OS: <!-- Windows 11 / macOS / Ubuntu -->
- Touches another role's folders? <!-- no / yes: … (tagged that person for review) -->

## Changes
- 

## Student explanation (required, written by you — not by the agent)
- How it works:
- Network layers involved (OSI/TCP-IP) and slide references:
- Trade-offs / rejected alternatives:

## Verification
- [ ] `python tools/dev.py check` → RESULT: OK (paste the summary)
- [ ] Ran on a Windows VM (if agent): steps + result
- [ ] 360 px screenshots in VI + EN (if UI)

## Security, privacy, i18n
- [ ] No new collected data — or `PRIVACY.md` has been updated
- [ ] New endpoints check ownership in the repository (IDOR) and use the right CSRF/Bearer type
- [ ] Pydantic input `extra="forbid"`, with length limits
- [ ] No token/PII in logs; no `verify=False`; secrets use `secrets`
- [ ] Every block has a reason + who set the rule (NT4)
- [ ] New strings exist in both `vi.json` and `en.json`
- [ ] Contract change (`protocol/`, `ipc.py`, `viewmodels.py`, `events.py`)? → label `contract`, both sides approved
