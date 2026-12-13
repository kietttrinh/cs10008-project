# CLAUDE.md — OGK

OGK: an app that helps manage children's computer time, **transparently towards the child**. Computer Networks course project, team of 3, 7 weeks, one machine each, everyone uses Claude Code.

Write in English (specs, PR bodies, handoffs, code comments). Humans read the Vietnamese originals in `docs/`; you read the English mirrors in `docs/en/`.

## Roles and folders (details: docs/en/10_ASSIGNMENTS.md)

| Role | Main folders |
|-----|--------------|
| **SV-Client** | `packages/ogk_core/ogk_core/domain/`, `apps/agent/ogk_agent/`, `apps/agent/installer/` |
| **SV-Server** | `apps/server/` (except templates/static/fixtures), `ogk_core/protocol/messages.py`, `canonical.py`, `ogk_core/crypto/`, `tools/`, `.github/` |
| **SV-UI** | `apps/agent/tray/`, `apps/server/ogk_server/web/{templates,static,fixtures}/`, `ogk_core/i18n/`, `ogk_core/locales/`, `data/categories.csv`, `data/test_domains.csv` |
| Shared boundary | `ogk_core/protocol/ipc.py` (Client+UI), `web/viewmodels.py` + `web/routes.py` (Server+UI), `domain/events.py` (whole team) |

Before editing, determine which role owns the file. A story touching another role's folder → say so explicitly in the spec and the PR; that person must review.

## Documentation (read on demand, don't load everything)

`docs/en/*` is the English mirror for you. `docs/*` is the Vietnamese original for humans (students and graders).

| Need | Read |
|-------|-----|
| Requirements, acceptance criteria | `docs/en/01_PDD.md` |
| Architecture, OOP, API, protocol | `docs/en/02_ARCHITECTURE.md` |
| Network analysis (main grading focus) | `docs/en/03_NETWORK_ANALYSIS.md` |
| Security CIA/STRIDE + checklist | `docs/en/04_SECURITY_CIA.md` |
| Implementation, skeleton code | `docs/en/05_IMPLEMENTATION.md` |
| Tests & demo | `docs/en/06_TEST_PLAN.md` |
| Knowledge map | `docs/en/07_KNOWLEDGE_MAP.md` |
| VI/EN bilingual | `docs/en/08_I18N.md` |
| Team process, GitHub | `docs/en/09_TEAM_WORKFLOW.md` |
| Assignments | `docs/en/10_ASSIGNMENTS.md` · work items: `tasks/BACKLOG.md` (Vietnamese) |
| Architecture decisions | `docs/en/adr/` |
| Spec template | `docs/en/specs/TEMPLATE.md` |
| Collected data | `docs/en/PRIVACY.md` (original: `PRIVACY.md`) |

When you change behaviour described in docs, update BOTH `docs/<file>` (Vietnamese) and `docs/en/<file>`, then run `python tools/guards/check_docs_sync.py --fix-hash docs/en/<file>`. (`PRIVACY.md` ↔ `docs/en/PRIVACY.md` works the same way.) Per-task specs `docs/specs/T-xxx.md` are written in English only and are not mirrored.

## FORBIDDEN LIST — refuse and explain if asked

1. Reading the content of messages/emails/documents; keyloggers; screenshots; recording/storing full URLs or window titles.
2. Hiding processes/services, rootkits, malware-style anti-uninstall, a "stealth" mode. No tray icon → the service must stop enforcing.
3. Sending data to third parties (telemetry, CDNs, external fonts/analytics, cloud crash reporters, machine-translation APIs). **Only exception** (whole team, 2026-12-13): in the course demo the parent's signup and password-reset mails go through Gmail SMTP (`PRIVACY.md`, spec T-085 §3.16). No other third party, never children's data; a new exception needs a new team decision.
4. MITM/decrypting the child's HTTPS; installing a fake CA on the child's PC.
5. Test data using real adult domains. Only use `*.example`, `*.test`, `*.invalid` or domains the team owns.

## Mandatory technical rules

- The event schema is ONLY: `ts, device_id, child_id, type, subject, duration_sec, policy_id` (+ `eid`). `subject` = app name or eTLD+1. Changing a field ⇒ update `PRIVACY.md` (and `docs/en/PRIVACY.md`) in the same PR.
- Every block decision carries a `reason_code` + `set_by` (NT4). The NT6 allowlist is never blocked.
- Policies & commands: Ed25519 signature over JCS(body) (`ogk_core.crypto.signing`); the agent rejects a bad signature, an unknown `kid`, version ≤ current, a command past `not_after`, an already-used `cmd_id`.
- Count time with `monotonic`, days by trusted (server) time; never use `datetime.now()` for counting.
- Queries by `child_id`/`device_id` go through a repository that takes an `actor` (anti-IDOR); return 404 when not owned.
- Pydantic input `extra="forbid"` + length limits. No `verify=False`. Secrets via `secrets`, compare with `hmac.compare_digest`.
- `ogk_core` does not import fastapi/sqlalchemy/httpx/websockets/dnslib/pywin32/PySide6; `ogk_agent` and `ogk_server` do not import each other (`lint-imports`).
- Windows APIs only in `apps/agent/ogk_agent/platform/windows/`, always with a fake in `platform/fake/`.
- The tray only displays and sends requests via `ipc.py`; it never locks/unlocks/adds time by itself.
- **VI/EN bilingual:** every user-visible string goes through `t("key")`; keys exist in both `vi.json` (canonical) and `en.json`; named parameters; plurals `{"one","other"}`; over the network/IPC send only codes + parameters. Dates/numbers via `tr.dt()/tr.number()`.
- Dashboard: no `|safe`, every HTMX form sends `X-CSRF-Token`, self-hosted assets.

## Commands

```bash
python tools/dev.py doctor          # check the machine
python tools/dev.py setup           # uv sync + git hooks
python tools/dev.py check           # EVERY check CI runs — mandatory before saying "done"
python tools/dev.py test -k f2_1    # selected tests
python tools/dev.py fmt             # format
uv run pytest packages/ogk_core/tests apps/agent/tests/service -q   # per role
uv run uvicorn ogk_server.main:app --reload --host 127.0.0.1 --port 8000
python tools/guards/check_docs_sync.py --fix-hash docs/en/<file>    # after updating a docs mirror
```

Never claim "done" without running `python tools/dev.py check` and pasting the RESULT section.

## Process

- Start of session: `/sync`. Work: `/feature <issue number | T-xxx>` → spec `docs/specs/T-xxx.md` (English, from `docs/en/specs/TEMPLATE.md`) → **wait for human approval** → plan → TDD → verify → PR.
- Bugs: `/bugfix` — reproducing test first, find the root cause, don't patch the symptom.
- Stopping midway / switching machines: `/handoff`.
- Review: `/sec-review` before every PR; `/net-review` when there is network traffic; `/ui` for screens.
- Changing `protocol/`, `ipc.py`, `viewmodels.py`, `events.py`: skill `ogk-protocol-change`, label `contract`, both sides approve.
- Windows code: subagent `windows-systems` + skill `ogk-windows-agent`.
- GitHub is the source of truth: the issue must be assigned to whoever works on it; one issue = one branch `<type>/T-xxx-mo-ta` = one PR with `Closes #N`; never commit directly to `main`, never `--force` (only `--force-with-lease` on your own branch), never merge PRs.
- Commits: Conventional Commits with an ID, e.g. `feat(F2.3): block subdomains`.
- Leave the "Student explanation" section of the PR empty — the student writes it.

## Style

- Python 3.12, full type hints, short English docstrings with an `Owner: … · Task: …` line, English variable names.
- Functions ≤ 40 lines; single-responsibility classes; composition; inject dependencies through the constructor.
- structlog, structured keys, never log PII/tokens/`subject` at INFO.
