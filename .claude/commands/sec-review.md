---
description: Security (CIA/STRIDE) and privacy (NT1–NT6, PRIVACY.md) review of the current change
argument-hint: "[scope, default: git diff main...HEAD]"
---
Scope: $ARGUMENTS (if empty: `git diff main...HEAD`)

1. Call the `security-auditor` subagent with the checklist in `docs/en/04_SECURITY_CIA.md §6`.
2. Call the `privacy-guardian` subagent to check NT1–NT6, the Forbidden list, PRIVACY.md.
3. If a security plugin (e.g. trailofbits) or semgrep is available: run it on the changed files.
4. Run `uv run python tools/guards/check_privacy.py` and `uv run ruff check --select S .`.
5. Combine into one table: Severity · File:line · Issue · Exploit scenario · C/I/A · Fix · Suggested test. Only issues backed by evidence.
Conclusion: BLOCK (has a High) / FIX-THEN-MERGE / OK.
