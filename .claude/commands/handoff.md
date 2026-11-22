---
description: Hand unfinished work over to another person/agent/machine — write the progress log into the spec and push to GitHub
argument-hint: "[extra notes]"
---
Prepare a handoff. User's notes: $ARGUMENTS

Goal: someone else, on another machine, opens Claude Code, reads the repo and can continue — no chat history needed.

1. Commit all unfinished changes as `wip(T-xxx): …` (red tests are fine, say so in the message). Never leave code only on this machine.
2. Update the **Progress log** section of `docs/specs/T-xxx.md`: which steps are done, which step is in progress, which tests are still red and why, decisions made, open questions, commands to reproduce the state (`python tools/dev.py test -k …`).
3. `git push` and comment on the issue: `gh issue comment <N> --body "Handoff: <3-line summary>, see docs/specs/T-xxx.md#progress-log"`.
4. If the owner changes: `gh issue edit <N> --remove-assignee @me --add-assignee <user>`.
5. Never write secrets, tokens or machine-specific absolute paths into the log.
