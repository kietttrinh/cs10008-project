---
description: Start-of-day/start-of-session sync — update main, rebase the branch, reinstall the environment, run quick checks
argument-hint: "(no arguments needed)"
---
Sync this machine with the shared repo. Arguments (if any): $ARGUMENTS

1. `git status` — if there are uncommitted changes: ask the user whether to commit (WIP) or stash; never delete them yourself.
2. `git fetch --prune origin`, then `git switch main && git pull --rebase`.
3. Go back to the working branch (if any) and `git rebase origin/main`. Conflicts → resolve per `docs/en/09_TEAM_WORKFLOW.md §7` (especially `uv.lock`, the i18n catalogs, Alembic migrations); never use `--force` (only `--force-with-lease` on your own branch).
4. `python tools/dev.py setup` (uv sync, install the pre-commit hooks).
5. `python tools/dev.py check --fast` and report the result.
6. Summary: PRs merged since last time (`gh pr list --state merged --limit 10`), issues assigned to me (`gh issue list --assignee @me`), PRs waiting for my review (`gh pr list --search "review-requested:@me"`).
