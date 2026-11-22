<!-- source: docs/09_TEAM_WORKFLOW.md sha256: f4de349e8b2ea57527c89e9037fab7807090c33ab63369f7bff1ac4dbf12ed17 — update this file whenever the source changes -->
# 09 — Teamwork: 3 machines, Claude Code, GitHub flow

> Three people (Client, Server, UI — see [`10_ASSIGNMENTS.md`](10_ASSIGNMENTS.md)), each on their own machine (Windows/macOS/Linux), all using **Claude Code**. The secret to not stepping on each other's toes: rules live in places **everyone has to go through** — `CLAUDE.md`, git hooks, CI, the GitHub ruleset — and all state lives on GitHub, not in chat history.

---

## 1. Overall model

```mermaid
flowchart TB
  subgraph M1["SV-Client machine · Windows"]
    A1[Claude Code<br/>CLAUDE.md · .claude/]
  end
  subgraph M2["SV-Server machine · macOS/Linux"]
    A2[Claude Code<br/>CLAUDE.md · .claude/]
  end
  subgraph M3["SV-UI machine · any"]
    A3[Claude Code<br/>CLAUDE.md · .claude/]
  end
  subgraph GATE["Control gates"]
    G1["git hooks (pre-commit, commit-msg)"]
    G2["GitHub Actions: python tools/dev.py check<br/>ubuntu + windows · PR hygiene · labeler"]
    G3["main ruleset: PR required, green CI,<br/>1 CODEOWNER approval, squash, linear"]
  end
  A1 & A2 & A3 --> G1 --> GH[(GitHub<br/>Issues · Project · PR)]
  GH --> G2 --> G3 --> MAIN[main always green]
```

| Layer | Components | Role |
|-----|-----------|---------|
| Rules | `CLAUDE.md`, `.claude/commands`, `.claude/agents`, `.claude/skills` | The same workflow on all 3 machines (the repo is the source, no per-machine configuration) |
| Shared command | `python tools/dev.py check` | Runs identically on Windows/macOS/Linux and in CI |
| Control gates | pre-commit, commit-msg, CI, ruleset, CODEOWNERS | Mandatory — break the rules and you cannot merge |
| State | Issue, Project, `docs/specs/T-xxx.md` (spec + Progress log), PR | Another person/machine can read it and carry on |

## 2. First-time setup

### 2.1 SV-Server creates the repo — once, ~10 minutes

```bash
gh auth login
gh auth refresh -s project
cd ogk
bash tools/github/setup_repo.sh <owner> ogk <client_user> <server_user> <ui_user> --private
```

The script: creates the repo + pushes → squash merge only, auto-delete branches → fills in CODEOWNERS (`@sv-client/@sv-server/@sv-ui` → real usernames) → invites members → creates labels (`owner:client|server|ui`, `contract`, `prio:*`…) → milestones `Week 1…7` → a ruleset protecting `main` → GitHub Project → creates issues from `tasks/BACKLOG.md` and **assigns the right role**.

Then go to Project → Settings → the **Status** field: `Todo`, `Spec`, `In progress`, `Review`, `Done`; enable the workflows *Item added → Todo*, *PR merged → Done*.

> **Rulesets do not apply to private repos on the GitHub Free plan.** Sign up for the **GitHub Student Developer Pack** (free GitHub Pro) or make the repo public.

### 2.2 Each member — on their own machine

```bash
gh auth login
gh repo clone <owner>/ogk && cd ogk
git config user.name "Real Name"; git config user.email "email@github"
python tools/dev.py doctor
python tools/dev.py setup        # uv sync + git hooks
python tools/dev.py check        # RESULT: OK
claude                           # Claude Code at the repo root
```

| Role | Extra |
|-----|------|
| **Client** | Windows 11 VM (the parent's Admin account + the child's Standard account), a "clean" snapshot; `git config --global core.longpaths true` |
| **Server** | Caddy + Python 3.12 on the lab server/VPS (`docs/05 §1.2–1.3`) |
| **UI** | `uv sync --all-packages --extra tray` (PySide6) — build the tray with `fake_bridge.py`, no Windows needed; a browser + Playwright for the dashboard |

## 4. GitHub flow: from Issue to Merge

```mermaid
sequenceDiagram
  autonumber
  actor Dev as SV (Client/Server/UI)
  participant AG as Claude Code
  participant GH as GitHub
  participant CI as Actions
  actor Rev as Reviewer (CODEOWNER)
  Dev->>AG: /feature 42
  AG->>GH: gh issue edit 42 --add-assignee @me (Project: In progress)
  AG->>AG: gh issue develop 42 --name feat/T-030-app-guard --checkout
  AG->>GH: commit spec + push + Draft PR "Closes #42" (Project: Spec)
  Dev-->>AG: Approve the spec ✔
  loop TDD step by step
    AG->>AG: red test → code → green → commit (hooks check)
    AG->>AG: git fetch && git rebase origin/main
  end
  AG->>AG: python tools/dev.py check → OK
  AG->>GH: push · gh pr ready (Project: Review)
  GH->>CI: check (ubuntu) · check (windows) · hygiene · labeler
  GH->>Rev: CODEOWNERS requests a review
  Rev->>GH: Review: Approve / Request changes
  Dev->>GH: Write the "Student explanation" section
  Rev->>GH: Squash & merge (when CI is green + approved)
  GH->>GH: Close issue #42, delete the branch, Project: Done
```

### 4.1 Step by step with commands (if done by hand)

| Step | Command |
|------|------|
| See your own tasks | `gh issue list --assignee @me --milestone "Week 2"` |
| Take a task | `gh issue edit 42 --add-assignee @me` |
| Create a branch linked to the issue | `git switch main && git pull --rebase && gh issue develop 42 --base main --name feat/T-030-app-guard --checkout` |
| Commit | `git commit -m "feat(F2.1): nhận diện app theo SHA-256"` |
| Push & open a Draft PR early | `git push -u origin HEAD && gh pr create --draft --fill --body "Closes #42"` |
| Update from main | `git fetch && git rebase origin/main && git push --force-with-lease` |
| Ready for review | `python tools/dev.py check && gh pr ready` |
| Watch CI | `gh pr checks --watch` |
| Review a teammate's PR | `gh pr checkout 57 && python tools/dev.py check && gh pr review 57 --approve -b "LGTM: …"` |
| Merge (reviewer) | `gh pr merge 57 --squash --delete-branch` (or press the button) |
| Enable auto-merge | `gh pr merge 57 --squash --auto` (merges by itself once CI is green + enough approvals) |

### 4.2 Conventions

| Item | Convention | Checked by |
|-----|---------|------------|
| Issue | *Story/Bug/Spike* template; title `T-xxx: …`; area + prio labels; a milestone | Issue templates with required fields |
| Branch | `feat|fix|docs|refactor|test|chore/T-xxx-short-description` | CI `hygiene` |
| Commit | Conventional Commits; `feat`/`fix` must have a `F?.?`/`T-xxx` scope | commit-msg hook |
| PR | Conventional title (becomes the squash commit); `Closes #N`; states the role; < 600 lines; the "Student explanation" section | CI `hygiene` + reviewer |
| Merge | Squash only; linear history; green CI; 1 CODEOWNER approval; every comment resolved | Ruleset |
| Labels | `owner:client|server|ui` applied automatically by folder; `contract` (changes to `protocol/`, `ipc.py`, `viewmodels.py`, `events.py`) and `privacy` → both sides/the whole team must approve | Labeler + CODEOWNERS |
| Release | At the end of each week tag `v0.<week>.0` on main → Actions builds the installer → GitHub Release | `release.yml` |

### 4.3 Project board (Kanban)

| Column | Enters when | Leaves when |
|-----|--------|-------|
| Todo | The issue is created | Someone takes it |
| Spec | A Draft PR has a spec | The spec is approved |
| In progress | TDD in progress | `gh pr ready` |
| Review | PR awaiting review / addressing feedback | Merge |
| Done | PR merged (automatic) | — |

Quick view: `gh project item-list <number> --owner <owner>`; group by *Assignee* for a quick meeting, group by *Milestone* to see the week's progress.

## 5. Work rhythm

| When | What | Command/tool |
|-----|------|-------------|
| Start of every session | Sync | `sync` workflow (`/sync`) |
| Daily (async, 3 lines) | Comment on the issue you are working on: *Yesterday / Today / Blockers* | `gh issue comment` |
| During the day | Review assigned PRs within ≤ 24 hours | `gh pr list --search "review-requested:@me"` |
| Leaving the machine mid-task | Hand off | `handoff` workflow (`/handoff`) |
| End of the week | Weekly demo (VM), release tag, 15' retro (*keep / drop / try*), each person "re-teaches" their module for 10' | `git tag v0.3.0 && git push --tags` |

Long design discussions → **GitHub Discussions** or a *Spike* issue, concluded with an ADR; never settle decisions in one person's private chat.

## 6. Splitting work to avoid stepping on toes

- **Ownership by role** (CODEOWNERS, [`10_ASSIGNMENTS.md`](10_ASSIGNMENTS.md)): Client — `domain/`, `ogk_agent/`, installer; Server — `apps/server/` (except the UI), `protocol/messages.py`, `crypto/`, `tools/`, `.github/`; UI — `tray/`, `web/templates|static|fixtures`, `i18n/`, `locales/`. Editing someone else's area is allowed, but that person will review it.
- **Contracts first, implementation later:** Contract A (`ipc.py`, Client↔UI) and Contract B (`viewmodels.py`, Server↔UI) are settled in week 1; later changes go through a separate PR labelled `contract`.
- **Work against fakes:** UI uses `tray/fake_bridge.py` and `web/fixtures/`; Client uses `platform/fake/` and a respx mock server; Server tests the API without a real agent.
- **No long-lived branches** beyond 2 days.

## 7. Conflicts and "hot" files

| File | Why it often conflicts | How to handle it |
|------|--------------------|-----------|
| `uv.lock` | Two people add packages at the same time | Never edit by hand: take `main`'s version (`git checkout --theirs uv.lock` during a rebase) then run `uv lock` → commit `chore(deps): relock` |
| `locales/vi.json`, `en.json` | Everyone adds strings | Add keys at the **end of your own area's group** (`tray.*`, `dash.*`…). On conflict → keep both lines, fix the commas, run `python tools/guards/check_i18n.py` |
| Alembic migrations | Two people create revisions → 2 heads | `alembic merge heads -m "merge"`; CI has `check_alembic_heads.py`. Convention: only SV-Server creates migrations |
| `.claude/` | Two people edit commands/subagents | Separate PR, the whole team approves (CODEOWNERS) |
| `tasks/BACKLOG.md` | Status updates | Don't update status in the file any more — use the Project |
| Table-style docs | Editing the same table | Small docs PRs, merged quickly; rebase before editing |
| CRLF/LF line endings | Windows vs Unix | `.gitattributes` + `.editorconfig` already normalize them; the `mixed-line-ending` hook reports errors |

Rebase procedure when there is a conflict:

```bash
git fetch origin
git rebase origin/main            # stops at the conflicting commit
git status                        # see the conflicting files → fix → git add <file>
git rebase --continue
python tools/dev.py check
git push --force-with-lease       # ONLY on your own branch
```

Made a mistake: `git reflog` to find the old commit; never force-push to `main` (the ruleset blocks it).

## 8. Handing off between machines / between people

The `handoff` workflow forces all state into the repo:

```markdown
## Progress log               ← in docs/specs/T-030.md
- 2026-10-28 · SV-Client · Step 3/5 done (WMI watcher + SHA-256 cache). Red: test_f2_1_renamed_exe (hash→name mapping missing).
  Decision: cache by (path,size,mtime_ns). Open question: skip %SystemRoot% or only System32?
  Reproduce: python tools/dev.py test -k f2_1
- 2026-10-29 · SV-Server · Took over while SV-Client was sick, finished step 4.
```

The receiver: `gh pr checkout <PR>`, reads the Progress log, runs `/feature 42` — the command detects the existing spec and continues.

## 9. Security on GitHub

- Enable **2FA** on all 3 accounts. `write` permission for members, only SV-Server is admin.
- **Never commit secrets**: `.gitignore` blocks `.env`, `*.key`, `secrets/`; `detect-secrets` in pre-commit + CI. Dev Ed25519 signing keys: each machine generates its own, never shared through the repo.
- Never put real data about children/families into the repo, issues or attached logs.
- Actions: minimal `permissions` in every workflow; Dependabot updates actions and packages weekly.
- Claude Code has no merge rights: `.claude/settings.json` blocks `gh pr merge`; the workflow states "never merge by yourself"; the ruleset requires approval from a **human**.

## 10. (Optional) Claude Code running on GitHub

Only use it if the team finds it necessary (e.g. fixing a small bug while away from the machine). The workflow `.github/workflows/claude.yml` uses `anthropics/claude-code-action@v1`, triggered by an `@claude` comment in an issue/PR; it needs the `ANTHROPIC_API_KEY` secret (costs API fees). The action reads `CLAUDE.md`; PRs it creates still go through the same CI + human review.

Minimal example (check the action's README again before using it):

```yaml
# .github/workflows/claude.yml
name: Claude on demand
on:
  issue_comment: { types: [created] }
permissions: { contents: write, pull-requests: write, issues: write }
jobs:
  claude:
    if: contains(github.event.comment.body, '@claude') && github.event.comment.author_association != 'NONE'
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: anthropics/claude-code-action@v1
        with:
          anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}
```

## 11. Common troubleshooting

| Symptom | Cause | Fix |
|-------------|------------|---------|
| Commit rejected with "Commit message does not follow the convention" | commit-msg hook | Rewrite as `feat(F2.3): …`; `git commit --amend` |
| "no-commit-to-branch" | You are on `main` | `git switch -c feat/T-xxx-…` (if the commit already exists: `git branch <new branch> && git reset --soft origin/main` then switch branches) |
| Hooks do not run on a new machine | `setup` not run yet | `python tools/dev.py setup` |
| Claude Code does not see the `/feature` command | `claude` was not opened at the repo root | `cd` to the repo root and run `claude` again |
| Windows CI red, ubuntu green | `\` paths, encoding, CRLF | Use `pathlib`, `encoding="utf-8"`; check `.gitattributes` |
| `gh issue develop` fails | Old gh | `gh --version` ≥ 2.40, or `git switch -c` + `Closes #N` in the PR |
| The ruleset cannot be created | Private repo on the Free plan | §3.1 |

## 12. Quick reference

```bash
python tools/dev.py doctor | setup | check [--fast] | test -k X | fmt
gh issue list --assignee @me                         # my tasks
gh issue develop <N> --name feat/T-xxx-… --checkout  # branch from an issue
gh pr create --draft --fill --body "Closes #<N>"     # early draft PR
gh pr ready && gh pr checks --watch                  # request review, watch CI
gh pr list --search "review-requested:@me"           # PRs waiting for my review
gh pr merge <PR> --squash --auto                     # auto-merge once conditions are met (reviewer)
git fetch && git rebase origin/main && git push --force-with-lease
```
