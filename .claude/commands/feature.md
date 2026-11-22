---
description: Implement a story from a GitHub Issue following Issue → Spec → Plan → TDD → Verify → PR
argument-hint: <issue number or TASK-ID, e.g. 42 or T-030>
---
Implement story **$ARGUMENTS** following the process exactly. Do not skip steps. Team process: `docs/en/09_TEAM_WORKFLOW.md`. Assignments: `docs/en/10_ASSIGNMENTS.md`.

## Step 0 — Claim the work (avoid 2 people/agents doing the same thing)
- Find the issue: `gh issue view $ARGUMENTS` (if it is a TASK-ID: `gh issue list --search "$ARGUMENTS in:title"`).
- If the issue **already has a different assignee** → STOP and tell the user.
- Claim it: `gh issue edit <N> --add-assignee @me` and move the Project card to **In progress**.
- Update main and create the branch from the issue: `git switch main && git pull --rebase`, then `gh issue develop <N> --base main --name <type>/T-xxx-mo-ta-ngan --checkout` (type: feat|fix|docs|refactor|test|chore).
- If the branch/spec already exists (handed over by someone else): read the **Progress log** section in `docs/specs/T-xxx.md` and continue from there.

## Step 1 — Understand the requirement
- Determine the area (Client/Server/UI) from `docs/en/10_ASSIGNMENTS.md`. If the story touches someone else's folders, say so in the spec and add that person as a reviewer.
- Read the issue, the requirement IDs (F?.?) in `docs/en/01_PDD.md`, the relevant sections of `docs/en/02_ARCHITECTURE.md`, `docs/en/03_NETWORK_ANALYSIS.md`, `docs/en/04_SECURITY_CIA.md`, `docs/en/08_I18N.md`, and the sample code in `reference/` if any.
- Ask the user at most 3 questions that are truly necessary; otherwise write down your assumptions.

## Step 2 — Spec (STOP and wait for approval)
- Create `docs/specs/T-xxx.md` in English from `docs/en/specs/TEMPLATE.md` and fill in every section: Given/When/Then criteria, VI/EN strings, network analysis (if there is traffic), CIA table, test plan, step plan.
- Changing a message/endpoint/policy → follow the `ogk-protocol-change` skill. Adding collected data → update `PRIVACY.md`.
- Commit the spec: `docs(T-xxx): spec`, then `git push -u origin HEAD` and open a **Draft PR** right away: `gh pr create --draft --fill --body "Closes #<N>"` so the whole team can see it.
- **Stop, summarise the spec and ask: "Approve the spec?"** Do not write code before the user agrees.

## Step 3 — Plan
- Split into 15–30 minute steps and write them in the spec's "Implementation plan" section; each step ends with 1 commit.

## Step 4 — TDD
For each step: write the test (name contains the requirement ID, e.g. `test_f2_1_…`) → run it, confirm it is RED for the right reason → minimal code → GREEN → refactor → commit `feat(F?.?): …`.
- Windows code: use the `windows-systems` subagent and the `ogk-windows-agent` skill; always provide a fake adapter.
- Network traffic: bring in the `network-engineer` subagent.
- Every 2–3 commits: `git fetch && git rebase origin/main` to reduce conflicts; add 1 line to the spec's **Progress log**.

## Step 5 — Review
- Run the `sec-review` workflow (subagents `security-auditor` + `privacy-guardian`).
- UI involved: subagent `ux-reviewer`, VI + EN screenshots.

## Step 6 — Verify (pasting the output is mandatory)
```bash
python tools/dev.py check
```
(ruff, mypy, import-linter, pytest, privacy/i18n/docs-sync/forbidden-code guards). Windows agent: list the manual VM test steps and their results.

## Step 7 — PR ready for review
- `git push`, update the PR description following `.github/pull_request_template.md`, **leave the "Student explanation" section empty**.
- `gh pr ready` → CI runs → CODEOWNERS requests reviewers automatically. Move the Project card to **Review**.
- NEVER merge yourself. The reviewer merges (squash) after green CI + 1 approval.
