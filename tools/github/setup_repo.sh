#!/usr/bin/env bash
# Sets up the OGK GitHub repo — run ONCE by the repo creator (SV-Server). Works in Git Bash (Windows), macOS, Linux.
# Requires: gh CLI logged in (gh auth login) with the repo and project scopes:  gh auth refresh -s project
#
#   bash tools/github/setup_repo.sh <owner> <repo> <client_user> <server_user> <ui_user> [--public|--private]
set -euo pipefail
OWNER=${1:?owner}; REPO=${2:?repo}; UC=${3:?client}; US=${4:?server}; UU=${5:?ui}; VIS=${6:---private}
FULL="$OWNER/$REPO"
cd "$(dirname "$0")/../.."

echo "== 1. Create the repo (if missing) and push main"
if ! gh repo view "$FULL" >/dev/null 2>&1; then
  git init -b main 2>/dev/null || true
  git add -A
  SKIP=no-commit-to-branch git commit -m "chore: initialise the OGK repo" || true
  gh repo create "$FULL" "$VIS" --source . --remote origin --push
fi

echo "== 2. Merge settings: squash only, squash title = PR title, delete branch after merge"
gh api -X PATCH "repos/$FULL" \
  -F allow_squash_merge=true -F allow_merge_commit=false -F allow_rebase_merge=false \
  -f squash_merge_commit_title=PR_TITLE -f squash_merge_commit_message=PR_BODY \
  -F delete_branch_on_merge=true -F allow_auto_merge=true >/dev/null

echo "== 3. CODEOWNERS: replace @sv-client @sv-server @sv-ui with the real usernames"
sed -i.bak -e "s/@sv-client/@$UC/g" -e "s/@sv-server/@$US/g" -e "s/@sv-ui/@$UU/g" .github/CODEOWNERS && rm -f .github/CODEOWNERS.bak

echo "== 4. Invite collaborators (write permission)"
for u in "$UC" "$US" "$UU"; do gh api -X PUT "repos/$FULL/collaborators/$u" -f permission=push >/dev/null || true; done

echo "== 5. Labels"
python - "$FULL" <<'PY'
import json, subprocess, sys
for l in json.load(open("tools/github/labels.json", encoding="utf-8")):
    subprocess.run(["gh", "label", "create", l["name"], "--repo", sys.argv[1], "--color", l["color"],
                    "--description", l["description"], "--force"], check=False, capture_output=True)
print("labels ok")
PY

echo "== 6. Milestones Week 1..7"
for w in 1 2 3 4 5 6 7; do
  gh api "repos/$FULL/milestones" -f title="Week $w" -f description="Week $w plan — docs/05 §5" >/dev/null 2>&1 || true
done

echo "== 7. Ruleset protecting main (PR required, 1 code-owner approval, green CI, linear history, no force-push)"
gh api -X POST "repos/$FULL/rulesets" --input tools/github/ruleset-main.json >/dev/null \
  || echo "!! Could not create the ruleset (private repos on the Free plan don't support it). Use the GitHub Student Pack (Pro) or make the repo public."

echo "== 8. GitHub Project (Kanban board)"
PNUM=$(gh project create --owner "$OWNER" --title "OGK — 7 weeks" --format json --jq .number 2>/dev/null || echo "")
if [ -n "$PNUM" ]; then
  gh project link "$PNUM" --owner "$OWNER" --repo "$FULL" >/dev/null 2>&1 || true
  echo "Project #$PNUM — open the Project's Settings and add Status options: Todo, Spec, In progress, Review, Done"
fi

echo "== 9. Create issues from BACKLOG"
python tools/github/backlog_to_issues.py --assignees "client=$UC,server=$US,ui=$UU" ${PNUM:+--project-number $PNUM --project-owner $OWNER}

git add .github/CODEOWNERS && git commit -m "chore: update CODEOWNERS" --no-verify && git push || true
echo "DONE. Each member: git clone https://github.com/$FULL && cd $REPO && python tools/dev.py setup"
