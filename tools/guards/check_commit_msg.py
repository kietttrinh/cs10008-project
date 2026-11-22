#!/usr/bin/env python3
"""commit-msg hook (every agent and human): Conventional Commits + requirement/task ID.

Valid:   feat(F2.3): block subdomains    fix(T-031): restore DNS on uninstall
         docs(T-030): spec               chore: update uv.lock          wip(T-030): …
Skipped: Merge/Revert/fixup!/squash! created by git.
"""

import re
import sys

TYPES = "feat|fix|docs|refactor|test|chore|perf|ci|build|style|wip|revert"
PAT = re.compile(rf"^({TYPES})(\((F\d+(\.\d+)?|T-\d{{3}}|NT\d|protocol|i18n|deps|agents|ci|[a-z-]+)\))?(!)?: .{{3,}}")
NEED_SCOPE = {"feat", "fix"}

msg = open(sys.argv[1], encoding="utf-8").read().splitlines()[0] if len(sys.argv) > 1 else ""
if re.match(r"^(Merge|Revert|fixup!|squash!|amend!)", msg):
    sys.exit(0)
m = PAT.match(msg)
if not m:
    print(
        f"✘ Commit message does not follow the convention: {msg!r}\n  Example: feat(F2.3): block subdomains with a suffix trie",
        file=sys.stderr,
    )
    sys.exit(1)
if m.group(1) in NEED_SCOPE and not m.group(2):
    print(
        "✘ feat/fix need a scope that is a requirement or task ID, e.g. feat(F2.3): … or fix(T-031): …", file=sys.stderr
    )
    sys.exit(1)
