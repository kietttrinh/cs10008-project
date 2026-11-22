#!/usr/bin/env python3
"""Creates GitHub Issues from tasks/BACKLOG.md (idempotent — re-running creates no duplicates).

    python tools/github/backlog_to_issues.py --dry-run
    python tools/github/backlog_to_issues.py --assignees client=alice,server=bob,ui=carol [--project-number 1]

Each table row → issue "T-xxx: <description>", labels type/prio/owner (+contract if several roles), milestone "Week N".
Once issues exist, status is tracked on the GitHub Project — the Status column in BACKLOG.md no longer needs updating.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SHOULD = {"F1.6", "F2.6", "F2.7", "F6.7"}
COULD = {"F1.7", "F6.8"}
OWNER_LABEL = {"Client": "owner:client", "Server": "owner:server", "UI": "owner:ui"}


def parse_backlog(text: str) -> list[dict]:
    rows = []
    for line in text.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) >= 6 and re.fullmatch(r"T-\d{3}", cells[0]):
            task, req, week, owner, desc, dep = cells[:6]
            rows.append({"task": task, "req": req, "week": week, "owner": owner, "desc": desc, "dep": dep})
    return rows


def labels_for(r: dict) -> list[str]:
    reqs = {x.strip() for x in r["req"].split(",") if x.strip() not in ("—", "")}
    prio = "prio:could" if reqs & COULD else "prio:should" if reqs & SHOULD else "prio:must"
    out = ["type:story", "status:todo", prio]
    owners = [o.strip() for o in r["owner"].split("+")]
    out += [OWNER_LABEL[o] for o in owners if o in OWNER_LABEL]
    if len(owners) > 1:
        out.append("contract")
    if "github actions" not in r["desc"].lower() and any(
        k in r["desc"].lower()
        for k in (
            "windows",
            "wmi",
            "pywin32",
            "service host",
            "firewall",
            "dpapi",
            "installer",
            "lockworkstation",
            "getlastinputinfo",
        )
    ):
        out.append("needs-vm-test")
    return out


def body_for(r: dict) -> str:
    return (
        f"**Task ID:** {r['task']}\n**Requirement (PDD):** {r['req']}\n**Week:** {r['week']} · **Role:** {r['owner']}\n"
        f"**Depends on:** {r['dep']}\n\n### Goal\n{r['desc']}\n\n### Acceptance criteria\n"
        f"See `docs/01_PDD.md` section {r['req']} and `docs/06_TEST_PLAN.md §2`. Detailed in `docs/specs/{r['task']}.md`.\n\n"
        f"### Start\n`/feature {r['task']}`."
    )


def gh(*args: str) -> str:
    return subprocess.run(["gh", *args], check=True, capture_output=True, text=True).stdout


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--assignees", default="", help="client=user,server=user,ui=user")
    ap.add_argument("--project-number", type=int)
    ap.add_argument("--project-owner", default="@me")
    a = ap.parse_args()
    who = dict(kv.split("=", 1) for kv in a.assignees.split(",") if "=" in kv)
    rows = parse_backlog((ROOT / "tasks/BACKLOG.md").read_text(encoding="utf-8"))
    existing = set()
    if not a.dry_run:
        existing = {
            i["title"].split(":")[0]
            for i in json.loads(gh("issue", "list", "--state", "all", "--limit", "500", "--json", "title"))
        }
    for r in rows:
        title = f"{r['task']}: {r['desc'][:80]}"
        labels, milestone = labels_for(r), f"Week {r['week']}"
        if r["task"] in existing:
            print("skip (already exists)", r["task"])
            continue
        cmd = [
            "issue",
            "create",
            "--title",
            title,
            "--body",
            body_for(r),
            "--milestone",
            milestone,
            *sum((["--label", lb] for lb in labels), []),
        ]
        if u := who.get(r["owner"].lower()):
            cmd += ["--assignee", u]
        if a.dry_run:
            print(f"[dry-run] {title}\n          labels={labels} milestone={milestone!r} owners={r['owner']}")
            continue
        url = gh(*cmd).strip()
        print("created", url)
        if a.project_number:
            gh("project", "item-add", str(a.project_number), "--owner", a.project_owner, "--url", url)
    print(f"{len(rows)} tasks in BACKLOG.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
