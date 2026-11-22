#!/usr/bin/env python3
"""Privacy guard (pre-commit + CI).

1. The event schema (every Pydantic class whose name starts with `UsageEvent`) has exactly the allowed fields.
2. Every `EventType` Literal/Enum contains only the 9 values from the assignment brief.
3. (--base REF) If a protocol/data-model file changed relative to REF but PRIVACY.md did not → error.
"""

from __future__ import annotations

import argparse
import ast
import pathlib
import subprocess
import sys

ALLOWED_FIELDS = {"ts", "device_id", "child_id", "type", "subject", "duration_sec", "policy_id"}
TRANSPORT_FIELDS = {"eid"}  # idempotency metadata, explained in PRIVACY.md
ALLOWED_TYPES = {
    "app_start",
    "app_stop",
    "domain_query",
    "blocked_app",
    "blocked_domain",
    "quota_warning",
    "locked",
    "unlock_request",
    "override_granted",
}
SEARCH_DIRS = ["packages", "apps", "reference"]
DATA_MODEL_HINTS = ("protocol/", "models", "schemas", "events")


def fields_of(cls: ast.ClassDef) -> set[str]:
    return {
        n.target.id
        for n in cls.body
        if isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name) and n.target.id != "model_config"
    }


def literal_values(node: ast.AST) -> set[str]:
    return {c.value for c in ast.walk(node) if isinstance(c, ast.Constant) and isinstance(c.value, str)}


def check_file(p: pathlib.Path) -> list[str]:
    errs: list[str] = []
    tree = ast.parse(p.read_text(encoding="utf-8"), filename=str(p))
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and node.name.startswith("UsageEvent"):
            extra = fields_of(node) - ALLOWED_FIELDS - TRANSPORT_FIELDS
            missing = ALLOWED_FIELDS - fields_of(node)
            if extra:
                errs.append(f"{p}:{node.lineno} {node.name} has disallowed fields: {sorted(extra)}")
            if missing:
                errs.append(f"{p}:{node.lineno} {node.name} is missing required fields: {sorted(missing)}")
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "EventType" for t in node.targets):
            bad = literal_values(node.value) - ALLOWED_TYPES - {"Literal"}
            if bad:
                errs.append(f"{p}:{node.lineno} EventType has values outside the assignment brief: {sorted(bad)}")
        if isinstance(node, ast.ClassDef) and node.name == "EventType":
            vals = {v for n in node.body if isinstance(n, ast.Assign) for v in literal_values(n.value)}
            if bad := vals - ALLOWED_TYPES:
                errs.append(f"{p}:{node.lineno} EventType has values outside the assignment brief: {sorted(bad)}")
    return errs


def changed_files(base: str) -> set[str]:
    out = subprocess.run(["git", "diff", "--name-only", f"{base}...HEAD"], capture_output=True, text=True, check=False)
    return set(out.stdout.split())


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", help="git ref to compare against (e.g. origin/main)")
    ap.add_argument("--root", default=".")
    a = ap.parse_args()
    root = pathlib.Path(a.root)
    errs: list[str] = []
    for d in SEARCH_DIRS:
        for p in (root / d).rglob("*.py") if (root / d).exists() else []:
            if "/tests/" in p.as_posix() or p.name.startswith("test_"):
                continue
            errs += check_file(p)
    if a.base:
        ch = changed_files(a.base)
        touched = [f for f in ch if f.endswith(".py") and any(h in f for h in DATA_MODEL_HINTS)]
        if touched and "PRIVACY.md" not in ch:
            errs.append(f"Data model changed in {touched} but PRIVACY.md was not updated")
    for e in errs:
        print("PRIVACY:", e, file=sys.stderr)
    print("check_privacy: " + ("FAIL" if errs else "OK"))
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
