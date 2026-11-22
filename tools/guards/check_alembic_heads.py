#!/usr/bin/env python3
"""Fails if Alembic has > 1 head (two people created migrations in parallel). Fix: `alembic merge heads -m "merge"`."""

import pathlib
import re
import sys

d = pathlib.Path(__file__).resolve().parents[2] / "apps/server/migrations/versions"
revs, downs = set(), set()
for p in d.glob("*.py"):
    s = p.read_text(encoding="utf-8")
    if m := re.search(r"^revision\s*[:=].*?['\"]([0-9a-zA-Z_]+)['\"]", s, re.M):
        revs.add(m.group(1))
    for m in re.finditer(
        r"['\"]([0-9a-zA-Z_]+)['\"]", (re.search(r"^down_revision\s*[:=](.*)$", s, re.M) or [None, ""])[1]
    ):
        downs.add(m.group(1))
heads = revs - downs
print(f"alembic heads: {sorted(heads)}")
sys.exit(0 if len(heads) <= 1 else 1)
