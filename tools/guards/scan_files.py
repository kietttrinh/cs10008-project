#!/usr/bin/env python3
"""Runs the pre_edit_guard rules over a list of files (pre-commit/CI) — the same rule set for agents and humans."""

from __future__ import annotations

import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from pre_edit_guard import CODE_EXT, RULES, SKIP_PARTS


def main(paths: list[str]) -> int:
    bad = 0
    for p in paths:
        if not p.endswith(CODE_EXT) or any(s in p.replace("\\", "/") for s in SKIP_PARTS):
            continue
        text = pathlib.Path(p).read_text(encoding="utf-8", errors="ignore")
        for pat, msg in RULES:
            if m := re.search(pat, text):
                line = text.count("\n", 0, m.start()) + 1
                print(f"{p}:{line}: {msg}", file=sys.stderr)
                bad += 1
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
