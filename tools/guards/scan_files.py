#!/usr/bin/env python3
"""Runs the pre_edit_guard rules over a list of files (pre-commit/CI) — the same rule set for agents and humans."""

from __future__ import annotations

import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from pre_edit_guard import (
    CODE_EXT,
    GUARD_ROOT,
    RULES,
    SKIP_PARTS,
    load_exemptions,
    stale_exemptions,
    tls_findings,
)

# The repository root; allowlist paths are relative to it (same root the edit guard uses).
REPO_ROOT = GUARD_ROOT


def scan_file(p: str, exemptions: dict, root: pathlib.Path) -> int:
    """Print `path:line: message` for every problem in one file and return how many were found.

    Owner: SV-Server (shared edit by SV-Client) · Task: T-064
    """
    text = pathlib.Path(p).read_text(encoding="utf-8", errors="ignore")
    problems: list[tuple[int, str]] = []
    for pat, msg in RULES:
        if m := re.search(pat, text):
            problems.append((m.start(), msg))
    problems += tls_findings(p, text, exemptions, root)
    for offset, msg in problems:
        line = text.count("\n", 0, offset) + 1
        print(f"{p}:{line}: {msg}", file=sys.stderr)
    return len(problems)


def main(paths: list[str], exemptions: dict | None = None, root: pathlib.Path | None = None) -> int:
    """Scan files; also fail if the TLS allowlist names a file that no longer exists.

    `exemptions` and `root` are injectable so tests do not depend on the real repository.
    """
    exemptions = load_exemptions() if exemptions is None else exemptions
    root = root or REPO_ROOT
    bad = 0
    for p in paths:
        if not p.endswith(CODE_EXT) or any(s in p.replace("\\", "/") for s in SKIP_PARTS):
            continue
        bad += scan_file(p, exemptions, root)
    for msg in stale_exemptions(root, exemptions):
        print(msg, file=sys.stderr)
        bad += 1
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
