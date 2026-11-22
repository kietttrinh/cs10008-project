#!/usr/bin/env python3
"""Docs VI/EN sync guard (pre-commit + CI).

Every Vietnamese source document has an English mirror under docs/en/ whose first line is:

    <!-- source: docs/02_ARCHITECTURE.md sha256: <hex> — update this file whenever the source changes -->

Sources: docs/*.md, docs/adr/*.md, docs/specs/TEMPLATE.md, PRIVACY.md
Mirrors: docs/en/<same path relative to docs/>, and PRIVACY.md -> docs/en/PRIVACY.md

Fails if a mirror is missing, its header is missing/malformed/points to the wrong source,
or the hash does not match the current source (the Vietnamese file changed; re-translate the mirror).
The hash is SHA-256 of the source bytes with CRLF normalised to LF (stable across Windows/Unix checkouts).

    python tools/guards/check_docs_sync.py                          # check
    python tools/guards/check_docs_sync.py --fix-hash docs/en/X.md  # after re-translating, refresh the header

Owner: SV-Server · Task: docs/en mirror
"""

from __future__ import annotations

import argparse
import hashlib
import pathlib
import re
import sys

SOURCE_GLOBS = ["docs/*.md", "docs/adr/*.md", "docs/specs/TEMPLATE.md", "PRIVACY.md"]
HEADER_RE = re.compile(r"^<!-- source: (?P<src>\S+) sha256: (?P<hash>[0-9a-f]{64}) — .* -->$")
HEADER_FMT = "<!-- source: {src} sha256: {hash} — update this file whenever the source changes -->"


def source_hash(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def mirror_of(src_rel: str) -> str:
    """docs/adr/0001-x.md -> docs/en/adr/0001-x.md · PRIVACY.md -> docs/en/PRIVACY.md"""
    return "docs/en/" + (src_rel[len("docs/") :] if src_rel.startswith("docs/") else src_rel)


def sources(root: pathlib.Path) -> list[str]:
    found = {p.relative_to(root).as_posix() for g in SOURCE_GLOBS for p in root.glob(g) if p.is_file()}
    return sorted(found)


def check_pair(root: pathlib.Path, src_rel: str) -> str | None:
    mir_rel = mirror_of(src_rel)
    mir = root / mir_rel
    if not mir.is_file():
        return f"{src_rel}: English mirror {mir_rel} is missing"
    first = mir.read_text(encoding="utf-8").splitlines()[:1]
    m = HEADER_RE.match(first[0].strip()) if first else None
    if not m:
        return f"{mir_rel}: first line must be {HEADER_FMT.format(src=src_rel, hash='<sha256>')!r}"
    if m["src"] != src_rel:
        return f"{mir_rel}: header points to {m['src']!r}, expected {src_rel!r}"
    if m["hash"] != source_hash(root / src_rel):
        return (
            f"{mir_rel}: out of date — {src_rel} changed since the mirror was last synced. "
            f"Update the translation, then run: python tools/guards/check_docs_sync.py --fix-hash {mir_rel}"
        )
    return None


def fix_hash(root: pathlib.Path, mir_rel: str) -> str | None:
    mir_rel = pathlib.PurePosixPath(mir_rel.replace("\\", "/")).as_posix()
    by_mirror = {mirror_of(s): s for s in sources(root)}
    src_rel = by_mirror.get(mir_rel)
    if src_rel is None:
        return f"{mir_rel}: not a known mirror path (expected one of docs/en/...)"
    mir = root / mir_rel
    if not mir.is_file():
        return f"{mir_rel}: file does not exist — translate it first"
    text = mir.read_text(encoding="utf-8")
    lines = text.split("\n")
    header = HEADER_FMT.format(src=src_rel, hash=source_hash(root / src_rel))
    if lines and HEADER_RE.match(lines[0].strip()):
        lines[0] = header
    else:
        lines.insert(0, header)
    mir.write_text("\n".join(lines), encoding="utf-8", newline="\n")
    print(f"updated header of {mir_rel}")
    return None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Check that docs/en/ mirrors match their Vietnamese sources.")
    ap.add_argument("--root", default=".")
    ap.add_argument("--fix-hash", nargs="+", metavar="MIRROR", help="refresh the sha256 header of these mirrors")
    a = ap.parse_args(argv)
    root = pathlib.Path(a.root)
    if a.fix_hash:
        errs = [e for f in a.fix_hash if (e := fix_hash(root, f))]
    else:
        srcs = sources(root)
        errs = [e for s in srcs if (e := check_pair(root, s))]
    for e in errs:
        print("DOCS:", e, file=sys.stderr)
    if not a.fix_hash:
        print(f"check_docs_sync: {'FAIL' if errs else 'OK'} ({len(srcs)} documents)")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
