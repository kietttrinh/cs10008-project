#!/usr/bin/env python3
"""i18n guard (pre-commit + CI).

1. Every catalog (vi, en) has the SAME set of keys.
2. Each key has the same set of {name} placeholders across languages.
3. Plural keys have every CLDR form required by each language (en: one+other; vi: other).
4. Every key used in code/templates — t("..."), tr.t("..."), _("...") — exists in the catalog.
5. No hard-coded Vietnamese (diacritic) strings in UI code (tray, web templates) — they must go through the catalog.
"""

from __future__ import annotations

import argparse
import ast
import json
import pathlib
import re
import string
import sys

REQUIRED_PLURALS = {"vi": {"other"}, "en": {"one", "other"}}
KEY_USE = re.compile(r"""(?:\bt|\b_|\.t)\(\s*["']([a-z0-9_]+(?:\.[a-z0-9_]+)+)["']""")
VI_CHARS = re.compile(r"[ăâđêôơưáàảãạấầẩẫậắằẳẵặéèẻẽẹếềểễệíìỉĩịóòỏõọốồổỗộớờởỡợúùủũụứừửữựýỳỷỹỵ]", re.I)
STR_LIT = re.compile(r"""(["'])((?:(?!\1).){2,})\1""")
UI_CODE_GLOBS = [
    "apps/agent/tray/**/*.py",
    "apps/agent/tray/**/*.qml",
    "apps/server/ogk_server/web/**/*.py",
    "apps/server/ogk_server/web/templates/**/*.html",
]
CODE_GLOBS = ["apps/**/*.py", "apps/**/*.html", "apps/**/*.qml", "packages/**/*.py", "reference/*.py"]


def ph(v) -> set[str]:
    vals = v.values() if isinstance(v, dict) else [v]
    return {n for x in vals for _, n, _, _ in string.Formatter().parse(x) if n}


def ui_literals(p: pathlib.Path, text: str):
    """Strings that may appear in the UI. Python: every str literal EXCEPT docstrings. HTML/QML: literals outside comments."""
    if p.suffix == ".py":
        tree = ast.parse(text)
        docstrings = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body:
                first = node.body[0]
                if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
                    docstrings.add(id(first.value))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings:
                yield node.lineno, node.value
        return
    for i, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith(("#", "//", "{#", "<!--")):
            continue
        for m in STR_LIT.finditer(line):
            yield i, m.group(2)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--locales", default=None, help="catalog folder (auto-detected by default)")
    ap.add_argument("--root", default=".")
    a = ap.parse_args()
    root = pathlib.Path(a.root)
    cands = (
        [pathlib.Path(a.locales)]
        if a.locales
        else [root / "packages/ogk_core/ogk_core/locales", root / "reference/locales"]
    )
    loc_dir = next((c for c in cands if c.exists()), None)
    if not loc_dir:
        print("check_i18n: locales folder not found", file=sys.stderr)
        return 1
    cats = {p.stem: json.loads(p.read_text("utf-8")) for p in sorted(loc_dir.glob("*.json"))}
    errs: list[str] = []
    base = cats.get("vi", {})
    for loc, cat in cats.items():
        for k in base.keys() - cat.keys():
            errs.append(f"{loc}.json is missing key '{k}'")
        for k in cat.keys() - base.keys():
            errs.append(f"{loc}.json has extra key '{k}' (not in vi.json)")
        for k, v in cat.items():
            if k in base and ph(v) != ph(base[k]):
                errs.append(f"{loc}.json '{k}': placeholder {sorted(ph(v))} ≠ vi {sorted(ph(base[k]))}")
            if isinstance(v, dict) and (need := REQUIRED_PLURALS.get(loc, {"other"}) - v.keys()):
                errs.append(f"{loc}.json '{k}': missing plural forms {sorted(need)}")
    keys = set(base)
    for g in CODE_GLOBS:
        for p in root.glob(g):
            if "test" in p.name:
                continue
            for m in KEY_USE.finditer(p.read_text("utf-8", errors="ignore")):
                if m.group(1) not in keys and not m.group(1).startswith(("blocked.", "reason.", "category.")):
                    errs.append(f"{p}: key '{m.group(1)}' is not in the catalog")
    for g in UI_CODE_GLOBS:
        for p in root.glob(g):
            if p.name.startswith("fake_") or "fixtures" in p.parts:  # fake demo data, not UI strings
                continue
            text = p.read_text("utf-8", errors="ignore")
            for lineno, lit in ui_literals(p, text):
                if VI_CHARS.search(lit):
                    errs.append(f"{p}:{lineno}: hard-coded display string '{lit[:40]}' — use the catalog")
    for e in errs:
        print("I18N:", e, file=sys.stderr)
    print(f"check_i18n: {'FAIL' if errs else 'OK'} ({len(cats)} languages, {len(keys)} keys)")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
