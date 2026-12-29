#!/usr/bin/env python3
"""The ONE development command set for the whole team, Claude Code and CI (stdlib only, runs on Windows/macOS/Linux).

    python tools/dev.py doctor        # check the machine: git, uv, gh, python, git config
    python tools/dev.py setup         # uv sync + pre-commit install
    python tools/dev.py setup --tray  # also PySide6, to run the tray tests here (CI always does)
    python tools/dev.py check         # EVERY check CI runs (the agent must run it before reporting "done")
    python tools/dev.py check --fast  # skip slow tests
    python tools/dev.py test [-k expr]
    python tools/dev.py fmt

A step whose tool or folder is missing (e.g. apps/ not scaffolded yet) is SKIPPED instead of failing,
so this works from day one.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PY = sys.executable
UV = shutil.which("uv")
FILE_ARGS_MAX = 24_000  # characters of file names per command, well under the Windows limit
results: list[tuple[str, str]] = []


def run(name: str, cmd: list[str], *, needs: list[str] | None = None, cwd: Path = ROOT) -> bool:
    if needs and not any((ROOT / n).exists() for n in needs):
        results.append((name, "SKIP (missing " + ", ".join(needs) + ")"))
        return True
    print(f"\n> {name}: {' '.join(cmd)}", flush=True)
    code = subprocess.call(cmd, cwd=cwd)
    results.append((name, "OK" if code == 0 else f"FAIL ({code})"))
    return code == 0


def run_on_files(name: str, cmd: list[str], files: list[str]) -> bool:
    """Run ``cmd`` over every file, in batches: Windows refuses a command line over 32 767 characters."""
    batches: list[list[str]] = [[]]
    size = 0
    for file in files:
        if size + len(file) + 3 > FILE_ARGS_MAX:  # 3: a space and two quotes
            batches.append([])
            size = 0
        batches[-1].append(file)
        size += len(file) + 3
    print(f"\n> {name}: {' '.join(cmd)} <{len(files)} files in {len(batches)} batches>", flush=True)
    codes = [subprocess.call([*cmd, *batch], cwd=ROOT) for batch in batches]
    code = next((c for c in codes if c), 0)  # a killed batch is negative: still a failure
    results.append((name, "OK" if code == 0 else f"FAIL ({code})"))
    return code == 0


def uvrun(*args: str) -> list[str]:
    return [UV, "run", *args] if UV and (ROOT / "pyproject.toml").exists() else [PY, "-m", *args]


def summary() -> int:
    print("\n" + "=" * 60)
    width = max(len(n) for n, _ in results) if results else 10
    for n, r in results:
        print(f"  {n:<{width}}  {r}")
    failed = [n for n, r in results if r.startswith("FAIL")]
    print("=" * 60 + ("\nRESULT: FAIL - " + ", ".join(failed) if failed else "\nRESULT: OK"))
    return 1 if failed else 0


def cmd_doctor(_: argparse.Namespace) -> int:
    ok = True
    for tool, why in [
        ("git", "required"),
        ("uv", "Python/package manager"),
        ("gh", "GitHub CLI: issues/PRs"),
        ("pre-commit", "or run it through uv"),
    ]:
        path = shutil.which(tool)
        print(f"  {tool:<11} {'OK ' + path if path else 'MISSING'}  ({why})")
        ok &= bool(path) or tool in ("pre-commit",)
    print(
        f"  python      OK {sys.version.split()[0]} ({PY})"
        + ("" if sys.version_info >= (3, 12) else "  WARN needs >= 3.12")
    )

    def git_cfg(key: str) -> str:
        return subprocess.run(["git", "config", "--get", key], capture_output=True, text=True, cwd=ROOT).stdout.strip()

    for key in ("user.name", "user.email"):
        v = git_cfg(key)
        print(f"  git {key:<9} {v or 'MISSING'}")
        ok &= bool(v)
    print(
        f"  core.autocrlf {git_cfg('core.autocrlf') or '(default)'} - the repo uses .gitattributes, so any value is safe"
    )
    hooks = (ROOT / ".git" / "hooks" / "pre-commit").exists()
    print(f"  pre-commit hook {'OK installed' if hooks else 'MISSING - python tools/dev.py setup'}")
    if shutil.which("gh"):
        auth = subprocess.run(["gh", "auth", "status"], capture_output=True, text=True).returncode == 0
        print(f"  gh auth     {'OK' if auth else 'MISSING - run: gh auth login'}")
    return 0 if ok else 1


def cmd_setup(a: argparse.Namespace) -> int:
    if UV and (ROOT / "pyproject.toml").exists():
        tray = ["--extra", "tray"] if a.tray or os.environ.get("CI") else []  # Qt is a large download
        run("uv sync", [UV, "sync", "--all-packages", "--dev", *tray])
    else:
        results.append(("uv sync", "SKIP (missing pyproject.toml or uv)"))
    pc = shutil.which("pre-commit")
    if os.environ.get("CI"):
        results.append(("pre-commit install", "SKIP (CI)"))
    elif pc or UV:
        run(
            "pre-commit install",
            ([pc] if pc else [UV, "tool", "run", "pre-commit"])
            + ["install", "--install-hooks", "--hook-type", "pre-commit", "--hook-type", "commit-msg"],
        )
    return summary()


def cmd_check(a: argparse.Namespace) -> int:
    run("guard: privacy", [PY, "tools/guards/check_privacy.py"])
    run("guard: i18n VI/EN", [PY, "tools/guards/check_i18n.py"])
    run("guard: docs VI/EN sync", [PY, "tools/guards/check_docs_sync.py"])
    files = [
        str(p.relative_to(ROOT))
        for d in ("packages", "apps", "reference")
        for p in (ROOT / d).rglob("*.py")
        if ".venv" not in p.parts
    ]
    run_on_files("guard: forbidden code", [PY, "tools/guards/scan_files.py"], files)
    if shutil.which("ruff") or UV:
        run("ruff lint", uvrun("ruff", "check", ".") if UV else ["ruff", "check", "."], needs=["pyproject.toml"])
        run(
            "ruff format",
            uvrun("ruff", "format", "--check", ".") if UV else ["ruff", "format", "--check", "."],
            needs=["pyproject.toml"],
        )
    run("mypy core + server", uvrun("mypy"), needs=["packages/ogk_core"])  # scope comes from [tool.mypy] files
    run("import contracts", uvrun("lint-imports"), needs=["packages/ogk_core"])
    if (ROOT / "apps/server/migrations").exists():
        run("alembic 1 head", uvrun("python", "tools/guards/check_alembic_heads.py"))
    marker = "not windows and not slow" if a.fast else ("not windows" if os.name != "nt" else "")
    pyt = uvrun("pytest", "-q", *(["-m", marker] if marker else []))
    run("pytest", pyt, needs=["packages/ogk_core", "apps"])
    run(
        "pytest reference",
        [PY, "-m", "pytest", "-q", "-p", "no:cacheprovider"],
        cwd=ROOT / "reference",
        needs=["reference"],
    )
    return summary()


def cmd_test(a: argparse.Namespace) -> int:
    extra = ["-k", a.k] if a.k else []
    run("pytest", uvrun("pytest", "-q", *extra), needs=["packages/ogk_core", "apps"])
    run("pytest reference", [PY, "-m", "pytest", "-q", "-p", "no:cacheprovider", *extra], cwd=ROOT / "reference")
    return summary()


def cmd_fmt(_: argparse.Namespace) -> int:
    run("ruff fix", uvrun("ruff", "check", "--fix", "."), needs=["pyproject.toml"])
    run("ruff format", uvrun("ruff", "format", "."), needs=["pyproject.toml"])
    return summary()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("doctor").set_defaults(fn=cmd_doctor)
    s = sub.add_parser("setup")
    s.add_argument("--tray", action="store_true")
    s.set_defaults(fn=cmd_setup)
    c = sub.add_parser("check")
    c.add_argument("--fast", action="store_true")
    c.set_defaults(fn=cmd_check)
    t = sub.add_parser("test")
    t.add_argument("-k")
    t.set_defaults(fn=cmd_test)
    sub.add_parser("fmt").set_defaults(fn=cmd_fmt)
    a = ap.parse_args()
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
