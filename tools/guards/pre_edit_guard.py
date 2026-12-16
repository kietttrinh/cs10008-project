#!/usr/bin/env python3
"""PreToolUse hook (Claude Code): blocks edits that violate OGK's Forbidden list / security rules.

Reads the hook JSON from stdin. Exit code 2 + a stderr message → Claude Code blocks the action and tells the agent why.
Only source files are checked; docs (.md) may mention these keywords to explain them.
"""

from __future__ import annotations

import json
import pathlib
import re
import sys

RULES: list[tuple[str, str]] = [
    (r"verify\s*=\s*False", "Disabling TLS verification (verify=False) is forbidden — use the OGK CA + pinning."),
    (
        r"SetWindowsHookEx|pynput\.keyboard|keyboard\.on_press|GetAsyncKeyState",
        "Keystroke capture (keylogger) is on the Forbidden list.",
    ),
    (r"ImageGrab\.grab|import\s+mss|pyautogui\.screenshot|BitBlt", "Screen capture is on the Forbidden list."),
    (r"GetWindowText", "Reading window titles violates NT2 (use the exe name only)."),
    (r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", "Never put private keys in source code."),
    (
        r"(?i)(secret|password|api_key|signing_key)\s*=\s*['\"][^'\"]{8,}['\"]",
        "Looks like a hard-coded secret — read it from env/DPAPI.",
    ),
    (
        r"\brandom\.(?:random|randint|choice|getrandbits)\(.*(?:token|secret|code|nonce)",
        "Use `secrets` for secret values.",
    ),
    (
        r"(?i)(google-analytics|sentry_sdk\.init|mixpanel|segment\.io|fonts\.googleapis)",
        "Sending data to / loading resources from third parties is forbidden.",
    ),
    (
        r"(?i)\b(stealth|hide_process|rootkit|anti_uninstall)\b",
        "Hidden mode / anti-uninstall is on the Forbidden list.",
    ),
]
# TLS-skipping tokens are NOT in RULES: they are allowed a fixed number of times in exact files
# listed in tls_exemptions.json (the DNS-over-TLS upstream needs them once each, see T-064).
# Each entry is (token name as written in the allowlist, regex that finds it).
TLS_TOKENS: list[tuple[str, re.Pattern[str]]] = [
    ("CERT_NONE", re.compile(r"CERT_NONE")),
    ("check_hostname = False", re.compile(r"check_hostname\s*=\s*False")),
    ("_create_unverified_context", re.compile(r"_create_unverified_context")),
]
# This token can never be allowlisted, so an allowlist entry for it is rejected as a typo/attack.
NEVER_ALLOWED = "_create_unverified_context"
EXEMPTIONS_PATH = pathlib.Path(__file__).with_name("tls_exemptions.json")
# tools/guards/pre_edit_guard.py -> parents[2] is the repository root. Allowlist keys are paths
# relative to it, and the file being checked must live under it to be matched at all.
GUARD_ROOT = pathlib.Path(__file__).resolve().parents[2]
_DRIVE = re.compile(r"[A-Za-z]:/")


def _bad_exemptions(reason: str) -> ValueError:
    return ValueError(f"tls_exemptions.json is invalid ({reason}); refusing to run (fail closed).")


def _is_absolute(norm: str) -> bool:
    """True for POSIX absolute paths and Windows drive paths (already written with forward slashes)."""
    return norm.startswith("/") or bool(_DRIVE.match(norm))


def _is_clean_key(key: object) -> bool:
    """An allowlist key must already be in the canonical form we compare against.

    Rejected: empty, absolute, backslashes, `..` segments, a leading `./`, doubled or trailing slashes.
    Comparing against PurePosixPath's own normal form catches the last three in one check.
    """
    if not isinstance(key, str) or not key or "\\" in key or _is_absolute(key):
        return False
    parts = pathlib.PurePosixPath(key).parts
    return ".." not in parts and key == "/".join(parts)


def _check_shape(data: object) -> dict:
    """Validate {"files": {path: {token: count}}}; raise ValueError on anything else."""
    if not isinstance(data, dict) or not isinstance(data.get("files"), dict):
        raise _bad_exemptions('top level must be {"files": {...}}')
    known = {name for name, _ in TLS_TOKENS} - {NEVER_ALLOWED}
    for key, counts in data["files"].items():
        if not _is_clean_key(key):
            raise _bad_exemptions(f"key {key!r} must be a clean repo-relative path with forward slashes")
        if not isinstance(counts, dict):
            raise _bad_exemptions(f"entry {key!r} must map token names to counts")
        for token, count in counts.items():
            if token not in known:
                raise _bad_exemptions(f"entry {key!r} has unknown or never-allowed token {token!r}")
            if isinstance(count, bool) or not isinstance(count, int) or count < 0:
                raise _bad_exemptions(f"entry {key!r}: count for {token!r} must be an integer >= 0")
    return data


def load_exemptions(path: pathlib.Path | None = None) -> dict:
    """Read the TLS allowlist. A missing file means no exemptions; a broken file raises ValueError.

    Owner: SV-Server (shared edit by SV-Client) · Task: T-064
    Why fail closed: if a broken allowlist silently meant "allow everything" (or crashed into
    "allow"), a typo would switch the TLS guard off without anyone noticing.
    """
    target = path or EXEMPTIONS_PATH
    if not target.exists():
        return {"files": {}}
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise _bad_exemptions(str(exc)) from exc
    return _check_shape(data)


def _root_relative(path: str, root: pathlib.PurePath) -> str | None:
    """Turn a checked path into a repo-relative POSIX path, or None if it is not safely inside `root`.

    Owner: SV-Server (shared edit by SV-Client) · Task: T-064
    Why: matching by "path ends with the key" let apps/server/<key> inherit the exemption. Now an
    absolute path must start with the root, a relative path is already root-relative, and `..`
    segments are refused, so only the one real file can ever equal a key.
    """
    norm = path.replace("\\", "/")
    root_prefix = root.as_posix().rstrip("/") + "/"
    if _is_absolute(norm):
        # A Windows path (`X:` drive) names the same file in any letter case, so its root prefix is
        # compared case-insensitively; a POSIX path, and everything below the root, stays exact.
        head = norm[: len(root_prefix)]
        same_root = head.lower() == root_prefix.lower() if _DRIVE.match(norm) else head == root_prefix
        if not same_root:
            return None
        norm = norm[len(root_prefix) :]
    parts = pathlib.PurePosixPath(norm).parts
    if not parts or ".." in parts:
        return None
    return "/".join(parts)


def _allowed_counts(path: str, exemptions: dict, root: pathlib.PurePath) -> dict:
    """Allowed token counts for this file: only an EXACT match with an allowlist key counts."""
    rel = _root_relative(path, root)
    if rel is None:
        return {}
    return dict(exemptions.get("files", {}).get(rel, {}))


def tls_findings(
    path: str, text: str, exemptions: dict, root: pathlib.PurePath | None = None, exact: bool = False
) -> list[tuple[int, str]]:
    """Return (offset of the first occurrence, message) for every TLS token used wrongly.

    `root` is the repository root (default: this guard's own repository); tests pass a fake one.
    `exact` is for a whole-file scan: an allowlisted token must then appear exactly as often as
    allowed, so an approval that is no longer used is reported instead of lingering. The edit hook
    sees only a fragment and keeps the default upper bound.
    Owner: SV-Server (shared edit by SV-Client) · Task: T-064
    """
    allowed = _allowed_counts(path, exemptions, root or GUARD_ROOT)
    found: list[tuple[int, str]] = []
    for name, pattern in TLS_TOKENS:
        matches = list(pattern.finditer(text))
        limit = 0 if name == NEVER_ALLOWED else allowed.get(name, 0)
        if len(matches) > limit:
            msg = (
                "Skipping certificate verification is forbidden "
                f"({name}: {len(matches)} found, {limit} allowed in this file)."
            )
            found.append((matches[0].start(), msg))
        elif exact and len(matches) < limit:
            msg = (
                f"Stale TLS allowance ({name}: {len(matches)} found, {limit} allowed in this file); "
                "lower the count in tls_exemptions.json (or remove the entry) so the approval matches the code."
            )
            found.append((0, msg))
    return found


def tls_violations(path: str, text: str, exemptions: dict, root: pathlib.PurePath | None = None) -> list[str]:
    """Return one message per TLS-skipping token that appears more often than this file may use it.

    Owner: SV-Server (shared edit by SV-Client) · Task: T-064
    """
    return [msg for _, msg in tls_findings(path, text, exemptions, root)]


def stale_exemptions(root: pathlib.Path, exemptions: dict) -> list[str]:
    """Report allowlist keys whose file is gone, so a dead entry cannot be reused by a new file.

    Owner: SV-Server (shared edit by SV-Client) · Task: T-064
    """
    return [
        f"tls_exemptions.json lists {key} but that file does not exist; remove the entry."
        for key in exemptions.get("files", {})
        if not (root / key).is_file()
    ]


CODE_EXT = (".py", ".js", ".ts", ".html", ".jinja", ".j2", ".ps1", ".iss", ".toml", ".yaml", ".yml", ".json")
# Infrastructure that is not inspected, matched on the repository-relative path (never on a substring):
# the guard's own folder, and deliberately bad fixtures in a tests/ folder one or two levels deep.
_SKIP_PATTERN = re.compile(r"tools/guards/|(?:apps/[^/]+|packages/[^/]+|tools)/tests/fixtures/forbidden_")


def is_skipped(path: str, root: pathlib.PurePath | None = None) -> bool:
    """True only for the guard's own files and the forbidden-code fixtures under the repository root.

    Owner: SV-Server (shared edit by SV-Client) · Task: T-064
    Why: matching "the path contains tools/guards/" let apps/server/tools/guards/x.py escape every
    rule. A path outside the root, or with `..` segments, is never skipped, so it gets inspected.
    """
    rel = _root_relative(path, root or GUARD_ROOT)
    return rel is not None and _SKIP_PATTERN.match(rel) is not None


def collect_text(tool_input: dict) -> str:
    parts = [tool_input.get("content", ""), tool_input.get("new_string", "")]
    for e in tool_input.get("edits", []) or []:
        parts.append(e.get("new_string", ""))
    return "\n".join(p for p in parts if p)


def main() -> int:
    """Hook entry point: exit 2 blocks the edit, exit 0 allows it.

    Limit to know about: for an Edit the hook only sees the changed fragment (`new_string`), not
    the whole file, so here the TLS counts are checked per fragment. The exact-count rule for the
    WHOLE file is enforced by scan_files.py in CI (`python tools/dev.py check`).
    """
    try:
        payload = json.load(sys.stdin)
    except json.JSONDecodeError:
        return 0
    ti = payload.get("tool_input", {}) or {}
    path = str(ti.get("file_path", ""))
    if not path.endswith(CODE_EXT) or is_skipped(path):
        return 0
    text = collect_text(ti)
    try:
        exemptions = load_exemptions()
    except ValueError as exc:
        print(f"[OGK guard] {exc}", file=sys.stderr)
        return 2
    hits = [msg for pat, msg in RULES if re.search(pat, text)]
    hits += tls_violations(path, text, exemptions)
    if hits:
        print(
            f"[OGK guard] Blocked edit to {path}:\n- "
            + "\n- ".join(hits)
            + "\nSee CLAUDE.md (Forbidden list, Technical rules). If this is a false positive, explain it to the user.",
            file=sys.stderr,
        )
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
