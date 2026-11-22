#!/usr/bin/env python3
"""PreToolUse hook (Claude Code): blocks edits that violate OGK's Forbidden list / security rules.

Reads the hook JSON from stdin. Exit code 2 + a stderr message → Claude Code blocks the action and tells the agent why.
Only source files are checked; docs (.md) may mention these keywords to explain them.
"""

from __future__ import annotations

import json
import re
import sys

RULES: list[tuple[str, str]] = [
    (r"verify\s*=\s*False", "Disabling TLS verification (verify=False) is forbidden — use the OGK CA + pinning."),
    (
        r"_create_unverified_context|CERT_NONE|check_hostname\s*=\s*False",
        "Skipping certificate verification is forbidden.",
    ),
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
CODE_EXT = (".py", ".js", ".ts", ".html", ".jinja", ".j2", ".ps1", ".iss", ".toml", ".yaml", ".yml", ".json")
SKIP_PARTS = ("tools/guards/", "/tests/fixtures/forbidden_")


def collect_text(tool_input: dict) -> str:
    parts = [tool_input.get("content", ""), tool_input.get("new_string", "")]
    for e in tool_input.get("edits", []) or []:
        parts.append(e.get("new_string", ""))
    return "\n".join(p for p in parts if p)


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except json.JSONDecodeError:
        return 0
    ti = payload.get("tool_input", {}) or {}
    path = str(ti.get("file_path", ""))
    if not path.endswith(CODE_EXT) or any(s in path.replace("\\", "/") for s in SKIP_PARTS):
        return 0
    text = collect_text(ti)
    hits = [msg for pat, msg in RULES if re.search(pat, text)]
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
