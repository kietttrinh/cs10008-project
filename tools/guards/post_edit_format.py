#!/usr/bin/env python3
"""PostToolUse hook: format + autofix the just-edited Python file with ruff (if available). Never blocks."""

import json
import shutil
import subprocess
import sys

try:
    path = json.load(sys.stdin).get("tool_input", {}).get("file_path", "")
except Exception:
    sys.exit(0)
if path.endswith(".py"):
    ruff = shutil.which("ruff")
    cmd = [ruff] if ruff else (["uv", "run", "ruff"] if shutil.which("uv") else None)
    if cmd:
        subprocess.run([*cmd, "format", path], capture_output=True)
        subprocess.run([*cmd, "check", "--fix", path], capture_output=True)
sys.exit(0)
