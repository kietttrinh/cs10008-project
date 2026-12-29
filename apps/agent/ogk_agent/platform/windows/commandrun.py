"""Run PowerShell through one boundary so adapter logic can use canned results."""

from __future__ import annotations

import json
import os
import re
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address, ip_address
from pathlib import PureWindowsPath
from typing import Any, Protocol


@dataclass(frozen=True, slots=True)
class CommandResult:
    """Keep output and exit status separate so failures cannot look like empty results."""

    returncode: int
    stdout: str
    stderr: str


class CommandRunner(Protocol):
    """Accept arguments as a sequence so no operating-system shell is needed."""

    def run(self, args: Sequence[str], *, timeout: float = 20.0) -> CommandResult: ...


class SubprocessCommandRunner(CommandRunner):
    """Capture output and bound the wait so a stuck provider cannot hang the agent."""

    def run(self, args: Sequence[str], *, timeout: float = 20.0) -> CommandResult:
        result = subprocess.run(args, shell=False, capture_output=True, text=True, encoding="utf-8", timeout=timeout)  # noqa: S603
        return CommandResult(result.returncode, result.stdout, result.stderr)


class PowerShell:
    """Target the system executable and share its JSON and error handling."""

    def __init__(self, runner: CommandRunner | None = None, *, timeout: float = 20.0) -> None:
        self._runner = runner if runner is not None else SubprocessCommandRunner()
        self._timeout = timeout  # seconds that one PowerShell process may take

    def run(self, *arguments: str) -> str:
        """Run trusted script tokens with any variable values validated by the caller."""
        root = PureWindowsPath(os.environ.get("SystemRoot", r"C:\Windows"))
        executable = root / r"System32\WindowsPowerShell\v1.0\powershell.exe"
        result = self._runner.run(
            [
                str(executable),
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                "$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);",
                *arguments,
            ],
            timeout=self._timeout,
        )
        if result.returncode:
            # Provider errors can contain interface names, so keep them out of agent logs.
            raise RuntimeError(f"PowerShell exited with code {result.returncode}")
        return result.stdout

    def rows(self, *arguments: str) -> list[dict[str, Any]]:
        """Normalize a single JSON object, several objects, or no output to a list."""
        output = self.run(*arguments, "|", "ConvertTo-Json", "-Compress").strip()
        value = json.loads(output) if output else None
        if value is None:
            return []
        if isinstance(value, dict):
            return [value]
        if isinstance(value, list) and all(isinstance(row, dict) for row in value):
            return value
        raise ValueError("Expected PowerShell JSON objects")


def allow_missing(*arguments: str) -> tuple[str, ...]:
    """Allow a lookup with no match without hiding provider or permission errors."""
    return (
        "& { try {",
        *arguments,
        "} catch { if ($_.CategoryInfo.Category -ne 'ObjectNotFound') { throw } } }",
    )


def checked_int(value: int, *, minimum: int = 0, maximum: int = 2**32 - 1) -> int:
    """Validate the number before placing it in the PowerShell script."""
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError("Expected an integer")
    value = int(value)
    if not minimum <= value <= maximum:
        raise ValueError("Integer out of range")
    return value


# Letters, digits, space, dot, underscore, hyphen: no quote, backtick, dollar, semicolon or newline.
_SAFE_NAME = re.compile(r"[A-Za-z0-9 ._-]{1,128}")


def checked_name(value: str) -> str:
    """Allow only plain text in a name that is placed between quotes in a PowerShell command.

    PowerShell reads every token after -Command as script text, so a quote or a `$(...)` in a
    name could end the string and run something else. A whitelist is safer than escaping.
    `fullmatch` is used because `$` in a pattern would let a trailing newline through.
    """
    if not isinstance(value, str) or _SAFE_NAME.fullmatch(value) is None:
        raise ValueError("Unsafe name for a PowerShell command")
    return value


def checked_group(value: str) -> str:
    """Allow only plain text in a firewall group name, with the same rules as `checked_name`.

    Owner: SV-Client · Task: T-083
    """
    return checked_name(value)


def checked_rule_name(value: str) -> str:
    """Allow only plain text in a firewall rule `-Name`, with the same rules as `checked_name`.

    Owner: SV-Client · Task: T-083
    """
    return checked_name(value)


def checked_address(value: str, *, allow_scope: bool = False) -> IPv4Address | IPv6Address:
    """Limit IPv6 zones to numeric Windows interface indexes, which are safe to quote."""
    if not isinstance(value, str):
        raise ValueError("Expected an IP address string")
    address = ip_address(value)
    if isinstance(address, IPv6Address) and address.scope_id is not None:
        scope = address.scope_id
        if not allow_scope or not scope.isascii() or not scope.isdecimal():
            raise ValueError("Invalid IPv6 scope")
    return address


def address_list(addresses: Sequence[str]) -> str:
    """Quote already validated addresses for a PowerShell array argument."""
    return "(" + ",".join(f"'{address}'" for address in addresses) + ")"


_SAFE_PROGRAM_PATH = re.compile(r"[A-Za-z]:\\[\w .()\\-]+")


def checked_program_path(path: PureWindowsPath) -> str:
    """Accept absolute local paths with no characters that can change the script.

    Owner: SV-Client · Task: T-081
    """
    value = str(path)
    if not path.is_absolute() or ".." in path.parts or _SAFE_PROGRAM_PATH.fullmatch(value) is None:
        raise ValueError("Unsafe program path for a PowerShell command")
    return value
