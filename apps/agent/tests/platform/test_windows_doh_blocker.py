"""Exercise firewall naming and policy restore without touching Windows."""

import json
import re
import subprocess
import sys
import tempfile
from collections import Counter
from collections.abc import Sequence
from itertools import count
from pathlib import Path, PureWindowsPath
from typing import Any

import pytest
from ogk_agent.platform.ports import DohEndpoint, DohStatus
from ogk_agent.platform.windows.commandrun import CommandResult, PowerShell
from ogk_agent.platform.windows.firewall import (
    DohBackupError,
    FileBackupStore,
    PolicyBackup,
    RegistryValue,
    WindowsDohBlocker,
)

ROOT = r"SOFTWARE\Policies"
CHROME = ROOT + r"\Google\Chrome"
EDGE = ROOT + r"\Microsoft\Edge"
FIREFOX = ROOT + r"\Mozilla\Firefox\DNSOverHTTPS"
BRAVE = ROOT + r"\BraveSoftware\Brave"
FIREFOX_PROXY = ROOT + r"\Mozilla\Firefox\Proxy"
LEGACY_POLICIES = (
    (CHROME, "DnsOverHttpsMode"),
    (EDGE, "DnsOverHttpsMode"),
    (FIREFOX, "Enabled"),
    (FIREFOX, "Locked"),
)
DNS_POLICY_VALUES = {
    (browser, name): value
    for browser in (CHROME, EDGE, BRAVE)
    for name, value in (("DnsOverHttpsMode", ("off", 1)), ("BuiltInDnsClientEnabled", (0, 4)))
} | {(FIREFOX, "Enabled"): (0, 4), (FIREFOX, "Locked"): (1, 4)}
PROXY_POLICY_VALUES = {
    (browser, "ProxySettings"): ('{"ProxyMode":"direct"}', 1) for browser in (CHROME, EDGE, BRAVE)
} | {(FIREFOX_PROXY, "Mode"): ("none", 1), (FIREFOX_PROXY, "Locked"): (1, 4)}
POLICY_VALUES = DNS_POLICY_VALUES | PROXY_POLICY_VALUES
LOOPBACK_EXCLUDED = (
    "('0.0.0.0-126.255.255.255','128.0.0.0-255.255.255.255','::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')"
)
INSTALLED_PROGRAMS = {
    PureWindowsPath(path)
    for path in (
        r"D:\Program Files\Google\Chrome\Application\chrome.exe",
        r"D:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        r"D:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"D:\Program Files\Mozilla Firefox\firefox.exe",
        r"D:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
        r"E:\Windows\System32\nslookup.exe",
        r"E:\Windows\System32\curl.exe",
        r"E:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
    )
}
SYSWOW64_PROGRAMS = {
    PureWindowsPath(path)
    for path in (
        r"E:\Windows\SysWOW64\nslookup.exe",
        r"E:\Windows\SysWOW64\curl.exe",
        r"E:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe",
    )
}
ENDPOINTS = (
    DohEndpoint("one.test", ("192.0.2.1", "2001:db8::53")),
    DohEndpoint("two.test", ("198.51.100.2",)),
)


UNRELATED_RULES = {
    "Publisher rule": "",
    "OGKtool rule": "",  # no space after the prefix
    "Other OGK block DoH": "",  # the prefix is not at the start
    "OGK block lookalike": "Contoso",  # a group that is not ours
}


@pytest.fixture(autouse=True)
def private_data_folder(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> None:
    """The default writer lock lives in the data folder; keep it away from a folder other runs share."""
    folder = str(tmp_path_factory.mktemp("service-data"))
    monkeypatch.setattr(tempfile, "tempdir", folder)
    monkeypatch.setenv("PROGRAMDATA", folder)


class FakeRunner:
    """Interpret the firewall commands of the PowerShell store against rules kept in memory.

    It answers the same command lines that Windows PowerShell would receive, so the argument lists
    are checked as well. A call can be made to fail before it runs or after it ran (a lost reply).
    """

    def __init__(self) -> None:
        self.items: dict[str, dict[str, Any]] = {}
        self.calls: list[tuple[str, ...]] = []  # single commands, also when one process ran several
        self.launches: list[tuple[int, float]] = []  # per PowerShell process: script length and time limit
        self.fail_at: int | None = None
        self.fail_mode = "before"
        self._count = 0
        for display, group in UNRELATED_RULES.items():
            self.add_rule(display, group)

    @property
    def rules(self) -> set[str]:
        return {item["display"] for item in self.items.values()}

    def add_rule(self, display: str, group: str = "", *, enabled: bool = True) -> None:
        name = f"{{existing-{len(self.items)}}}"
        self.items[name] = {"display": display, "group": group, "enabled": enabled, "program": "Any"}

    def arm(self, index: int | None, mode: str = "before") -> None:
        self.fail_at, self.fail_mode, self._count = index, mode, 0

    def enabled_ids(self) -> set[str]:
        return {name for name, item in self.items.items() if self._owned(item) and item["enabled"]}

    @staticmethod
    def _owned(item: dict[str, Any], keep: str | None = None) -> bool:
        group, display = item["group"], item["display"].casefold()
        return (group.casefold().startswith("ogk-hard-") and group != keep) or (
            not group and display.startswith("ogk ")
        )

    def run(self, args: Sequence[str], *, timeout: float = 20.0) -> CommandResult:
        self.launches.append((len(subprocess.list2cmdline(args)), timeout))
        for command in split_commands(args[7:]):
            result = self._run_one(command)
            if result.returncode:  # with ErrorActionPreference=Stop the first error ends the script
                return result
        return result

    def _run_one(self, command: tuple[str, ...]) -> CommandResult:
        self.calls.append(command)
        index, self._count = self._count, self._count + 1
        if index == self.fail_at and self.fail_mode == "before":
            return CommandResult(1, "", "lost before the call")
        result = self._execute(command)
        if index == self.fail_at:
            return CommandResult(1, "", "lost reply")
        return result

    def _execute(self, command: tuple[str, ...]) -> CommandResult:
        text = " ".join(command)
        if command[0] == "New-NetFirewallRule":
            return self._create(options(command))
        if command[0] == "Enable-NetFirewallRule":
            for item in self._in_group(options(command)["-Group"]):
                item["enabled"] = True
        elif "Get-NetFirewallPortFilter" in text:
            return CommandResult(0, self._describe(options(command[:6])["-Group"]), "")
        elif "Remove-NetFirewallRule" in text:
            self._remove(command, text)
        else:
            assert "Select-Object" in text and "DisplayName" in text, text
            names = [item["display"] for item in self.items.values() if self._owned(item) and item["enabled"]]
            return CommandResult(0, json.dumps([{"DisplayName": name} for name in names]) if names else "", "")
        return CommandResult(0, "", "")

    def _create(self, given: dict[str, str]) -> CommandResult:
        if given["-Name"] in self.items:
            return CommandResult(1, "", "already exists")
        assert (given["-Direction"], given["-Action"], given["-Profile"], given["-PolicyStore"]) == (
            "Outbound",
            "Block",
            "Any",
            "PersistentStore",
        )
        self.items[given["-Name"]] = {
            "display": given["-DisplayName"],
            "group": given["-Group"],
            "enabled": given["-Enabled"] == "True",
            "protocol": given["-Protocol"],
            "port": given["-RemotePort"],
            "remotes": re.findall(r"'([^']+)'", given["-RemoteAddress"]),
            "program": given.get("-Program", "Any"),
        }
        return CommandResult(0, "", "")

    def _in_group(self, group: str) -> list[dict[str, Any]]:
        return [item for item in self.items.values() if item["group"] == group]

    def _describe(self, group: str) -> str:
        """Answer like ConvertTo-Json: nothing for no rule, one object for one rule, one address as text."""
        rows = [
            {
                "Name": name,
                "Enabled": str(item["enabled"]),
                "Action": "Block",
                "Direction": "Outbound",
                "Profile": "Any",
                "Protocol": item["protocol"],
                "RemotePort": item["port"],
                "RemoteAddress": item["remotes"][0] if len(item["remotes"]) == 1 else item["remotes"],
                "Program": item["program"],
            }
            for name, item in self.items.items()
            if item["group"] == group
        ]
        if not rows:
            return ""
        return json.dumps(rows[0] if len(rows) == 1 else rows)

    def _remove(self, command: tuple[str, ...], text: str) -> None:
        if "-Group" in command:
            doomed = [name for name, item in self.items.items() if item["group"] == options(command[:6])["-Group"]]
        else:
            keep = re.search(r"\$_\.Group -ne '([^']+)'", text)
            doomed = [name for name, item in self.items.items() if self._owned(item, keep.group(1) if keep else None)]
        for name in doomed:
            del self.items[name]


def split_commands(tokens: Sequence[str]) -> list[tuple[str, ...]]:
    """Split one script at its `;` tokens, the way PowerShell runs several commands in one process."""
    commands: list[list[str]] = [[]]
    for token in tokens:
        if token == ";":
            commands.append([])
        else:
            commands[-1].append(token)
    return [tuple(command) for command in commands]


def options(command: Sequence[str]) -> dict[str, str]:
    """Read `-Name 'value'` pairs of a cmdlet call; the quotes around values are removed."""
    pairs = {}
    for position, token in enumerate(command):
        if token.startswith("-") and position + 1 < len(command) and not command[position + 1].startswith("-"):
            pairs[token] = command[position + 1].strip("'")
    return pairs


class MemoryBackup:
    """Keep the first snapshot available across blocker instances."""

    def __init__(self) -> None:
        self.data: dict[str, PolicyBackup | None] = {}

    def get(self, key: str) -> PolicyBackup | None:
        return self.data.get(key)

    def put(self, key: str, value: PolicyBackup | None) -> None:
        self.data[key] = value


class FakeRegistry:
    """Keep key existence separate from values so empty keys can be restored."""

    def __init__(self, backup: MemoryBackup | FileBackupStore) -> None:
        self.keys = {ROOT, ROOT + r"\Google", CHROME, ROOT + r"\Microsoft", EDGE}
        self.values: dict[tuple[str, str], RegistryValue] = {
            (CHROME, "DnsOverHttpsMode"): (b"original", 3),
            (EDGE, "UnrelatedPolicy"): (42, 4),
        }
        self.backup = backup

    def key_exists(self, path: str) -> bool:
        return path in self.keys

    def read(self, path: str, name: str) -> RegistryValue | None:
        return self.values.get((path, name))

    def write(self, path: str, name: str, value: RegistryValue) -> None:
        assert self.backup.get("browser_policies") is not None
        self.keys.update(path[:index] for index, char in enumerate(path) if char == "\\" and index > len(ROOT))
        self.keys.add(path)
        self.values[path, name] = value

    def delete_value(self, path: str, name: str) -> None:
        self.values.pop((path, name), None)

    def delete_empty_key(self, path: str) -> None:
        if not any(key == path for key, _ in self.values) and not any(key.startswith(path + "\\") for key in self.keys):
            self.keys.discard(path)


def test_apply_is_idempotent_and_restore_keeps_unrelated_rules_and_values() -> None:
    runner, backup = FakeRunner(), MemoryBackup()
    registry = FakeRegistry(backup)
    old_rules, old_keys, old_values = runner.rules.copy(), registry.keys.copy(), registry.values.copy()
    blocker = WindowsDohBlocker(runner=runner, backup_store=backup, registry=registry, environ={})

    blocker.apply(ENDPOINTS)
    blocker.apply(ENDPOINTS)
    assert len(runner.items) == len(UNRELATED_RULES) + 6  # the second call replaced the first generation

    status = blocker.status()
    assert status.firewall_rules == 6
    assert (status.doh_rules, status.dot_rules, status.dns_rules) == (4, 2, 0)
    assert set(status.browser_policies) == {
        "/".join((*PureWindowsPath(path).parts[3:], name)) for path, name in POLICY_VALUES
    }
    assert {key: registry.values[key] for key in POLICY_VALUES} == POLICY_VALUES
    assert runner.rules - old_rules == {
        f"OGK block DoH {host} {proto} 443" for host in ("one.test", "two.test") for proto in ("TCP", "UDP")
    } | {"OGK block DoT TCP 853", "OGK block DoT UDP 853"}

    WindowsDohBlocker(runner=runner, backup_store=backup, registry=registry).restore()
    blocker.restore()
    assert blocker.status() == DohStatus(0, ())
    assert runner.rules == old_rules
    assert registry.values == old_values
    assert registry.keys == old_keys


def test_restore_keeps_an_empty_key_that_existed_before_apply() -> None:
    """Only keys that apply created may be deleted: an empty key someone else made stays."""
    runner, backup = FakeRunner(), MemoryBackup()
    registry = FakeRegistry(backup)
    registry.keys.add(ROOT + r"\Mozilla")  # exists and is empty before OGK runs
    old_keys = registry.keys.copy()
    blocker = WindowsDohBlocker(runner=runner, backup_store=backup, registry=registry)
    blocker.apply(ENDPOINTS)
    assert FIREFOX in registry.keys
    blocker.restore()
    assert registry.keys == old_keys


def test_rules_use_exact_powershell_arguments() -> None:
    runner, backup = FakeRunner(), MemoryBackup()
    # No program counts as installed, so the plan does not depend on the machine running the test
    # (a Windows CI runner has Chrome, which adds per-program rules).
    blocker = WindowsDohBlocker(
        runner=runner,
        backup_store=backup,
        registry=FakeRegistry(backup),
        generation=lambda: "00000000000a",
        environ={},
        is_file=lambda _path: False,
    )
    blocker.apply(ENDPOINTS)

    # Nothing is removed before the new rules exist: after a look at the group name the first rule is staged, disabled.
    assert runner.calls[0][:2] == ("& { try {", "Get-NetFirewallRule")
    assert runner.calls[1] == (
        "New-NetFirewallRule",
        "-Name",
        "'OGK-hard-00000000000a-00'",
        "-Group",
        "'OGK-hard-00000000000a'",
        "-DisplayName",
        "'OGK block DoH one.test TCP 443'",
        "-Direction",
        "Outbound",
        "-Action",
        "Block",
        "-Protocol",
        "TCP",
        "-RemotePort",
        "443",
        "-RemoteAddress",
        "('192.0.2.1','2001:db8::53')",
        "-Profile",
        "Any",
        "-Enabled",
        "False",
        "-PolicyStore",
        "PersistentStore",
    )
    kinds = [command[0] for command in runner.calls]
    assert kinds[1:7] == ["New-NetFirewallRule"] * 6
    # verify, enable, read back after enabling, sweep
    assert kinds[7:] == ["& { try {", "Enable-NetFirewallRule", "& { try {", "Get-NetFirewallRule"]
    assert "$_.Group -ne 'OGK-hard-00000000000a'" in runner.calls[-1][5]  # the sweep keeps the new group
    assert "Remove-NetFirewallRule" in runner.calls[-1][-1]


def test_f2_6_apply_starts_few_processes_and_gives_each_enough_time() -> None:
    """A slow PC needs 5 s to start PowerShell and 11 s to read 28 rules back (measured on the test VM).

    One process per rule took minutes, and the default 20 s limit left no reserve.
    """
    runner, backup = FakeRunner(), MemoryBackup()
    endpoints = [DohEndpoint(f"doh-{n}.test", (f"192.0.2.{n}", f"2001:db8::{n}")) for n in range(1, 21)]
    blocker = WindowsDohBlocker(runner=runner, backup_store=backup, registry=FakeRegistry(backup), environ={})
    blocker.apply(endpoints, dot_server="192.0.2.200")
    created = [command for command in runner.calls if command[0] == "New-NetFirewallRule"]
    assert len(created) >= 42
    assert len(runner.launches) <= 9
    assert max(length for length, _ in runner.launches) < 32_000  # Windows refuses a longer command line
    blocker.restore()
    assert min(limit for _, limit in runner.launches) >= 120


def test_f2_6_a_long_endpoint_list_is_split_over_several_command_lines() -> None:
    """All these rules in one process would pass the 32,767 characters that Windows allows."""
    runner, backup = FakeRunner(), MemoryBackup()
    endpoints = [DohEndpoint(f"doh-{n}.test", (f"192.0.2.{n}", f"2001:db8::{n}")) for n in range(1, 121)]
    blocker = WindowsDohBlocker(runner=runner, backup_store=backup, registry=FakeRegistry(backup), environ={})
    blocker.apply(endpoints)
    assert blocker.status().firewall_rules == 242
    lengths = [length for length, _ in runner.launches]
    assert sum(lengths) > 40_000 and max(lengths) < 20_000


@pytest.mark.skipif(sys.platform != "win32", reason="runs the real PowerShell")
def test_f2_6_real_powershell_runs_a_batch_in_order_and_stops_at_the_first_error() -> None:
    """The staging relies on both: every command of a batch runs, and an error is never passed over."""
    shell = PowerShell(timeout=120)
    assert shell.run("Write-Output", "'one'", ";", "Write-Output", "'two'").split() == ["one", "two"]
    with pytest.raises(RuntimeError, match="PowerShell exited with code"):
        shell.run("Get-NetFirewallRule", "-Name", "'OGK-no-such-rule'", ";", "Write-Output", "'two'")


def test_restore_keeps_new_unrelated_value_in_created_key(tmp_path: Path) -> None:
    path = tmp_path / "doh_backup.json"
    backup = FileBackupStore(tmp_path)
    runner, registry = FakeRunner(), FakeRegistry(backup)
    WindowsDohBlocker(runner=runner, backup_store=backup, registry=registry).apply(ENDPOINTS)
    assert path.is_file()
    assert sorted(tmp_path.iterdir()) == [path]
    registry.values[FIREFOX, "UnrelatedPolicy"] = (4, 4)

    WindowsDohBlocker(tmp_path, runner=runner, registry=registry).restore()

    assert (FIREFOX, "Enabled") not in registry.values
    assert registry.values[FIREFOX, "UnrelatedPolicy"] == (4, 4)
    assert registry.values[CHROME, "DnsOverHttpsMode"] == (b"original", 3)
    assert FIREFOX in registry.keys
    assert FileBackupStore(tmp_path).get("browser_policies") is None


def test_duplicate_hosts_keep_all_non_loopback_addresses() -> None:
    runner, backup = FakeRunner(), MemoryBackup()
    blocker = WindowsDohBlocker(runner=runner, backup_store=backup, registry=FakeRegistry(backup))
    blocker.apply(
        [DohEndpoint("one.test", ("192.0.2.1", "127.0.42.1")), DohEndpoint("ONE.test", ("2001:db8::1", "::1"))]
    )
    assert blocker.status().doh_rules == 2
    first = next(command for command in runner.calls if command[0] == "New-NetFirewallRule")
    assert first[16] == "('192.0.2.1','2001:db8::1')"


def test_empty_endpoint_address_list_is_rejected_before_changes() -> None:
    runner = FakeRunner()
    with pytest.raises(ValueError):
        WindowsDohBlocker(runner=runner).apply([DohEndpoint("one.test", ())])
    assert runner.calls == []


def test_a_rule_name_that_is_too_long_is_rejected_before_any_change() -> None:
    runner, backup = FakeRunner(), MemoryBackup()
    long_host = ".".join(["a" * 60] * 3)  # a valid host name, but the rule name would pass 128 characters
    blocker = WindowsDohBlocker(runner=runner, backup_store=backup, registry=FakeRegistry(backup))
    with pytest.raises(ValueError):
        blocker.apply([DohEndpoint("one.test", ("192.0.2.1",)), DohEndpoint(long_host, ("192.0.2.2",))])
    assert runner.calls == []
    assert backup.get("browser_policies") is None


class FailingRegistry(FakeRegistry):
    """Raise on the Nth write, like a registry that is locked by policy halfway through."""

    def __init__(self, backup: MemoryBackup, *, fail_on_write: int) -> None:
        super().__init__(backup)
        self.fail_on_write = fail_on_write
        self.writes = 0

    def write(self, path: str, name: str, value: RegistryValue) -> None:
        self.writes += 1
        if self.writes == self.fail_on_write:
            raise PermissionError("registry locked")
        super().write(path, name, value)


def test_interrupted_registry_writes_are_fully_undone_by_restore() -> None:
    """The backup of every value exists before the first write, so a crash at write 3 is recoverable."""
    runner, backup = FakeRunner(), MemoryBackup()
    registry = FailingRegistry(backup, fail_on_write=3)
    old_rules, old_keys, old_values = runner.rules.copy(), registry.keys.copy(), registry.values.copy()
    blocker = WindowsDohBlocker(runner=runner, backup_store=backup, registry=registry)

    with pytest.raises(PermissionError):
        blocker.apply(ENDPOINTS)
    assert registry.values != old_values  # two policies were written before the failure
    saved = backup.get("browser_policies")
    assert saved is not None
    assert len(saved["values"]) == len(POLICY_VALUES)  # every value was recorded, not only the written ones

    blocker.restore()
    assert registry.values == old_values
    assert registry.keys == old_keys
    assert runner.rules == old_rules
    assert backup.get("browser_policies") is None


def test_interrupted_firewall_rules_leave_the_old_rules_alone_and_nothing_staged() -> None:
    runner, backup = FakeRunner(), MemoryBackup()
    registry = FakeRegistry(backup)
    old_rules, old_values = runner.rules.copy(), registry.values.copy()
    runner.arm(3, "before")  # the group check and two staging calls worked; the third staging call fails
    blocker = WindowsDohBlocker(runner=runner, backup_store=backup, registry=registry)
    with pytest.raises(RuntimeError):
        blocker.apply(ENDPOINTS)
    assert runner.rules == old_rules  # the staged rules were removed again
    assert registry.values == old_values  # no registry write happens before every rule is verified and enabled

    runner.arm(None)
    blocker.restore()
    assert runner.rules == old_rules
    assert registry.values == old_values


@pytest.mark.windows
@pytest.mark.skipif(sys.platform != "win32", reason="needs Windows Firewall and the browser policy registry")
def test_real_windows_doh_apply_and_restore(tmp_path: Path) -> None:
    import ctypes
    import winreg

    from ogk_agent.platform.windows.commandrun import PowerShell

    if not ctypes.windll.shell32.IsUserAnAdmin():
        pytest.skip("Administrator rights are required to change machine firewall rules and browser policies")

    shell = PowerShell()
    rules = ("Get-NetFirewallRule", "|", "Where-Object", "DisplayName", "-like", "'OGK*'")
    if shell.rows(*rules, "|", "Select-Object", "DisplayName"):
        pytest.skip("Use a clean VM with no existing OGK firewall rules")

    def read(path: str, name: str) -> RegistryValue | None:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
                return winreg.QueryValueEx(key, name)
        except FileNotFoundError:
            return None

    before = {target: read(*target) for target in POLICY_VALUES}
    blocker = WindowsDohBlocker(data_dir=tmp_path)
    try:
        blocker.apply(ENDPOINTS)
        assert blocker.status().doh_rules == 2 * len(ENDPOINTS)
        # Every value of the table, including the proxy ones that are on by default.
        assert {target: read(*target) for target in POLICY_VALUES} == POLICY_VALUES
    finally:
        blocker.restore()

    assert shell.rows(*rules, "|", "Select-Object", "DisplayName") == []
    assert {target: read(*target) for target in POLICY_VALUES} == before


@pytest.mark.parametrize("wow64", [set(), SYSWOW64_PROGRAMS], ids=["32-bit-windows", "64-bit-windows"])
def test_t081_dns_rules_use_full_paths_and_exclude_loopback(wow64: set[PureWindowsPath]) -> None:
    """Check both installations of one browser or tool and skip a file that is absent.

    Owner: SV-Client · Task: T-081
    """
    installed = INSTALLED_PROGRAMS | wow64
    runner, backup = FakeRunner(), MemoryBackup()
    old_rules = runner.rules.copy()
    blocker = WindowsDohBlocker(
        runner=runner,
        backup_store=backup,
        registry=FakeRegistry(backup),
        is_file=installed.__contains__,
        environ={
            "ProgramFiles": r"D:\Program Files",
            "ProgramFiles(x86)": r"D:\Program Files (x86)",
            "SystemRoot": r"E:\Windows",
        },
    )
    blocker.apply(ENDPOINTS)
    dns = [
        (command, options(command))
        for command in runner.calls
        if command[0] == "New-NetFirewallRule" and "OGK block DNS " in command[6]
    ]
    assert all(command[command.index("-RemoteAddress") + 1] == LOOPBACK_EXCLUDED for command, _ in dns)
    assert len(dns) == 2 * len(installed)
    assert {
        (given["-DisplayName"], given["-Protocol"], given["-RemotePort"], given["-Program"]) for _, given in dns
    } == {
        (f"OGK block DNS {path.name} {protocol} 53", protocol, "53", str(path))
        for path in installed
        for protocol in ("TCP", "UDP")
    }
    # The two copies of a system tool share a display name; the generation keeps them as separate rules.
    names = Counter(item["display"] for item in runner.items.values())
    for tool in ("nslookup.exe", "curl.exe", "powershell.exe"):
        assert names[f"OGK block DNS {tool} UDP 53"] == (2 if wow64 else 1)
    assert len(runner.items) == len(UNRELATED_RULES) + len(ENDPOINTS) * 2 + 2 + 2 * len(installed)
    assert blocker.status().dns_rules == 2 * len(installed)

    blocker.restore()
    assert blocker.status().dns_rules == 0
    # `rules` is a set of display names, so the item count is what proves both same-named rules are gone.
    assert (runner.rules, len(runner.items)) == (old_rules, len(UNRELATED_RULES))


def test_t081_dot_rules_cover_all_programs_and_exclude_loopback() -> None:
    """Port 853 stays blocked outside loopback even if no listed programs are installed.

    Owner: SV-Client · Task: T-081
    """
    runner, backup = FakeRunner(), MemoryBackup()
    blocker = WindowsDohBlocker(runner=runner, backup_store=backup, registry=FakeRegistry(backup), environ={})
    blocker.apply(ENDPOINTS)
    dot = [
        command for command in runner.calls if command[0] == "New-NetFirewallRule" and "OGK block DoT " in command[6]
    ]
    assert len(dot) == 2
    assert {
        (given["-DisplayName"], given["-Protocol"], given["-RemotePort"], "-Program" in given)
        for given in map(options, dot)
    } == {(f"OGK block DoT {protocol} 853", protocol, "853", False) for protocol in ("TCP", "UDP")}
    assert all(command[command.index("-RemoteAddress") + 1] == LOOPBACK_EXCLUDED for command in dot)


@pytest.mark.parametrize("root", ["relative", r"C:\Bad'; calc; '", "C:\\Bad\nPath"])
def test_t081_invalid_program_path_never_reaches_powershell(root: str) -> None:
    runner, backup = FakeRunner(), MemoryBackup()
    blocker = WindowsDohBlocker(
        runner=runner,
        backup_store=backup,
        registry=FakeRegistry(backup),
        environ={"ProgramFiles": root},
        is_file=lambda _path: True,
    )
    with pytest.raises(ValueError):
        blocker.apply(ENDPOINTS)
    assert runner.calls == []
    assert backup.get("browser_policies") is None


def test_t081_restore_removes_only_owned_rules_without_a_backup() -> None:
    runner = FakeRunner()
    owned = {"OGK block direct DNS", "OGK block DoT TCP 853", "OGK block DNS curl.exe UDP 53"}
    runner.add_rule("OGK allow support")  # T-083 widened the legacy match from "OGK block " to "OGK "
    for display in owned:
        runner.add_rule(display)
    runner.add_rule("OGK block staged leftover", "OGK-hard-00000000000a", enabled=False)
    blocker = WindowsDohBlocker(runner=runner, backup_store=MemoryBackup())
    assert blocker.status().firewall_rules == len(owned) + 1  # the disabled leftover is not counted
    blocker.restore()
    assert runner.rules == set(UNRELATED_RULES)


@pytest.mark.parametrize("upgrade", [False, True])
def test_t081_legacy_file_restores_exactly(tmp_path: Path, upgrade: bool) -> None:
    """Old files lack Brave and proxy entries, so those policies need a fresh snapshot on upgrade.

    Owner: SV-Client · Task: T-081
    """
    backup = FileBackupStore(tmp_path)
    registry, runner = FakeRegistry(backup), FakeRunner()
    registry.values[CHROME, "BuiltInDnsClientEnabled"] = (1, 4)
    registry.values[EDGE, "ProxySettings"] = ('{"ProxyMode":"system"}', 1)
    original_values, original_keys = registry.values.copy(), registry.keys.copy()
    created_keys = [ROOT + r"\Mozilla", ROOT + r"\Mozilla\Firefox", FIREFOX]
    legacy_values = dict.fromkeys(f"{path}\\{name}" for path, name in LEGACY_POLICIES)
    legacy_values[f"{CHROME}\\DnsOverHttpsMode"] = {"value": b"original".hex(), "kind": 3, "binary": True}
    (tmp_path / "doh_backup.json").write_text(
        json.dumps({"browser_policies": {"values": legacy_values, "created_keys": created_keys}}), encoding="utf-8"
    )
    for key in LEGACY_POLICIES:
        registry.write(*key, DNS_POLICY_VALUES[key])
    runner.add_rule("OGK block DoH one.test TCP 853")
    blocker = WindowsDohBlocker(tmp_path, runner=runner, registry=registry)
    if upgrade:
        blocker.apply(ENDPOINTS)
        assert "OGK block DoH one.test TCP 853" not in runner.rules
    blocker.restore()
    assert registry.values == original_values
    assert registry.keys == original_keys
    assert runner.rules == set(UNRELATED_RULES)


def test_t081_allow_proxy_restores_only_previously_managed_values() -> None:
    """A parent can opt out, edit a proxy, then opt back in without losing the edit.

    Owner: SV-Client · Task: T-081
    """
    backup = MemoryBackup()
    registry = FakeRegistry(backup)
    original_proxy = ('{"ProxyMode":"system"}', 1)
    registry.values[CHROME, "ProxySettings"] = original_proxy
    blocker = WindowsDohBlocker(runner=FakeRunner(), backup_store=backup, registry=registry, environ={})
    blocker.apply(ENDPOINTS, allow_proxy=True)
    assert registry.values[CHROME, "ProxySettings"] == original_proxy
    assert FIREFOX_PROXY not in registry.keys

    blocker.apply(ENDPOINTS)
    assert registry.values[CHROME, "ProxySettings"] == PROXY_POLICY_VALUES[CHROME, "ProxySettings"]
    blocker.apply(ENDPOINTS, allow_proxy=True)
    assert registry.values[CHROME, "ProxySettings"] == original_proxy
    assert FIREFOX_PROXY not in registry.keys
    assert all("Proxy" not in name for name in blocker.status().browser_policies)

    edited_proxy = ('{"ProxyMode":"auto_detect"}', 1)
    registry.values[CHROME, "ProxySettings"] = edited_proxy
    blocker.apply(ENDPOINTS)
    blocker.restore()
    assert registry.values[CHROME, "ProxySettings"] == edited_proxy


class IgnoringRegistry(FakeRegistry):
    """Accept a write but keep the old value, like a policy changed by another provider."""

    def write(self, path: str, name: str, value: RegistryValue) -> None:
        if (path, name) != (CHROME, "DnsOverHttpsMode"):
            super().write(path, name, value)


def test_t081_policy_values_must_read_back_or_apply_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from ogk_agent.service.__main__ import main

    monkeypatch.setenv("PROGRAMDATA", str(tmp_path))

    backup = FileBackupStore(tmp_path)
    registry = IgnoringRegistry(backup)
    blocker = WindowsDohBlocker(runner=FakeRunner(), backup_store=backup, registry=registry)
    code = main(
        ["ogk-service", "doh-apply"],
        platform="win32",
        doh_blocker=blocker,
        load_doh_endpoints=lambda _folder: ENDPOINTS,
    )
    assert code == 1
    assert capsys.readouterr().err == 'doh_apply_failed\nno protection was removed; run "doh-apply" again\n'
    assert backup.get("browser_policies") is not None


# ---- doh_backup.json is validated before anything is read from it (review of T-031) ----

GOOD_VALUES = {
    f"{path}\\{name}": {"value": "off", "kind": 1, "binary": False}
    for path, name in (
        (CHROME, "DnsOverHttpsMode"),
        (EDGE, "DnsOverHttpsMode"),
        (FIREFOX, "Enabled"),
        (FIREFOX, "Locked"),
    )
}


def write_backup(folder: Path, payload: object) -> Path:
    path = folder / "doh_backup.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


@pytest.mark.parametrize(
    "payload",
    [
        "not a dict",
        {"browser_policies": "text"},
        {"browser_policies": {"values": GOOD_VALUES}},  # created_keys missing
        {"browser_policies": {"values": GOOD_VALUES, "created_keys": [], "extra": 1}},
        # restore would skip a policy that OGK wrote and still report success
        {"browser_policies": {"values": {}, "created_keys": []}},
        {"browser_policies": {"values": dict(list(GOOD_VALUES.items())[:3]), "created_keys": []}},
        {"browser_policies": {"values": {**GOOD_VALUES, "HKLM\\Other\\Name": None}, "created_keys": []}},
        {
            "browser_policies": {
                "values": {k: {"value": {"x": 1}, "kind": 1, "binary": False} for k in GOOD_VALUES},
                "created_keys": [],
            }
        },
        {
            "browser_policies": {
                "values": {k: {"value": "zz", "kind": "one", "binary": False} for k in GOOD_VALUES},
                "created_keys": [],
            }
        },
        # restore deletes the keys listed here, so only the keys that OGK itself may create are accepted
        {"browser_policies": {"values": GOOD_VALUES, "created_keys": ["SOFTWARE\\Microsoft\\Windows"]}},
    ],
)
def test_nt1_doh_backup_with_a_bad_shape_is_reported_and_changes_nothing(tmp_path: Path, payload: object) -> None:
    write_backup(tmp_path, payload)
    runner, registry = FakeRunner(), FakeRegistry(FileBackupStore(tmp_path))
    blocker = WindowsDohBlocker(tmp_path, runner=runner, registry=registry)
    before = dict(registry.values)

    with pytest.raises(DohBackupError, match="doh_backup_corrupt"):
        blocker.restore()

    assert registry.values == before
    assert (tmp_path / "doh_backup.json").is_file()  # kept for inspection


def test_nt1_doh_backup_that_is_not_json_is_reported(tmp_path: Path) -> None:
    (tmp_path / "doh_backup.json").write_text("{broken", encoding="utf-8")
    blocker = WindowsDohBlocker(tmp_path, runner=FakeRunner(), registry=FakeRegistry(FileBackupStore(tmp_path)))
    with pytest.raises(DohBackupError, match="doh_backup_corrupt"):
        blocker.apply(ENDPOINTS)


def test_nt1_doh_apply_with_a_bad_backup_leaves_rules_and_registry_alone(tmp_path: Path) -> None:
    write_backup(tmp_path, {"browser_policies": "text"})
    runner, registry = FakeRunner(), FakeRegistry(FileBackupStore(tmp_path))
    before_rules, before_values = set(runner.rules), dict(registry.values)
    with pytest.raises(DohBackupError):
        WindowsDohBlocker(tmp_path, runner=runner, registry=registry).apply(ENDPOINTS)
    assert runner.rules == before_rules and registry.values == before_values


# ---- second round: validate before the first change, and only what Windows can write ----


def seeded_blocker(folder: Path) -> tuple[WindowsDohBlocker, FakeRunner, FakeRegistry]:
    runner, registry = FakeRunner(), FakeRegistry(FileBackupStore(folder))
    runner.add_rule("OGK block DoH one.test")
    return WindowsDohBlocker(folder, runner=runner, registry=registry), runner, registry


def test_nt1_doh_restore_validates_the_backup_before_removing_any_rule(tmp_path: Path) -> None:
    write_backup(tmp_path, {"browser_policies": "text"})
    blocker, runner, registry = seeded_blocker(tmp_path)
    rules, values = set(runner.rules), dict(registry.values)
    raw = (tmp_path / "doh_backup.json").read_bytes()

    with pytest.raises(DohBackupError):
        blocker.restore()

    assert runner.rules == rules and registry.values == values
    assert (tmp_path / "doh_backup.json").read_bytes() == raw


def bad_value(**changes: object) -> dict[str, object]:
    values: dict[str, object] = {key: dict(item) for key, item in GOOD_VALUES.items()}
    last = next(reversed(values))
    values[last] = {"value": "off", "kind": 1, "binary": False, **changes}
    return {"browser_policies": {"values": values, "created_keys": []}}


@pytest.mark.parametrize(
    "payload",
    [
        bad_value(kind=4),  # text value for a DWORD
        bad_value(value=-1, kind=4),
        bad_value(value=2**32, kind=4),  # above the DWORD range
        bad_value(value="zz", kind=3, binary=True),  # not hex
        bad_value(value=5, kind=3, binary=True),  # binary must be hex text
        bad_value(value=["a"], kind=1),  # a list is only for REG_MULTI_SZ
        bad_value(kind=99),
    ],
)
def test_nt1_doh_backup_values_must_match_their_registry_type(tmp_path: Path, payload: object) -> None:
    write_backup(tmp_path, payload)
    blocker, _runner, _registry = seeded_blocker(tmp_path)
    with pytest.raises(DohBackupError, match="doh_backup_corrupt"):
        blocker.restore()


def test_nt1_doh_backup_with_a_misspelled_top_level_key_is_reported(tmp_path: Path) -> None:
    write_backup(tmp_path, {"browser_polcies": None})
    blocker, _runner, _registry = seeded_blocker(tmp_path)
    with pytest.raises(DohBackupError, match="doh_backup_corrupt"):
        blocker.restore()


def test_nt1_doh_backup_cannot_claim_a_key_was_created_when_a_value_existed_below_it(tmp_path: Path) -> None:
    payload = {
        "browser_policies": {
            "values": {**GOOD_VALUES, f"{FIREFOX}\\Enabled": {"value": 1, "kind": 4, "binary": False}},
            "created_keys": ["SOFTWARE\\Policies\\Mozilla", "SOFTWARE\\Policies\\Mozilla\\Firefox"],
        }
    }
    write_backup(tmp_path, payload)
    blocker, _runner, _registry = seeded_blocker(tmp_path)
    with pytest.raises(DohBackupError, match="doh_backup_corrupt"):
        blocker.restore()


def test_nt1_doh_apply_refuses_a_snapshot_that_restore_would_reject(tmp_path: Path) -> None:
    """A 33 KiB binary value makes the saved text larger than the limit: stop before changing anything."""
    runner, registry = FakeRunner(), FakeRegistry(FileBackupStore(tmp_path))
    registry.values[CHROME, "DnsOverHttpsMode"] = (b"x" * (33 * 1024), 3)
    before_rules, before_values = set(runner.rules), dict(registry.values)

    with pytest.raises(DohBackupError, match="doh_backup_too_large"):
        WindowsDohBlocker(tmp_path, runner=runner, registry=registry).apply(ENDPOINTS)

    assert runner.rules == before_rules and registry.values == before_values
    assert not (tmp_path / "doh_backup.json").exists()


def test_nt1_doh_backup_read_stops_at_the_size_limit(tmp_path: Path) -> None:
    (tmp_path / "doh_backup.json").write_bytes(b" " * (64 * 1024 + 1))
    blocker, _runner, _registry = seeded_blocker(tmp_path)
    with pytest.raises(DohBackupError, match="doh_backup_corrupt"):
        blocker.restore()


def test_nt1_reapply_after_the_original_key_was_removed_keeps_a_valid_backup(tmp_path: Path) -> None:
    """The saved original proves the key existed, so a later apply must not claim OGK created it."""
    backup = FileBackupStore(tmp_path)
    registry, runner = FakeRegistry(backup), FakeRunner()
    blocker = WindowsDohBlocker(tmp_path, runner=runner, registry=registry)
    blocker.apply(ENDPOINTS)
    registry.values.pop((CHROME, "DnsOverHttpsMode"))
    registry.keys.discard(CHROME)  # an administrator removed the policy key after the first apply
    blocker.apply(ENDPOINTS)  # must not reject its own snapshot
    blocker.restore()
    assert registry.values[CHROME, "DnsOverHttpsMode"] == (b"original", 3)


# ---- T-083: a failed PowerShell call at any index never removes protection ----

STAGING_CALLS = 6
# group check, stage each rule, verify, enable, read back after enabling, sweep
ENABLE_CALL = STAGING_CALLS + 2
SWEEP_CALL = STAGING_CALLS + 4
POWERSHELL_CALLS = STAGING_CALLS + 5
PLANNED = {
    *(f"OGK block DoH {host} {proto} 443" for host in ("one.test", "two.test") for proto in ("TCP", "UDP")),
    "OGK block DoT TCP 853",
    "OGK block DoT UDP 853",
}


def unrelated_of(runner: FakeRunner) -> dict[str, dict[str, Any]]:
    return {name: dict(item) for name, item in runner.items.items() if item["display"] in UNRELATED_RULES}


def blocker_with_generations(runner: FakeRunner) -> tuple[WindowsDohBlocker, list[str]]:
    used: list[str] = []
    numbers = count(1)

    def next_generation() -> str:
        used.append(f"{next(numbers):012x}")
        return used[-1]

    backup = MemoryBackup()
    blocker = WindowsDohBlocker(
        runner=runner, backup_store=backup, registry=FakeRegistry(backup), environ={}, generation=next_generation
    )
    return blocker, used


@pytest.mark.parametrize("start", ["clean", "old-generation", "legacy"])
@pytest.mark.parametrize("mode", ["before", "after"])
@pytest.mark.parametrize("index", range(POWERSHELL_CALLS))
def test_t083_a_failed_powershell_call_keeps_protection_and_a_retry_converges(
    start: str, mode: str, index: int
) -> None:
    runner = FakeRunner()
    blocker, used = blocker_with_generations(runner)
    if start == "old-generation":
        blocker.apply(ENDPOINTS)
    elif start == "legacy":
        for display in (*sorted(PLANNED), "OGK block DoH old.test TCP 853"):
            runner.add_rule(display)
    before = runner.enabled_ids()
    unrelated = unrelated_of(runner)
    displays_before = {name: runner.items[name]["display"] for name in before}

    runner.arm(index, mode)
    with pytest.raises(RuntimeError, match="PowerShell exited"):
        blocker.apply(ENDPOINTS)

    now = runner.enabled_ids()
    new_ids = {f"OGK-hard-{used[-1]}-{number:02d}" for number in range(STAGING_CALLS)}
    assert before <= now or new_ids <= now
    assert {runner.items[name]["display"] for name in now} & PLANNED >= set(displays_before.values()) & PLANNED
    if index < SWEEP_CALL:  # until the sweep starts, the old rules are untouched
        assert before <= now
    if index >= ENABLE_CALL:  # once the enable call was issued the new group is never deleted again
        assert not any(
            call[0] == "& { try {" and "Remove-NetFirewallRule" in " ".join(call) for call in runner.calls[ENABLE_CALL:]
        )
    if index == SWEEP_CALL:  # the sweep never touches the new set
        assert new_ids <= now
    assert unrelated_of(runner) == unrelated

    runner.arm(None)
    blocker.apply(ENDPOINTS)
    owned = {name: item for name, item in runner.items.items() if runner._owned(item)}
    assert {item["display"] for item in owned.values()} == PLANNED and len(owned) == STAGING_CALLS
    assert all(item["enabled"] for item in owned.values())
    assert {item["group"] for item in owned.values()} == {f"OGK-hard-{used[-1]}"}
    assert unrelated_of(runner) == unrelated
