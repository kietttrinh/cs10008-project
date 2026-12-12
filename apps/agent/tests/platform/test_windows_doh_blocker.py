"""Exercise firewall naming and policy restore without touching Windows."""

import json
import sys
from collections import Counter
from collections.abc import Sequence
from pathlib import Path, PureWindowsPath

import pytest
from ogk_agent.platform.ports import DohEndpoint, DohStatus
from ogk_agent.platform.windows.commandrun import CommandResult
from ogk_agent.platform.windows.firewall import (
    DohBackupError,
    FileBackupStore,
    PolicyBackup,
    RegistryValue,
    WindowsDohBlocker,
    _display_name_filter,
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


class FakeRunner:
    """Store rules by display name so repeated applies can be checked."""

    def __init__(self) -> None:
        self.rules = {"Publisher rule", "OGK allow support"}
        self.calls: list[tuple[str, ...]] = []
        self.duplicate_names: list[str] = []

    def run(self, args: Sequence[str], *, timeout: float = 20.0) -> CommandResult:
        command = tuple(args[7:])
        self.calls.append(command)
        if command[0] == "New-NetFirewallRule":
            rule = command[2].strip("'")
            if rule in self.rules:
                self.duplicate_names.append(rule)
            self.rules.add(rule)
        elif "Remove-NetFirewallRule" in " ".join(command):
            removed = self.matching(command)
            self.rules.difference_update(removed)
            self.duplicate_names = [name for name in self.duplicate_names if name not in removed]
        else:
            return CommandResult(0, json.dumps([{"DisplayName": name} for name in self.matching(command)]), "")
        return CommandResult(0, "", "")

    def matching(self, command: tuple[str, ...]) -> list[str]:
        """Behave like PowerShell: only -like has wildcards, -eq compares the whole text."""
        assert command[:5] == ("Get-NetFirewallRule", "|", "Where-Object", "DisplayName", command[4])
        operator, name = command[4], command[5].strip("'")
        names = [*self.rules, *self.duplicate_names]
        if operator == "-like":
            return (
                [rule for rule in names if rule.startswith(name[:-1])]
                if name.endswith("*")
                else [rule for rule in names if rule == name]
            )
        assert operator == "-eq"
        return [rule for rule in names if rule == name]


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
    blocker = WindowsDohBlocker(runner=runner, backup_store=backup, registry=FakeRegistry(backup))
    blocker.apply(ENDPOINTS)

    assert runner.calls[:2] == [
        (
            "Get-NetFirewallRule",
            "|",
            "Where-Object",
            "DisplayName",
            "-like",
            "'OGK block *'",
            "|",
            "ForEach-Object",
            "{ Remove-NetFirewallRule -InputObject $_ }",
        ),
        (
            "New-NetFirewallRule",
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
        ),
    ]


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
    assert runner.calls[1][-1] == "('192.0.2.1','2001:db8::1')"


def test_empty_endpoint_address_list_is_rejected_before_changes() -> None:
    runner = FakeRunner()
    with pytest.raises(ValueError):
        WindowsDohBlocker(runner=runner).apply([DohEndpoint("one.test", ())])
    assert runner.calls == []


HOSTILE_NAMES = [
    "x' ; calc ; '",
    "name`n",
    "$(calc)",
    "a;b",
    "line\nbreak",
    "trailing\n",
    'say "hi"',
    "",
    "a" * 129,
    "caf\u00e9",
    "star*inside",
]


@pytest.mark.parametrize("name", HOSTILE_NAMES)
@pytest.mark.parametrize("operator", ["-eq", "-like"])
def test_display_name_filter_rejects_names_that_could_change_the_command(operator: str, name: str) -> None:
    with pytest.raises(ValueError):
        _display_name_filter(operator, name)


def test_display_name_filter_accepts_the_names_we_build_and_only_known_operators() -> None:
    assert _display_name_filter("-eq", "OGK block DoH one.test TCP 443")[-2:] == (
        "-eq",
        "'OGK block DoH one.test TCP 443'",
    )
    assert _display_name_filter("-like", "OGK block DoH*")[-2:] == ("-like", "'OGK block DoH*'")
    with pytest.raises(ValueError):
        _display_name_filter("-eq", "OGK block DoH*")  # a wildcard means nothing with -eq
    with pytest.raises(ValueError):
        _display_name_filter("-match", "OGK")
    with pytest.raises(ValueError):
        _display_name_filter("-eq; calc", "OGK")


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


def test_interrupted_firewall_rules_are_removed_by_restore() -> None:
    runner, backup = FakeRunner(), MemoryBackup()
    registry = FakeRegistry(backup)
    old_rules, old_values = runner.rules.copy(), registry.values.copy()
    created = 0
    original_run = runner.run

    def run(args: Sequence[str], *, timeout: float = 20.0) -> CommandResult:
        nonlocal created
        if args[7] == "New-NetFirewallRule":
            created += 1
            if created == 3:
                return CommandResult(1, "", "boom")
        return original_run(args, timeout=timeout)

    runner.run = run  # type: ignore[method-assign]
    blocker = WindowsDohBlocker(runner=runner, backup_store=backup, registry=registry)
    with pytest.raises(RuntimeError):
        blocker.apply(ENDPOINTS)
    assert len(runner.rules - old_rules) == 2
    assert registry.values == old_values  # no registry write happens before every rule exists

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
        command
        for command in runner.calls
        if command[0] == "New-NetFirewallRule" and command[2].startswith("'OGK block DNS ")
    ]
    assert all(command[3:8] == ("-Direction", "Outbound", "-Action", "Block", "-Protocol") for command in dns)
    assert all(
        command[9] == "-RemotePort" and command[11:14] == ("-RemoteAddress", LOOPBACK_EXCLUDED, "-Program")
        for command in dns
    )
    assert len(dns) == 2 * len(installed)
    assert {(command[2], command[8], command[10], command[14]) for command in dns} == {
        (f"'OGK block DNS {path.name} {protocol} 53'", protocol, "53", f"'{path}'")
        for path in installed
        for protocol in ("TCP", "UDP")
    }
    # The two copies of a system tool share a display name, so each name is created twice.
    names = Counter(command[2] for command in dns)
    for tool in ("nslookup.exe", "curl.exe", "powershell.exe"):
        assert names[f"'OGK block DNS {tool} UDP 53'"] == (2 if wow64 else 1)
    assert blocker.status().dns_rules == 2 * len(installed)

    blocker.restore()
    assert blocker.status().dns_rules == 0
    assert (runner.rules, runner.duplicate_names) == (old_rules, [])


def test_t081_dot_rules_cover_all_programs_and_exclude_loopback() -> None:
    """Port 853 stays blocked outside loopback even if no listed programs are installed.

    Owner: SV-Client · Task: T-081
    """
    runner, backup = FakeRunner(), MemoryBackup()
    blocker = WindowsDohBlocker(runner=runner, backup_store=backup, registry=FakeRegistry(backup), environ={})
    blocker.apply(ENDPOINTS)
    dot = [
        command
        for command in runner.calls
        if command[0] == "New-NetFirewallRule" and command[2].startswith("'OGK block DoT ")
    ]
    assert len(dot) == 2
    assert set(dot) == {
        (
            "New-NetFirewallRule",
            "-DisplayName",
            f"'OGK block DoT {protocol} 853'",
            "-Direction",
            "Outbound",
            "-Action",
            "Block",
            "-Protocol",
            protocol,
            "-RemotePort",
            "853",
            "-RemoteAddress",
            LOOPBACK_EXCLUDED,
        )
        for protocol in ("TCP", "UDP")
    }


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


def test_t081_restore_removes_only_the_block_prefix_without_a_backup() -> None:
    runner = FakeRunner()
    added = {"OGK block direct DNS", "OGK block DoT TCP 853", "OGK block DNS curl.exe UDP 53"}
    runner.rules.update(added | {"OGK blocking", "Other OGK block DoH"})
    blocker = WindowsDohBlocker(runner=runner, backup_store=MemoryBackup())
    assert blocker.status().firewall_rules == len(added)
    blocker.restore()
    assert runner.rules == {"Publisher rule", "OGK allow support", "OGK blocking", "Other OGK block DoH"}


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
    runner.rules.add("OGK block DoH one.test TCP 853")
    blocker = WindowsDohBlocker(tmp_path, runner=runner, registry=registry)
    if upgrade:
        blocker.apply(ENDPOINTS)
        assert "OGK block DoH one.test TCP 853" not in runner.rules
    blocker.restore()
    assert registry.values == original_values
    assert registry.keys == original_keys
    assert runner.rules == {"Publisher rule", "OGK allow support"}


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
    assert capsys.readouterr().err == 'doh_apply_failed\nrun "doh-restore" to undo a partial change\n'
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
    runner.rules.add("OGK block DoH one.test")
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
