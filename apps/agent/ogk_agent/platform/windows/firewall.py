"""Manage DNS firewall rules and keep enough registry state to undo browser policies.

Owner: SV-Client · Task: T-081
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from tempfile import NamedTemporaryFile
from typing import Protocol, TypedDict

from pydantic import BaseModel, ConfigDict, TypeAdapter, ValidationError, model_validator

from ogk_agent.platform.ports import DohBackupError, DohBlocker, DohEndpoint, DohStatus
from ogk_agent.platform.windows.commandrun import (
    CommandRunner,
    PowerShell,
    address_list,
    checked_address,
    checked_name,
    checked_program_path,
)
from ogk_agent.service.paths import service_data_dir
from ogk_agent.store.atomic import replace_with_retry

type RegistryValue = tuple[str | int | bytes | list[str] | None, int]
type BrowserPolicy = tuple[str, str, RegistryValue]

_RULE_PREFIX = "OGK block "
_BACKUP_KEY = "browser_policies"
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOSTNAME = re.compile(rf"{_LABEL}(?:\.{_LABEL})*", re.ASCII | re.IGNORECASE)

# The numeric registry types let tests check the values without importing winreg.
_CHROMIUM_KEYS = (
    r"SOFTWARE\Policies\Google\Chrome",
    r"SOFTWARE\Policies\Microsoft\Edge",
    r"SOFTWARE\Policies\BraveSoftware\Brave",
)
_FIREFOX = r"SOFTWARE\Policies\Mozilla\Firefox"
_DNS_POLICIES: tuple[BrowserPolicy, ...] = (
    *(
        (path, name, value)
        for path in _CHROMIUM_KEYS
        for name, value in (("DnsOverHttpsMode", ("off", 1)), ("BuiltInDnsClientEnabled", (0, 4)))
    ),
    (_FIREFOX + r"\DNSOverHTTPS", "Enabled", (0, 4)),
    (_FIREFOX + r"\DNSOverHTTPS", "Locked", (1, 4)),
)
_PROXY_POLICIES: tuple[BrowserPolicy, ...] = (
    *((path, "ProxySettings", ('{"ProxyMode":"direct"}', 1)) for path in _CHROMIUM_KEYS),
    (_FIREFOX + r"\Proxy", "Mode", ("none", 1)),
    (_FIREFOX + r"\Proxy", "Locked", (1, 4)),
)
_BROWSER_PROGRAMS = (
    r"Google\Chrome\Application\chrome.exe",
    r"Microsoft\Edge\Application\msedge.exe",
    r"Mozilla Firefox\firefox.exe",
    r"BraveSoftware\Brave-Browser\Application\brave.exe",
)
# 64-bit Windows also ships 32-bit copies in SysWOW64; a program rule matches one path only.
_SYSTEM_PROGRAMS = (
    r"System32\nslookup.exe",
    r"System32\curl.exe",
    r"System32\WindowsPowerShell\v1.0\powershell.exe",
    r"SysWOW64\nslookup.exe",
    r"SysWOW64\curl.exe",
    r"SysWOW64\WindowsPowerShell\v1.0\powershell.exe",
)
# Leave 127.0.0.0/8 and ::1 available so these programs can still query the local agent.
_NON_LOOPBACK = address_list(
    (
        "0.0.0.0-126.255.255.255",
        "128.0.0.0-255.255.255.255",
        "::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
    )
)


@dataclass(frozen=True, slots=True)
class _Rule:
    """Describe one outbound block before making any machine changes.

    Owner: SV-Client · Task: T-081
    """

    name: str
    protocol: str
    port: str
    remotes: str
    program: str | None = None


def _policy_keys(policies: Sequence[BrowserPolicy]) -> set[str]:
    """Include the parent keys that Windows creates with a policy key.

    Owner: SV-Client · Task: T-081
    """
    return {
        "\\".join(parts[:depth])
        for path, _, _ in policies
        for parts in (path.split("\\"),)
        for depth in range(2, len(parts) + 1)
    }


class SavedValue(TypedDict):
    """Represent a registry value and its type in JSON, including binary values."""

    value: str | int | list[str] | None
    kind: int
    binary: bool


class PolicyBackup(TypedDict):
    """Remember absent values and keys so restore can remove only what we added."""

    values: dict[str, SavedValue | None]
    created_keys: list[str]


_MAX_BACKUP_BYTES = 64 * 1024
_REG_SZ, _REG_EXPAND_SZ, _REG_BINARY, _REG_DWORD, _REG_MULTI_SZ, _REG_QWORD = 1, 2, 3, 4, 7, 11
_DNS_VALUE_KEYS = frozenset(f"{path}\\{name}" for path, name, _ in _DNS_POLICIES)
_ALL_VALUE_KEYS = _DNS_VALUE_KEYS | frozenset(f"{path}\\{name}" for path, name, _ in _PROXY_POLICIES)
# The first version wrote only Chrome, Edge and Firefox DNS-over-HTTPS entries (no Brave, no proxy).
_FIRST_VERSION_VALUE_KEYS = frozenset(
    {f"{path}\\DnsOverHttpsMode" for path in _CHROMIUM_KEYS[:2]}
    | {f"{_FIREFOX}\\DNSOverHTTPS\\Enabled", f"{_FIREFOX}\\DNSOverHTTPS\\Locked"}
)
# A snapshot must be one of the complete sets that a writer produces: the first version, the DNS values
# alone (the parent allows a proxy) or all of them. A smaller set would let restore skip a policy that
# OGK wrote and still report success.
_VALID_VALUE_SETS = (_FIRST_VERSION_VALUE_KEYS, _DNS_VALUE_KEYS, _ALL_VALUE_KEYS)
_POLICY_KEYS = frozenset(_policy_keys(_DNS_POLICIES + _PROXY_POLICIES))


class _SavedValueModel(BaseModel):
    """One saved registry value; restore writes it back, so its shape is checked first."""

    model_config = ConfigDict(extra="forbid", strict=True)

    value: str | int | list[str] | None
    kind: int
    binary: bool

    @model_validator(mode="after")
    def _plausible(self) -> _SavedValueModel:
        """Accept only what `winreg.SetValueEx` can write for that type, so restore cannot fail halfway."""
        value, kind = self.value, self.kind
        if kind == _REG_BINARY:
            if not self.binary or not isinstance(value, str):
                raise ValueError("binary value must be hex text")
            bytes.fromhex(value)
        elif self.binary:
            raise ValueError("only REG_BINARY is binary")
        elif kind in (_REG_SZ, _REG_EXPAND_SZ):
            if not isinstance(value, str):
                raise ValueError("text value expected")
        elif kind == _REG_DWORD:
            if not isinstance(value, int) or not 0 <= value < 2**32:
                raise ValueError("32-bit number expected")
        elif kind == _REG_QWORD:
            if not isinstance(value, int) or not 0 <= value < 2**64:
                raise ValueError("64-bit number expected")
        elif kind == _REG_MULTI_SZ:
            if not isinstance(value, list):
                raise ValueError("list expected")
        else:
            raise ValueError("registry type not supported")
        return self


class _PolicyBackupModel(BaseModel):
    """Only the values this module writes, and only keys it may have created."""

    model_config = ConfigDict(extra="forbid", strict=True)

    values: dict[str, _SavedValueModel | None]
    created_keys: list[str]

    @model_validator(mode="after")
    def _known_names(self) -> _PolicyBackupModel:
        if frozenset(self.values) not in _VALID_VALUE_SETS:
            raise ValueError("unexpected values")
        # Restore deletes the keys listed here, so a planted list must not name any other key.
        if not set(self.created_keys) <= _POLICY_KEYS:
            raise ValueError("unexpected key")
        # A value that existed before OGK proves its key and all parents existed too.
        for name, saved in self.values.items():
            if saved is None:
                continue
            folder = name.rsplit("\\", 1)[0]
            if any(folder == key or folder.startswith(key + "\\") for key in self.created_keys):
                raise ValueError("a key with an original value was not created by OGK")
        return self


_BACKUP_FILE = TypeAdapter(dict[str, _PolicyBackupModel | None])


class BackupStore(Protocol):
    """Keep the original policy snapshot available across apply and restore runs."""

    def get(self, key: str) -> PolicyBackup | None: ...

    def put(self, key: str, value: PolicyBackup | None) -> None: ...


class FileBackupStore(BackupStore):
    """Replace the snapshot atomically so an interrupted write leaves a valid file."""

    def __init__(self, data_dir: Path | None = None) -> None:
        self._data_dir = data_dir

    def _path(self) -> Path:
        folder = self._data_dir if self._data_dir is not None else service_data_dir()
        return folder / "doh_backup.json"

    @staticmethod
    def _load(path: Path) -> dict[str, PolicyBackup | None]:
        """Read the snapshot through a strict model; a damaged file is reported, never half used."""
        try:
            with path.open("rb") as file:
                raw = file.read(_MAX_BACKUP_BYTES + 1)  # never read more than the limit allows
        except FileNotFoundError:
            return {}
        except OSError as exc:
            raise DohBackupError("doh_backup_unreadable") from exc
        try:
            if len(raw) > _MAX_BACKUP_BYTES:
                raise ValueError("too large")
            checked = _BACKUP_FILE.validate_json(raw)
            if set(checked) - {_BACKUP_KEY}:  # a misspelt key would silently hide the snapshot
                raise ValueError("unexpected top-level key")
        except (ValidationError, ValueError) as exc:
            raise DohBackupError("doh_backup_corrupt") from exc
        return {key: None if item is None else item.model_dump() for key, item in checked.items()}  # type: ignore[misc]

    @staticmethod
    def _encode(data: dict[str, PolicyBackup | None]) -> bytes:
        """Serialise and check the exact bytes that will be published, so restore can always read them."""
        text = json.dumps(data).encode("utf-8")
        if len(text) > _MAX_BACKUP_BYTES:
            raise DohBackupError("doh_backup_too_large")
        try:
            _BACKUP_FILE.validate_json(text)
        except ValidationError as exc:
            raise DohBackupError("doh_backup_invalid") from exc
        return text

    def get(self, key: str) -> PolicyBackup | None:
        return self._load(self._path()).get(key)

    def put(self, key: str, value: PolicyBackup | None) -> None:
        path = self._path()
        data = self._load(path)
        data[key] = value
        encoded = self._encode(data)
        path.parent.mkdir(parents=True, exist_ok=True)
        with NamedTemporaryFile(mode="wb", dir=path.parent, delete=False) as file:
            temporary = Path(file.name)
            try:
                file.write(encoded)
                file.flush()
                os.fsync(file.fileno())
                # Windows needs the source closed before it can be moved.
                file.close()
                replace_with_retry(temporary, path)
            finally:
                file.close()
                temporary.unlink(missing_ok=True)


class PolicyRegistry(Protocol):
    """Expose only the registry operations needed to save and undo the policies."""

    def key_exists(self, path: str) -> bool: ...

    def read(self, path: str, name: str) -> RegistryValue | None: ...

    def write(self, path: str, name: str, value: RegistryValue) -> None: ...

    def delete_value(self, path: str, name: str) -> None: ...

    def delete_empty_key(self, path: str) -> None: ...


class _WindowsPolicyRegistry(PolicyRegistry):
    """Use the native policy view even if the agent runs as a 32-bit process."""

    def key_exists(self, path: str) -> bool:
        import winreg

        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY):
                return True
        except FileNotFoundError:
            return False

    def read(self, path: str, name: str) -> RegistryValue | None:
        import winreg

        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
                return winreg.QueryValueEx(key, name)
        except FileNotFoundError:
            return None

    def write(self, path: str, name: str, value: RegistryValue) -> None:
        import winreg

        with winreg.CreateKeyEx(
            winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY
        ) as key:
            winreg.SetValueEx(key, name, 0, value[1], value[0])

    def delete_value(self, path: str, name: str) -> None:
        import winreg

        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY
            ) as key:
                winreg.DeleteValue(key, name)
        except FileNotFoundError:
            pass

    def delete_empty_key(self, path: str) -> None:
        """Leave a key in place if anything else has added values or subkeys to it."""
        import winreg

        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
                subkeys, values, _ = winreg.QueryInfoKey(key)
            if subkeys == values == 0:
                winreg.DeleteKeyEx(winreg.HKEY_LOCAL_MACHINE, path, winreg.KEY_WOW64_64KEY, 0)
        except FileNotFoundError:
            pass


def _group_addresses(endpoints: Sequence[DohEndpoint]) -> dict[str, list[str]]:
    """Validate all input first so a bad endpoint cannot leave a half-applied change."""
    groups: dict[str, list[str]] = {}
    for endpoint in endpoints:
        host = endpoint.host
        if not isinstance(host, str) or len(host) > 253 or not _HOSTNAME.fullmatch(host):
            raise ValueError("Invalid DoH endpoint hostname")
        if not endpoint.ips:
            raise ValueError("Expected at least one address per DoH endpoint")
        for raw_address in endpoint.ips:
            address = checked_address(raw_address)
            comparable = getattr(address, "ipv4_mapped", None) or address
            if not comparable.is_loopback:
                groups.setdefault(host.lower(), []).append(str(address))
    return groups


def _encode_value(old: RegistryValue | None) -> SavedValue | None:
    if old is None:
        return None
    value, kind = old
    binary = isinstance(value, bytes)
    return {"value": value.hex() if isinstance(value, bytes) else value, "kind": kind, "binary": binary}


def _decode_value(old: SavedValue) -> RegistryValue:
    value = old["value"]
    if old["binary"] and isinstance(value, str):
        value = bytes.fromhex(value)
    return value, old["kind"]


def _display_name_filter(operator: str, name: str) -> tuple[str, ...]:
    """Build the lookup of rules by name; the name is checked because it ends up inside quotes.

    `-like` may end with one `*` (a prefix match). With `-eq` a `*` is not a wildcard, so it
    is refused instead of silently matching nothing.
    """
    if operator not in ("-eq", "-like"):
        raise ValueError("Unknown comparison operator")
    checked_name(name[:-1] if operator == "-like" and name.endswith("*") else name)
    return ("Get-NetFirewallRule", "|", "Where-Object", "DisplayName", operator, f"'{name}'")


def _dns_programs(environ: Mapping[str, str], is_file: Callable[[PureWindowsPath], bool]) -> list[PureWindowsPath]:
    """Find installed executables using the machine-wide installation folders.

    Owner: SV-Client · Task: T-081
    """
    programs = []
    for variable, candidates in (
        ("ProgramFiles", _BROWSER_PROGRAMS),
        ("ProgramFiles(x86)", _BROWSER_PROGRAMS),
        ("SystemRoot", _SYSTEM_PROGRAMS),
    ):
        if root := environ.get(variable):
            for relative in candidates:
                path = PureWindowsPath(root) / relative
                if is_file(path):
                    programs.append(path)
    # Windows paths compare case-insensitively, so aliases don't get duplicate rules.
    return list(dict.fromkeys(programs))


def _rule_plan(groups: dict[str, list[str]], programs: Sequence[PureWindowsPath]) -> list[_Rule]:
    """Build the checked rules before touching either the firewall or registry.

    Owner: SV-Client · Task: T-081
    """
    plan = []
    for host, addresses in groups.items():
        remotes = address_list(list(dict.fromkeys(addresses)))
        for protocol in ("TCP", "UDP"):
            plan.append(_Rule(checked_name(f"{_RULE_PREFIX}DoH {host} {protocol} 443"), protocol, "443", remotes))
    for protocol in ("TCP", "UDP"):
        name = checked_name(f"{_RULE_PREFIX}DoT {protocol} 853")
        plan.append(_Rule(name, protocol, "853", _NON_LOOPBACK))
        for path in programs:
            name = checked_name(f"{_RULE_PREFIX}DNS {path.name} {protocol} 53")
            plan.append(_Rule(name, protocol, "53", _NON_LOOPBACK, checked_program_path(path)))
    return plan


def _existing_file(path: PureWindowsPath) -> bool:
    """Check the native filesystem only in the Windows adapter.

    Owner: SV-Client · Task: T-081
    """
    return Path(str(path)).is_file()


class WindowsDohBlocker(DohBlocker):
    """Manage machine-wide browser policies and Windows DNS firewall rules.

    Owner: SV-Client · Task: T-081
    """

    def __init__(
        self,
        data_dir: Path | None = None,
        *,
        runner: CommandRunner | None = None,
        backup_store: BackupStore | None = None,
        registry: PolicyRegistry | None = None,
        environ: Mapping[str, str] | None = None,
        is_file: Callable[[PureWindowsPath], bool] = _existing_file,
    ) -> None:
        self._shell = PowerShell(runner)
        self._backup = backup_store if backup_store is not None else FileBackupStore(data_dir)
        self._registry = registry if registry is not None else _WindowsPolicyRegistry()
        self._environ = os.environ if environ is None else environ
        self._is_file = is_file

    def _save_policies(self, policies: Sequence[BrowserPolicy]) -> PolicyBackup:
        """Save new targets before writing them and keep older originals across upgrades.

        Owner: SV-Client · Task: T-081
        """
        saved = self._backup.get(_BACKUP_KEY)
        values = {} if saved is None else saved["values"].copy()
        created = set() if saved is None else set(saved["created_keys"])
        for path, name, _ in policies:
            key = f"{path}\\{name}"
            # Even None is a saved value: it means this entry was originally absent.
            if key not in values:
                values[key] = _encode_value(self._registry.read(path, name))
        created.update(path for path in _policy_keys(policies) if not self._registry.key_exists(path))
        # A key that held an original value existed before OGK, even if someone removed it since.
        holding = {name.rsplit("\\", 1)[0] for name, old in values.items() if old is not None}
        created = {
            key for key in created if not any(folder == key or folder.startswith(key + "\\") for folder in holding)
        }
        updated: PolicyBackup = {"values": values, "created_keys": sorted(created)}
        if updated != saved:
            self._backup.put(_BACKUP_KEY, updated)
        return updated

    def _remove_rules(self) -> None:
        """Clear all managed rules, including duplicates and names from earlier versions.

        Owner: SV-Client · Task: T-081
        """
        self._shell.run(
            *_display_name_filter("-like", f"{_RULE_PREFIX}*"),
            "|",
            "ForEach-Object",
            "{ Remove-NetFirewallRule -InputObject $_ }",
        )

    def _add_rule(self, rule: _Rule) -> None:
        """Use a checked program path only when this is a per-program rule.

        Owner: SV-Client · Task: T-081
        """
        program = ("-Program", f"'{rule.program}'") if rule.program is not None else ()
        self._shell.run(
            "New-NetFirewallRule",
            "-DisplayName",
            f"'{checked_name(rule.name)}'",
            "-Direction",
            "Outbound",
            "-Action",
            "Block",
            "-Protocol",
            rule.protocol,
            "-RemotePort",
            rule.port,
            "-RemoteAddress",
            rule.remotes,
            *program,
        )

    def _restore_policies(self, saved: PolicyBackup, policies: Sequence[BrowserPolicy], keys: set[str]) -> None:
        """Restore only saved entries, then delete any now-empty keys we created.

        Owner: SV-Client · Task: T-081
        """
        values = saved["values"]
        for path, name, _ in policies:
            key = f"{path}\\{name}"
            if key in values:
                old = values.pop(key)
                if old is None:
                    self._registry.delete_value(path, name)
                    if self._registry.read(path, name) is not None:
                        raise RuntimeError("Browser policy was not removed")
                else:
                    self._write_policy(path, name, _decode_value(old))
        # Delete children first so their parents can become empty as well.
        for path in sorted(keys.intersection(saved["created_keys"]), key=lambda path: path.count("\\"), reverse=True):
            self._registry.delete_empty_key(path)
        saved["created_keys"] = [
            path for path in saved["created_keys"] if path not in keys or self._registry.key_exists(path)
        ]

    def _write_policy(self, path: str, name: str, value: RegistryValue) -> None:
        """Check that Windows stored both the value and its original registry type.

        Owner: SV-Client · Task: T-081
        """
        self._registry.write(path, name, value)
        if self._registry.read(path, name) != value:
            raise RuntimeError("Browser policy did not read back")

    def apply(self, endpoints: Sequence[DohEndpoint], *, allow_proxy: bool = False) -> None:
        """Save the originals first, then apply firewall rules and verify each policy write.

        Owner: SV-Client · Task: T-081
        """
        plan = _rule_plan(_group_addresses(endpoints), _dns_programs(self._environ, self._is_file))
        policies = _DNS_POLICIES if allow_proxy else _DNS_POLICIES + _PROXY_POLICIES
        saved = self._save_policies(policies)
        self._remove_rules()
        for rule in plan:
            self._add_rule(rule)
        for path, name, value in policies:
            self._write_policy(path, name, value)
        if allow_proxy:
            proxy_keys = _policy_keys(_PROXY_POLICIES) - _policy_keys(_DNS_POLICIES)
            self._restore_policies(saved, _PROXY_POLICIES, proxy_keys)
            self._backup.put(_BACKUP_KEY, saved)

    def restore(self) -> None:
        """Undo the firewall and the policies saved by this or an earlier version.

        Owner: SV-Client · Task: T-081
        """
        saved = self._backup.get(_BACKUP_KEY)  # a damaged snapshot stops here, before any change
        self._remove_rules()
        if saved is not None:
            # Copy the snapshot so it remains available if a registry operation fails.
            pending: PolicyBackup = {"values": saved["values"].copy(), "created_keys": saved["created_keys"]}
            self._restore_policies(pending, _DNS_POLICIES + _PROXY_POLICIES, set(saved["created_keys"]))
            self._backup.put(_BACKUP_KEY, None)

    def status(self) -> DohStatus:
        """Count rules by kind and list matching policies without showing their data.

        Owner: SV-Client · Task: T-081
        """
        rules = self._shell.rows(
            *_display_name_filter("-like", f"{_RULE_PREFIX}*"),
            "|",
            "Select-Object",
            "DisplayName",
        )
        names = [row["DisplayName"].casefold() for row in rules]
        saved = self._backup.get(_BACKUP_KEY)
        policies = (
            ()
            if saved is None
            else tuple(
                "/".join((*PureWindowsPath(path).parts[3:], name))
                for path, name, value in _DNS_POLICIES + _PROXY_POLICIES
                if f"{path}\\{name}" in saved["values"] and self._registry.read(path, name) == value
            )
        )
        return DohStatus(
            len(rules),
            policies,
            doh_rules=sum(name.startswith("ogk block doh ") for name in names),
            dot_rules=sum(name.startswith("ogk block dot ") for name in names),
            dns_rules=sum(name.startswith("ogk block dns ") for name in names),
        )
