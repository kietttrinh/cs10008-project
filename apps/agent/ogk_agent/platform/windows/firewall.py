"""Manage DoH firewall rules and keep enough registry state to undo browser policies."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Sequence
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
)
from ogk_agent.service.paths import service_data_dir
from ogk_agent.store.atomic import replace_with_retry

type RegistryValue = tuple[str | int | bytes | list[str] | None, int]

_RULE_PREFIX = "OGK block DoH"
_BACKUP_KEY = "browser_policies"
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOSTNAME = re.compile(rf"{_LABEL}(?:\.{_LABEL})*", re.ASCII | re.IGNORECASE)

# The numeric registry types let tests check the actual values without importing winreg.
_CHROME = r"SOFTWARE\Policies\Google\Chrome"
_EDGE = r"SOFTWARE\Policies\Microsoft\Edge"
_FIREFOX = r"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS"
_POLICIES: tuple[tuple[str, str, RegistryValue], ...] = (
    (_CHROME, "DnsOverHttpsMode", ("off", 1)),
    (_EDGE, "DnsOverHttpsMode", ("off", 1)),
    (_FIREFOX, "Enabled", (0, 4)),
    (_FIREFOX, "Locked", (1, 4)),
)
# Include vendor and browser parents because creating a policy key can create those too.
_POLICY_KEYS = tuple(
    dict.fromkeys(
        "\\".join(parts[:depth])
        for path in (_CHROME, _EDGE, _FIREFOX)
        for parts in (path.split("\\"),)
        for depth in range(2, len(parts) + 1)
    )
)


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
_EXPECTED_VALUE_KEYS = frozenset(f"{path}\\{name}" for path, name, _ in _POLICIES)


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
        if set(self.values) != _EXPECTED_VALUE_KEYS:
            raise ValueError("unexpected values")
        # Restore deletes the keys listed here, so a planted list must not name any other key.
        if not set(self.created_keys) <= set(_POLICY_KEYS):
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
        groups.setdefault(host.lower(), []).extend(str(checked_address(address)) for address in endpoint.ips)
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


def _rule_plan(groups: dict[str, list[str]]) -> list[tuple[str, str, str, str]]:
    """List (name, protocol, port, remotes) for every rule, checking all names before any change."""
    plan = []
    for host, addresses in groups.items():
        remotes = address_list(list(dict.fromkeys(addresses)))
        for protocol in ("TCP", "UDP"):
            for port in ("443", "853"):
                plan.append((checked_name(f"{_RULE_PREFIX} {host} {protocol} {port}"), protocol, port, remotes))
    return plan


class WindowsDohBlocker(DohBlocker):
    """Block known DoH endpoints and disable browser DoH through machine policies."""

    def __init__(
        self,
        data_dir: Path | None = None,
        *,
        runner: CommandRunner | None = None,
        backup_store: BackupStore | None = None,
        registry: PolicyRegistry | None = None,
    ) -> None:
        self._shell = PowerShell(runner)
        self._backup = backup_store if backup_store is not None else FileBackupStore(data_dir)
        self._registry = registry if registry is not None else _WindowsPolicyRegistry()

    def _save_policies(self) -> None:
        """Save the first snapshot so a second apply does not back up our own values."""
        if self._backup.get(_BACKUP_KEY) is None:
            self._backup.put(
                _BACKUP_KEY,
                {
                    "values": {
                        f"{path}\\{name}": _encode_value(self._registry.read(path, name)) for path, name, _ in _POLICIES
                    },
                    "created_keys": [path for path in _POLICY_KEYS if not self._registry.key_exists(path)],
                },
            )

    def _remove_rules(self, operator: str, name: str) -> None:
        """Remove every matching rule; older runs may have made duplicates."""
        self._shell.run(
            *_display_name_filter(operator, name), "|", "ForEach-Object", "{ Remove-NetFirewallRule -InputObject $_ }"
        )

    def apply(self, endpoints: Sequence[DohEndpoint]) -> None:
        """Validate everything, save the original policy values, then change the machine.

        The snapshot of every registry value is written (atomically) before the first firewall
        or registry change, so an error halfway can always be undone exactly by `restore()`.
        """
        plan = _rule_plan(_group_addresses(endpoints))
        self._save_policies()
        for name, protocol, port, remotes in plan:
            self._remove_rules("-eq", name)
            self._shell.run(
                "New-NetFirewallRule",
                "-DisplayName",
                f"'{checked_name(name)}'",
                "-Direction",
                "Outbound",
                "-Action",
                "Block",
                "-Protocol",
                protocol,
                "-RemotePort",
                port,
                "-RemoteAddress",
                remotes,
            )
        for path, name, value in _POLICIES:
            self._registry.write(path, name, value)

    def restore(self) -> None:
        saved = self._backup.get(_BACKUP_KEY)  # a damaged snapshot stops here, before any change
        self._remove_rules("-like", f"{_RULE_PREFIX}*")
        if saved is None:
            return
        for path, name, _ in _POLICIES:
            old = saved["values"][f"{path}\\{name}"]
            if old is None:
                self._registry.delete_value(path, name)
            else:
                self._registry.write(path, name, _decode_value(old))
        # Delete children first so parents we created can become empty as well.
        for path in reversed(_POLICY_KEYS):
            if path in saved["created_keys"]:
                self._registry.delete_empty_key(path)
        self._backup.put(_BACKUP_KEY, None)

    def status(self) -> DohStatus:
        rules = self._shell.rows(
            *_display_name_filter("-like", f"{_RULE_PREFIX}*"), "|", "Select-Object", "DisplayName"
        )
        policies = ()
        if self._backup.get(_BACKUP_KEY) is not None:
            # Include the browser so Chrome and Edge can be distinguished in status.
            policies = tuple(
                "/".join((*PureWindowsPath(path).parts[3:], name))
                for path, name, value in _POLICIES
                if self._registry.read(path, name) == value
            )
        return DohStatus(len(rules), policies)
