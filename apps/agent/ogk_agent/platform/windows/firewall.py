"""Manage DNS firewall rules and keep enough registry state to undo browser policies.

The rules are applied as a generation: a whole new set is staged disabled, verified field by field,
enabled in one call, and only then are the older generations and the legacy rules removed, so a
failure can never leave less protection than the machine had before.

Owner: SV-Client · Tasks: T-081, T-083
"""

from __future__ import annotations

import json
import os
import re
import secrets
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from ipaddress import ip_address, ip_network
from pathlib import Path, PureWindowsPath
from subprocess import TimeoutExpired
from tempfile import NamedTemporaryFile
from typing import Any, Protocol, TypedDict

import structlog
from pydantic import BaseModel, ConfigDict, TypeAdapter, ValidationError, model_validator

from ogk_agent.platform.ports import DohBackupError, DohBlocker, DohEndpoint, DohStatus, DotRuleStatus, WriterLock
from ogk_agent.platform.windows.address_ranges import Address, exclude_address, validate_exempt_address
from ogk_agent.platform.windows.commandrun import (
    CommandRunner,
    PowerShell,
    address_list,
    allow_missing,
    checked_address,
    checked_group,
    checked_name,
    checked_program_path,
    checked_rule_name,
)
from ogk_agent.platform.windows.writer_lock import FileWriterLock
from ogk_agent.service.paths import service_data_dir
from ogk_agent.store.atomic import replace_with_retry

log = structlog.get_logger()

type RegistryValue = tuple[str | int | bytes | list[str] | None, int]
type BrowserPolicy = tuple[str, str, RegistryValue]

_RULE_PREFIX = "OGK block "
_GROUP_PREFIX = "OGK-hard-"  # the group of every rule that T-083 and later versions create
_GENERATION = re.compile(r"[0-9a-f]{12}")
_STAGE_MISMATCH = "doh_stage_mismatch"
_ENABLE_UNCONFIRMED = "doh_enable_unconfirmed"
_GENERATION_TAKEN = "doh_generation_taken"
_GENERATION_TRIES = 3
_APPLY_TIMEOUT = "doh_apply_timeout"
# On a slow PC PowerShell needs 5 s to start and 11 s to read 28 rules back (measured on the test VM), so
# the default limit of 20 s left no reserve. The callers are a person at a console, the uninstaller and the
# clean-up after the last profile is removed; none of them needs a quick answer.
_FIREWALL_TIMEOUT_S = 120.0
# Windows refuses a command line longer than 32,767 characters; stay far below it.
_BATCH_CHARS = 12_000
_ENV_VARIABLE = re.compile(r"%([^%\\]+)%")
_REMOTE_LIST = re.compile(r"\('[0-9A-Za-z:.\-/]+'(?:,'[0-9A-Za-z:.\-/]+')*\)")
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
_NON_LOOPBACK_RANGES = (
    ("0.0.0.0", "126.255.255.255"),  # noqa: S104 - lower bound of a block range
    ("128.0.0.0", "255.255.255.255"),
    ("::2", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
)
_NON_LOOPBACK = address_list([f"{first}-{last}" for first, last in _NON_LOOPBACK_RANGES])


@dataclass(frozen=True, slots=True)
class _Rule:
    """Describe one outbound block before making any machine changes.

    `name` is the readable display name. `ordinal` and `generation` give the rule its machine
    identity (`OGK-hard-<generation>-<ordinal>`) and its group (`OGK-hard-<generation>`).

    Owner: SV-Client · Tasks: T-081, T-083
    """

    name: str
    protocol: str
    port: str
    remotes: str
    program: str | None = None
    ordinal: int = 0
    generation: str = ""

    @property
    def group(self) -> str:
        return f"{_GROUP_PREFIX}{self.generation}"

    @property
    def rule_id(self) -> str:
        return f"{self.group}-{self.ordinal:02d}"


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
            try:
                address = checked_address(raw_address)
            except ValueError:
                raise ValueError("Invalid DoH endpoint address") from None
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


def _tcp_dot_remotes(exempt: Address) -> str:
    """Build the TCP block around one resolver, keeping the original loopback gaps.

    Owner: SV-Client · Task: T-082
    """
    ranges = ((ip_address(first), ip_address(last)) for first, last in _NON_LOOPBACK_RANGES)
    return address_list(
        [str(first) if first == last else f"{first}-{last}" for first, last in exclude_address(ranges, exempt)]
    )


def _rule_plan(
    groups: dict[str, list[str]], programs: Sequence[PureWindowsPath], *, dot_exempt: Address | None = None
) -> list[_Rule]:
    """Build the checked rules before touching either the firewall or registry.

    Owner: SV-Client · Tasks: T-081, T-082
    """
    plan = []
    for host, addresses in groups.items():
        remotes = address_list(list(dict.fromkeys(addresses)))
        for protocol in ("TCP", "UDP"):
            plan.append(_Rule(checked_name(f"{_RULE_PREFIX}DoH {host} {protocol} 443"), protocol, "443", remotes))
    for protocol in ("TCP", "UDP"):
        name = checked_name(f"{_RULE_PREFIX}DoT {protocol} 853")
        remotes = _tcp_dot_remotes(dot_exempt) if protocol == "TCP" and dot_exempt is not None else _NON_LOOPBACK
        plan.append(_Rule(name, protocol, "853", remotes))
        for path in programs:
            name = checked_name(f"{_RULE_PREFIX}DNS {path.name} {protocol} 53")
            plan.append(_Rule(name, protocol, "53", _NON_LOOPBACK, checked_program_path(path)))
    if dot_exempt is not None:
        # The global block has a gap, so these executables need their own block at that address.
        remotes = address_list([str(dot_exempt)])
        for path in programs:
            name = checked_name(f"{_RULE_PREFIX}DoT {path.name} TCP 853")
            plan.append(_Rule(name, "TCP", "853", remotes, checked_program_path(path)))
    return plan


def _existing_file(path: PureWindowsPath) -> bool:
    """Check the native filesystem only in the Windows adapter.

    Owner: SV-Client · Task: T-081
    """
    return Path(str(path)).is_file()


def _remote_items(remotes: str) -> list[str]:
    """Split the quoted PowerShell list of remote addresses back into its entries."""
    if _REMOTE_LIST.fullmatch(remotes) is None:
        raise ValueError("Unexpected remote address list")
    return [part.strip("'") for part in remotes[1:-1].split(",")]


def _address_span(text: str) -> tuple[int, int, int]:
    """Turn one address, range `a-b`, CIDR or address/mask into (IP version, first, last)."""
    if "%" in text:
        raise ValueError("A zone index is not a firewall address")
    if "-" in text:
        start_text, _, end_text = text.partition("-")
        start, end = ip_address(start_text.strip()), ip_address(end_text.strip())
        if start.version != end.version or int(start) > int(end):
            raise ValueError("Invalid address range")
        return start.version, int(start), int(end)
    network = ip_network(text.strip(), strict=False)
    return network.version, int(network.network_address), int(network.broadcast_address)


def _normalise_remote(items: Iterable[str]) -> frozenset[tuple[int, int, int]]:
    """Reduce remote addresses to merged spans so equal sets compare equal whatever their text form.

    A different range stays different; only the spelling (`a`, `a/32`, `a-a`, split ranges) is
    ignored. Words such as `Any` or `LocalSubnet` are refused.

    Owner: SV-Client · Task: T-083
    """
    spans = sorted(_address_span(item) for item in items)
    merged: list[tuple[int, int, int]] = []
    for version, first, last in spans:
        if merged and merged[-1][0] == version and first <= merged[-1][2] + 1:
            merged[-1] = (version, merged[-1][1], max(last, merged[-1][2]))
        else:
            merged.append((version, first, last))
    return frozenset(merged)


def _checked_rule(rule: _Rule) -> _Rule:
    """Validate everything that will be written into a PowerShell command line for this rule.

    Owner: SV-Client · Task: T-083
    """
    checked_name(rule.name)
    checked_group(rule.group)
    checked_rule_name(rule.rule_id)
    if _GENERATION.fullmatch(rule.generation) is None or rule.protocol not in ("TCP", "UDP"):
        raise ValueError("Invalid rule generation or protocol")
    if not rule.port.isascii() or not rule.port.isdecimal():
        raise ValueError("Invalid rule port")
    _normalise_remote(_remote_items(rule.remotes))
    if rule.program is not None:
        checked_program_path(PureWindowsPath(rule.program))
    return rule


def _as_texts(value: Any) -> list[str]:
    """A list from the readback: a JSON list, or the comma-joined text that `_DESCRIBE_RULE` writes."""
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item) for item in value]
    return [item for item in str(value).split(",") if item] or [""]


def _expand_variables(path: str, environ: Mapping[str, str]) -> str:
    """Replace `%NAME%` using the given environment; names are case-insensitive, unknown ones stay."""
    known = {name.casefold(): value for name, value in environ.items()}
    return _ENV_VARIABLE.sub(lambda found: known.get(found.group(1).casefold(), found.group(0)), path)


def _program_matches(actual: Any, expected: str | None, environ: Mapping[str, str]) -> bool:
    """Windows may report a program as `%SystemRoot%\\...`, so expand it before comparing paths."""
    if not isinstance(actual, str):
        return False
    if expected is None:
        return actual.casefold() == "any"
    return PureWindowsPath(_expand_variables(actual, environ)) == PureWindowsPath(expected)  # case-insensitive


def _address_form(item: str) -> str:
    """The spelling of one remote address, without the address itself (for the mismatch log)."""
    text = item.strip()
    if "-" in text:
        return "range"
    if "/" in text:
        return "mask" if "." in text.split("/", 1)[1] else "cidr"
    try:
        return f"ipv{ip_address(text).version}"
    except ValueError:
        return "word"


def _row_mismatch(row: Mapping[str, Any], rule: _Rule, environ: Mapping[str, str]) -> str | None:
    """The first field that differs from the plan, or None; extra properties are not examined."""

    def text(key: str) -> str | None:
        value = row.get(key)
        return value.casefold() if isinstance(value, str) else None

    if (text("Enabled"), text("Action"), text("Direction"), text("Profile")) != ("false", "block", "outbound", "any"):
        return "state"
    if text("Protocol") != rule.protocol.casefold():
        return "protocol"
    if [item.casefold() for item in _as_texts(row.get("RemotePort"))] != [rule.port]:
        return "remote_port"
    if not _program_matches(row.get("Program"), rule.program, environ):
        return "program"
    try:
        same = _normalise_remote(_as_texts(row.get("RemoteAddress"))) == _normalise_remote(_remote_items(rule.remotes))
    except (ValueError, TypeError):  # an address form that cannot be parsed is not a match
        same = False
    return None if same else "remote_address"


def _check_staged(rows: Sequence[Mapping[str, Any]], rules: Sequence[_Rule], environ: Mapping[str, str]) -> None:
    """Fail with a fixed code unless the staged rules are exactly the planned ones.

    The log names the first differing field (and, for addresses, only their spelling) so a
    failure on a real PC can be diagnosed without writing addresses or paths to the log.

    Owner: SV-Client · Task: T-083
    """
    by_name = {row.get("Name"): row for row in rows}
    if len(by_name) != len(rows) or set(by_name) != {rule.rule_id for rule in rules}:
        log.warning("firewall_stage_mismatch", code="names", count=len(rows))
        raise RuntimeError(_STAGE_MISMATCH)
    for rule in rules:
        field = _row_mismatch(by_name[rule.rule_id], rule, environ)
        if field is not None:
            forms = sorted({_address_form(item) for item in _as_texts(by_name[rule.rule_id].get("RemoteAddress"))})
            log.warning("firewall_stage_mismatch", code=field, count=rule.ordinal, kind="+".join(forms))
            raise RuntimeError(_STAGE_MISMATCH)


def _check_enabled(rows: Sequence[Mapping[str, Any]], rules: Sequence[_Rule]) -> None:
    """Fail with a fixed code unless every planned rule of the group reads back as enabled.

    Owner: SV-Client · Task: T-083
    """
    states = {row.get("Name"): row.get("Enabled") for row in rows}
    expected = {rule.rule_id for rule in rules}
    enabled = all(str(states.get(name)).casefold() == "true" for name in expected)
    if len(states) != len(rows) or set(states) != expected or not enabled:
        raise RuntimeError(_ENABLE_UNCONFIRMED)


def _rule_key(rule: _Rule) -> tuple[Any, ...]:
    """Describe a planned 853 rule in the same comparable shape as `_row_key`.

    Owner: SV-Client · Task: T-082
    """
    program = None if rule.program is None else PureWindowsPath(rule.program)
    return (
        rule.name.casefold(),
        rule.protocol.casefold(),
        (rule.port,),
        _normalise_remote(_remote_items(rule.remotes)),
        program,
    )


def _row_key(row: Mapping[str, Any], environ: Mapping[str, str]) -> tuple[Any, ...]:
    """Describe one live rule row; an unparseable address or program raises and is judged a mismatch.

    Owner: SV-Client · Task: T-082
    """
    program, name, protocol = row.get("Program"), row.get("DisplayName"), row.get("Protocol")
    if not isinstance(program, str) or not isinstance(name, str) or not isinstance(protocol, str):
        raise TypeError("Unexpected rule row")
    path = None if program.casefold() == "any" else PureWindowsPath(_expand_variables(program, environ))
    ports = tuple(item.casefold() for item in _as_texts(row.get("RemotePort")))
    return name.casefold(), protocol.casefold(), ports, _normalise_remote(_as_texts(row.get("RemoteAddress"))), path


class _RuleStore(Protocol):
    """The few firewall operations that `apply` needs, so a test can fail any one of them.

    Owner: SV-Client · Task: T-083
    """

    def stage(self, group: str, rules: Sequence[_Rule]) -> None:
        """Create the rules as one disabled generation."""

    def staged(self, group: str) -> list[dict[str, Any]]:
        """Read the rules of the group back as plain data; an empty or missing group gives an empty list."""

    def enable(self, group: str) -> None:
        """Enable every rule of the group in one call."""

    def remove_group(self, group: str) -> None:
        """Remove the rules of one group; a missing group is not an error."""

    def remove_except(self, group: str) -> None:
        """Remove every owned rule (any generation, legacy, enabled or not) except this group."""

    def remove_all(self) -> None:
        """Remove every owned rule."""

    def enabled_names(self) -> list[str]:
        """Display names of the owned rules that are enabled."""


_OWNED_GROUP = "($_.Group -like 'OGK-hard-*')"
_OWNED_LEGACY = "([string]::IsNullOrEmpty($_.Group) -and $_.DisplayName -like 'OGK block *')"
OWNED_FIREWALL_FILTER = f"({_OWNED_GROUP} -or {_OWNED_LEGACY})"
_OWNED = OWNED_FIREWALL_FILTER
_REMOVE_EACH = ("|", "ForEach-Object", "{ Remove-NetFirewallRule -InputObject $_ }")
_STORE = ("-PolicyStore", "PersistentStore")
# `$r` keeps the rule while the filter cmdlets run in nested pipelines; `.ToString()` turns CIM enums
# into text because Windows PowerShell 5.1 would serialise them as numbers. Port and address lists are
# joined with commas here: at ConvertTo-Json's default depth Windows PowerShell 5.1 writes a nested list
# as one space-separated string (seen on a real Windows runner), so the list must not depend on depth.
_DESCRIBE_RULE = (
    "{ $r = $_; $p = $r | Get-NetFirewallPortFilter; $a = $r | Get-NetFirewallAddressFilter;"
    " $f = $r | Get-NetFirewallApplicationFilter; [pscustomobject]@{ Name = $r.Name;"
    " Enabled = $r.Enabled.ToString(); Action = $r.Action.ToString(); Direction = $r.Direction.ToString();"
    " Profile = $r.Profile.ToString(); Protocol = $p.Protocol; RemotePort = (@($p.RemotePort) -join ',');"
    " RemoteAddress = (@($a.RemoteAddress) -join ','); Program = $f.Program } }"
)

# Every enabled DoT rule that OGK owns, read from the effective policy. Wildcard `*` also matches the
# per-program names (`OGK block DoT <exe> TCP 853`). `Where-Object` drops look-alike rules of other apps.
_ACTIVE_DOT_RULES = (
    *allow_missing(
        "Get-NetFirewallRule", "-PolicyStore", "ActiveStore", "-DisplayName", "'OGK block DoT *'", "-Enabled", "True"
    ),
    "|",
    "Where-Object",
    f"{{ {_OWNED} }}",
    "|",
    "ForEach-Object",
    "{ $r = $_; $p = $r | Get-NetFirewallPortFilter; $a = $r | Get-NetFirewallAddressFilter;"
    " $f = $r | Get-NetFirewallApplicationFilter; [pscustomobject]@{ DisplayName = $r.DisplayName;"
    " Protocol = $p.Protocol; RemotePort = (@($p.RemotePort) -join ',');"
    " RemoteAddress = (@($a.RemoteAddress) -join ','); Program = $f.Program } }",
)


class _PowerShellRuleStore(_RuleStore):
    """Run each store operation as PowerShell; this is the only place with PowerShell text for rules.

    Owner: SV-Client · Task: T-083
    """

    def __init__(self, shell: PowerShell) -> None:
        self._shell = shell

    def stage(self, group: str, rules: Sequence[_Rule]) -> None:
        """Create the rules with as few PowerShell processes as possible: starting one costs seconds.

        The first failing command ends its script (ErrorActionPreference is Stop), so `run` still raises.
        """
        batch: list[str] = []
        for rule in rules:
            command = self._new_rule(group, rule)
            if batch and len(" ".join((*batch, *command))) > _BATCH_CHARS:
                self._shell.run(*batch)
                batch = []
            batch += [";", *command] if batch else command
        if batch:
            self._shell.run(*batch)

    @staticmethod
    def _new_rule(group: str, rule: _Rule) -> tuple[str, ...]:
        """The command for one disabled rule; every value placed between quotes was checked first."""
        program = ("-Program", f"'{checked_program_path(PureWindowsPath(rule.program))}'") if rule.program else ()
        return (
            "New-NetFirewallRule",
            "-Name",
            f"'{checked_rule_name(_checked_rule(rule).rule_id)}'",
            "-Group",
            f"'{checked_group(group)}'",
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
            "-Profile",
            "Any",
            "-Enabled",
            "False",
            *_STORE,
        )

    def staged(self, group: str) -> list[dict[str, Any]]:
        return self._shell.rows(
            *allow_missing("Get-NetFirewallRule", *_STORE, "-Group", f"'{checked_group(group)}'"),
            "|",
            "ForEach-Object",
            _DESCRIBE_RULE,
        )

    def enable(self, group: str) -> None:
        self._shell.run("Enable-NetFirewallRule", *_STORE, "-Group", f"'{checked_group(group)}'")

    def remove_group(self, group: str) -> None:
        # Only the lookup tolerates a missing group; an error while deleting must still surface.
        self._shell.run(
            *allow_missing("Get-NetFirewallRule", *_STORE, "-Group", f"'{checked_group(group)}'"),
            *_REMOVE_EACH,
        )

    def remove_except(self, group: str) -> None:
        keep = f"($_.Group -ne '{checked_group(group)}')"
        self._remove_where(f"(({_OWNED_GROUP} -and {keep}) -or {_OWNED_LEGACY})")

    def remove_all(self) -> None:
        self._remove_where(_OWNED)

    def _remove_where(self, condition: str) -> None:
        self._shell.run("Get-NetFirewallRule", *_STORE, "|", "Where-Object", f"{{ {condition} }}", *_REMOVE_EACH)

    def enabled_names(self) -> list[str]:
        rows = self._shell.rows(
            "Get-NetFirewallRule",
            *_STORE,
            "|",
            "Where-Object",
            f"{{ ($_.Enabled.ToString() -eq 'True') -and {_OWNED} }}",
            "|",
            "Select-Object",
            "DisplayName",
        )
        return [str(row["DisplayName"]) for row in rows]


def _new_generation() -> str:
    """Give each apply call its own 12-character hex id."""
    return secrets.token_hex(6)


class WindowsDohBlocker(DohBlocker):
    """Manage machine-wide browser policies and Windows DNS firewall rules.

    Owner: SV-Client · Tasks: T-081, T-083, T-060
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
        rule_store: _RuleStore | None = None,
        generation: Callable[[], str] = _new_generation,
        writer_lock: WriterLock | None = None,
    ) -> None:
        self._shell = PowerShell(runner, timeout=_FIREWALL_TIMEOUT_S)
        self._store = rule_store if rule_store is not None else _PowerShellRuleStore(self._shell)
        self._backup = backup_store if backup_store is not None else FileBackupStore(data_dir)
        self._registry = registry if registry is not None else _WindowsPolicyRegistry()
        self._environ = os.environ if environ is None else environ
        self._is_file = is_file
        self._generation = generation
        self._lock = writer_lock if writer_lock is not None else FileWriterLock(data_dir)
        self._unrestored: tuple[str, ...] = ()

    @property
    def unrestored_policies(self) -> tuple[str, ...]:
        """Names of policy values the latest `restore()` left alone because someone changed them since OGK wrote.

        Same naming as `DohStatus.browser_policies` (for example `Edge/DnsOverHttpsMode`); never the values.

        Owner: SV-Client · Task: T-060
        """
        return self._unrestored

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

    def _restore_policies(
        self, saved: PolicyBackup, policies: Sequence[BrowserPolicy], keys: set[str]
    ) -> tuple[str, ...]:
        """Restore only saved entries, then delete any now-empty keys we created.

        A value is put back only while it still holds what OGK wrote. If it already equals the saved
        original (an interrupted apply never reached it) there is nothing to do. If it is something else, an
        administrator changed it after OGK wrote it: it is left alone and its name is returned (T-060).

        Owner: SV-Client · Tasks: T-081, T-060
        """
        values = saved["values"]
        changed: list[str] = []
        for path, name, target in policies:
            key = f"{path}\\{name}"
            if key in values:
                old = values.pop(key)
                current = self._registry.read(path, name)
                if current == (None if old is None else _decode_value(old)):
                    continue
                if current != target:
                    changed.append("/".join((*PureWindowsPath(path).parts[3:], name)))
                    continue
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
        return tuple(changed)

    def _write_policy(self, path: str, name: str, value: RegistryValue) -> None:
        """Check that Windows stored both the value and its original registry type.

        Owner: SV-Client · Task: T-081
        """
        self._registry.write(path, name, value)
        if self._registry.read(path, name) != value:
            raise RuntimeError("Browser policy did not read back")

    def _numbered(self, plan: Sequence[_Rule]) -> list[_Rule]:
        """Give the plan one new generation and check every rule before anything changes.

        Owner: SV-Client · Task: T-083
        """
        generation = self._generation()
        if not isinstance(generation, str) or _GENERATION.fullmatch(generation) is None:
            raise ValueError("Invalid rule generation")
        if not plan:
            raise ValueError("Expected at least one firewall rule")
        return [_checked_rule(replace(rule, ordinal=number, generation=generation)) for number, rule in enumerate(plan)]

    def _reserve(self, plan: Sequence[_Rule], rules: list[_Rule]) -> list[_Rule]:
        """Pick a generation whose group does not exist yet, so a failed staging can never delete a live group.

        Owner: SV-Client · Task: T-083
        """
        for attempt in range(_GENERATION_TRIES):
            if not self._store.staged(rules[0].group):
                return rules
            if attempt + 1 < _GENERATION_TRIES:
                rules = self._numbered(plan)
        raise RuntimeError(_GENERATION_TAKEN)

    def _replace_rules(self, rules: Sequence[_Rule]) -> None:
        """Stage, verify and enable the new generation, then remove everything else that is ours.

        Until the enable call is issued, the old rules are untouched, so a failure in staging or
        verification only needs the staged group removed. From the moment enable is issued the new
        group is never deleted again: a lost reply may mean it committed. The group is then read
        back, and only a confirmed set lets the sweep run. Any failure after enabling leaves both
        sets in force (both block) and the next apply converges.

        Owner: SV-Client · Task: T-083
        """
        group = rules[0].group
        try:
            self._store.stage(group, rules)
            _check_staged(self._store.staged(group), rules, self._environ)
        except BaseException:  # Ctrl+C as well: it must not leave half a group behind
            self._discard(group)
            raise
        self._store.enable(group)
        _check_enabled(self._store.staged(group), rules)
        self._store.remove_except(group)

    def _discard(self, group: str) -> None:
        """Best effort: a failed clean-up must not hide the error that made it necessary."""
        try:
            self._store.remove_group(group)
        except Exception:  # noqa: S110
            pass

    def _write_policies(self, policies: Sequence[BrowserPolicy], saved: PolicyBackup, allow_proxy: bool) -> None:
        """Write and read back each browser policy; with `allow_proxy`, give the proxy values back.

        Owner: SV-Client · Task: T-081
        """
        for path, name, value in policies:
            self._write_policy(path, name, value)
        if allow_proxy:
            proxy_keys = _policy_keys(_PROXY_POLICIES) - _policy_keys(_DNS_POLICIES)
            self._restore_policies(saved, _PROXY_POLICIES, proxy_keys)
            self._backup.put(_BACKUP_KEY, saved)

    def apply(
        self, endpoints: Sequence[DohEndpoint], *, allow_proxy: bool = False, dot_server: str | None = None
    ) -> None:
        """Check the plan, save the originals, replace the rules as one generation, then set the policies.

        Owner: SV-Client · Tasks: T-081, T-082, T-083
        """
        target = validate_exempt_address(dot_server) if dot_server is not None else None
        plan = _rule_plan(
            _group_addresses(endpoints),
            _dns_programs(self._environ, self._is_file),
            dot_exempt=None if isinstance(target, str) else target,
        )
        rules = self._numbered(plan)
        policies = _DNS_POLICIES if allow_proxy else _DNS_POLICIES + _PROXY_POLICIES
        try:
            with self._lock.acquire():
                saved = self._save_policies(policies)
                self._replace_rules(self._reserve(plan, rules))
                self._write_policies(policies, saved, allow_proxy)
        except TimeoutExpired:
            # A subprocess timeout includes the command, including addresses and executable paths.
            raise RuntimeError(_APPLY_TIMEOUT) from None
        except OSError as exc:
            if exc.filename is not None:
                raise RuntimeError("doh_apply_failed") from None
            raise

    def restore(self, *, clear_backup: bool = True) -> None:
        """Undo the firewall (every generation and legacy rule) and the policies saved by any version.

        Owner: SV-Client · Tasks: T-081, T-083, T-060
        """
        with self._lock.acquire():
            saved = self._backup.get(_BACKUP_KEY)  # a damaged snapshot stops here, before any change
            self._unrestored = ()
            self._store.remove_all()
            if saved is not None:
                # Copy the snapshot so it remains available if a registry operation fails.
                pending: PolicyBackup = {"values": saved["values"].copy(), "created_keys": saved["created_keys"]}
                self._unrestored = self._restore_policies(
                    pending, _DNS_POLICIES + _PROXY_POLICIES, set(saved["created_keys"])
                )
                if clear_backup:
                    self._backup.put(_BACKUP_KEY, None)

    def dot_exemption_status(self, address: str | None) -> DotRuleStatus:
        """Compare every enabled DoT rule with the plan that `apply` builds for this resolver.

        `None` means "no exemption wanted", so a hole left by an earlier strict apply shows up as a
        mismatch. The check reads the effective policy and takes no writer lock.

        Owner: SV-Client · Task: T-082
        """
        target = None if address is None else validate_exempt_address(address)
        if isinstance(target, str):
            # Loopback would subtract nothing and look like a full block, so refuse it up front.
            return "mismatch"
        try:
            rows = self._shell.rows(*_ACTIVE_DOT_RULES)
            if not rows:
                return "missing"
            programs = _dns_programs(self._environ, self._is_file)
            expected = [rule for rule in _rule_plan({}, programs, dot_exempt=target) if rule.port == "853"]
            # A Counter, not a dict by name: System32 and SysWOW64 rules can share a display name.
            same = Counter(_row_key(row, self._environ) for row in rows) == Counter(map(_rule_key, expected))
        except Exception:
            # Provider errors can contain the arguments. Only the fixed status leaves this method.
            return "mismatch"
        return "ok" if same else "mismatch"

    def status(self) -> DohStatus:
        """Count enabled rules by kind and list matching policies without showing their data.

        Staged or stale disabled rules are not protection, so they are not counted. No lock is taken.

        Owner: SV-Client · Tasks: T-081, T-083
        """
        names = [name.casefold() for name in self._store.enabled_names()]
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
            len(names),
            policies,
            doh_rules=sum(name.startswith("ogk block doh ") for name in names),
            dot_rules=sum(name.startswith("ogk block dot ") for name in names),
            dns_rules=sum(name.startswith("ogk block dns ") for name in names),
        )
