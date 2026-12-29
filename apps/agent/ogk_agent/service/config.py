"""AgentConfig: loads and validates `config.toml` with `tomllib`.

Why a dedicated loader instead of dumping TOML into a generic dict:
1. `data_dir` must never come from the config file (it is fixed by `service/paths.py`
   so a misconfiguration cannot redirect state or logs outside `ProgramData\\OGK`).
2. Fixed error codes keep mistyped tokens, paths and domains out of logs (NT2).
3. Plain `http://` is refused unless it points to `127.0.0.1` or `localhost` AND
   `allow_insecure_dev = true` is explicitly set for local lab testing.

4. DNS-over-TLS settings (`dot_mode`, `dot_server`, `dot_pin_sha256`) are checked here so that
   a typo in a pin is caught at load time and a pin that would be ignored cannot be mistaken
   for protection (T-064).

Owner: SV-Client · Task: T-021 (DoT keys: T-064)
"""

from __future__ import annotations

import base64
import ipaddress
import re
import tomllib
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

ErrorCode = Literal["config_unreadable", "config_malformed", "config_unknown_key", "config_bad_value"]

_MAX_CONFIG_BYTES = 64 * 1024  # 64 KB upper bound protects against accidental huge files
_DEFAULT_LOCK_MODE: Literal["windows", "overlay"] = "overlay"
_STRATEGY_RE = re.compile(r"^[a-z_]{1,32}$")
_ALLOWED_KEYS = frozenset(
    {
        "device_id",
        "child_id",
        "server_url",
        "strategy",
        "language",
        "allow_insecure_dev",
        "allow_proxy",
        "dot_mode",
        "dot_server",
        "dot_pin_sha256",
        "ca_file",
        "spki_pins",
        "lock_mode",
    }
)

_DOT_KEYS = frozenset({"dot_mode", "dot_server", "dot_pin_sha256"})  # validated apart from the rest, see lenient load

DotMode = Literal["off", "opportunistic", "strict"]
_DOT_MODES: tuple[DotMode, ...] = ("off", "opportunistic", "strict")
# A pin is SHA-256 (32 bytes) written as 64 hex characters. `fullmatch` + an explicit class
# avoids `bytes.fromhex` quirks (it silently accepts spaces between bytes).
_PIN_HEX_RE = re.compile(r"[0-9a-fA-F]{64}")
_PIN_BYTES = 32
_ZONE_RE = re.compile(r"[0-9]{1,10}")  # a Windows interface index; names like "eth0" are not used on Windows
_MAX_PINS = 2  # one current key plus one spare so the resolver's key can be rotated


class ConfigError(ValueError):
    """Raised when `config.toml` cannot be read or fails validation.

    The message uses only a fixed code because both keys and values can contain private text.

    Owner: SV-Client · Task: T-021
    """

    def __init__(self, code: ErrorCode) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class AgentConfig:
    """Validated runtime configuration for the Windows agent service.

    `data_dir` is intentionally absent: the data folder is determined by
    `ogk_agent.service.paths.service_data_dir()`.

    Owner: SV-Client · Task: T-021
    """

    device_id: str | None = None
    child_id: str | None = None
    server_url: str | None = None
    strategy: str = "degraded_safe"
    language: Literal["vi", "en"] = "vi"
    allow_insecure_dev: bool = False
    dot_mode: DotMode = "off"
    dot_server: str | None = None
    dot_pins: tuple[bytes, ...] = ()
    allow_proxy: bool = False
    ca_file: str | None = None
    spki_pins: list[str] | None = None
    # The overlay is the default because it explains the lock and lets the child ask for more time.
    # An administrator can select "windows" as a backup. The agent never switches modes on its own.
    lock_mode: Literal["windows", "overlay"] = _DEFAULT_LOCK_MODE

    def __post_init__(self) -> None:
        object.__setattr__(self, "device_id", _validate_optional_uuid(self.device_id))
        object.__setattr__(self, "child_id", _validate_optional_uuid(self.child_id))
        if not isinstance(self.allow_insecure_dev, bool) or not isinstance(self.allow_proxy, bool):
            raise ConfigError("config_bad_value")
        object.__setattr__(
            self,
            "server_url",
            _validate_server_url(self.server_url, allow_insecure_dev=self.allow_insecure_dev),
        )
        object.__setattr__(self, "strategy", _validate_strategy(self.strategy))
        object.__setattr__(self, "language", _validate_language(self.language))
        _validate_tls(self.server_url, self.ca_file, self.spki_pins)
        object.__setattr__(self, "lock_mode", _validate_lock_mode(self.lock_mode))
        self._validate_dot()

    def _validate_dot(self) -> None:
        """Check the DoT trio as a whole: each value on its own, then the mode-dependent rules."""
        mode = _validate_dot_mode(self.dot_mode)
        server = _validate_dot_server(self.dot_server)
        pins = _validate_dot_pins(self.dot_pins)
        if mode == "strict":
            # Strict means "talk only to this resolver and only if its key matches the pin".
            if server is None or not pins:
                raise ConfigError("config_bad_value")
        elif server is not None or pins:
            # Outside strict a pin would be ignored; refuse it so nobody believes it protects them.
            raise ConfigError("config_bad_value")
        object.__setattr__(self, "dot_mode", mode)
        object.__setattr__(self, "dot_server", server)
        object.__setattr__(self, "dot_pins", pins)

    @property
    def standalone(self) -> bool:
        """True when no `server_url` is configured (the agent runs locally without a server)."""
        return self.server_url is None


def load_config(path: Path) -> AgentConfig:
    """Load `AgentConfig` from `path`, returning defaults when `path` does not exist. Any problem raises.

    Owner: SV-Client · Task: T-021
    """
    data = _read_data(path)
    if data is None:
        return AgentConfig()
    if any(key not in _ALLOWED_KEYS for key in data):
        raise ConfigError("config_unknown_key")
    return _build_config(data)


def load_config_lenient(path: Path) -> tuple[AgentConfig, str | None]:
    """Like `load_config`, but a mistake in ONLY the three DoT settings does not discard everything else.

    Returns (config, DoT error code). The code is None when the whole file is valid. When just the DoT keys are
    invalid, the config holds the valid base settings (child, device, server, strategy ...) with the DoT settings
    reset to their defaults, and the code says what was wrong. Any problem in a base key still raises
    `ConfigError`, exactly as `load_config` does.

    Why: a typo in a pin must make DNS fail closed (the caller does that), but it must not also make the agent
    forget which child it protects, which would swap the child's signed policy for the built-in one.

    Owner: SV-Client · Task: T-064
    """
    raw = _read_bytes_limited(path)
    return (AgentConfig(), None) if raw is None else parse_config_lenient(raw)


def parse_config_lenient(raw: bytes) -> tuple[AgentConfig, str | None]:
    """`load_config_lenient` for bytes that were already read, so the caller can read the file only once.

    A file bigger than the loader's limit is `config_unreadable`, exactly as when it is read from a path.
    If the file holds an unknown key that looks like a DoT setting (a typo such as `dot_modee`), the DoT keys are
    NOT checked and NOT used: we cannot know what the parent meant, so the config is returned with the DoT
    settings at their defaults and the code `config_unknown_key` (the caller then fails DNS closed). An error in the
    DoT values can never replace that code.

    Owner: SV-Client · Task: T-064
    """
    if len(raw) > _MAX_CONFIG_BYTES:
        raise ConfigError("config_unreadable")
    data = _parse_toml(raw)
    unknown = [key for key in data if key not in _ALLOWED_KEYS]
    if any(not is_dot_like_key(key) for key in unknown):
        raise ConfigError("config_unknown_key")  # an unknown key that is not a DoT spelling: a base error
    base_keys = {key: value for key, value in data.items() if key in _ALLOWED_KEYS - _DOT_KEYS}
    if unknown:
        return _build_config(base_keys), "config_unknown_key"
    try:
        return _build_config(data), None
    except ConfigError as exc:
        dot_code = exc.code
    # Validate the base keys alone: if they pass, the failure above belonged to the DoT keys.
    return _build_config(base_keys), dot_code


def is_dot_like_key(key: str) -> bool:
    """True for `dot_mode`, `DOT_MODE`, `dot-mode`, `Dot-Server`, `dot` ...: any spelling that starts with "dot"."""
    return key.casefold().startswith("dot")


def normalize_host(host: str) -> str | None:
    """The ASCII, lower-case form of a DNS host name, or None when it cannot be one.

    Rules, shared by the config check and the NT6 exception so both agree on what a host name is:
    - one trailing dot ("example.org.") is the same name without it and is removed; a second dot or any empty
      label ("a..b", ".a") is not a name;
    - a name with non-ASCII letters is converted to its ASCII (IDNA) form, "bücher.example" -> "xn--bcher-kva.example",
      because that is the form that travels in DNS; a name that cannot be converted gives None.

    Owner: SV-Client · Task: T-064
    """
    name = host[:-1] if host.endswith(".") else host
    if not name or not all(name.split(".")):
        return None
    name = name.lower()
    if name.isascii():
        return name
    try:
        return name.encode("idna").decode("ascii")
    except UnicodeError:
        return None


def _read_data(path: Path) -> dict[str, Any] | None:
    """Read and parse the file once. None means the file does not exist. Key names are checked by the callers."""
    raw_bytes = _read_bytes_limited(path)
    return None if raw_bytes is None else _parse_toml(raw_bytes)


def _build_config(data: dict[str, Any]) -> AgentConfig:
    """Validate parsed TOML values and build the config. Missing keys take their defaults."""
    return AgentConfig(
        device_id=data.get("device_id"),
        child_id=data.get("child_id"),
        server_url=data.get("server_url"),
        strategy=data.get("strategy", "degraded_safe"),
        language=data.get("language", "vi"),
        allow_insecure_dev=data.get("allow_insecure_dev", False),
        allow_proxy=data.get("allow_proxy", False),
        dot_mode=data.get("dot_mode", "off"),
        dot_server=data.get("dot_server"),
        dot_pins=_decode_pin_list(data.get("dot_pin_sha256")),
        ca_file=data.get("ca_file"),
        spki_pins=data.get("spki_pins"),
        lock_mode=data.get("lock_mode", _DEFAULT_LOCK_MODE),
    )


def _validate_tls(server_url: str | None, ca_file: object, pins: object) -> None:
    requires_tls = server_url is not None and server_url.startswith("https://")
    if not requires_tls and ca_file is None and pins is None:
        return
    if not isinstance(ca_file, str) or "\x00" in ca_file or not Path(ca_file).is_absolute():
        raise ConfigError("config_bad_value")
    if not isinstance(pins, list) or not pins:
        raise ConfigError("config_bad_value")
    for pin in pins:
        if not isinstance(pin, str):
            raise ConfigError("config_bad_value")
        try:
            digest = base64.b64decode(pin, validate=True)
        except ValueError:
            raise ConfigError("config_bad_value") from None
        if len(digest) != 32:
            raise ConfigError("config_bad_value")


def _read_bytes_limited(path: Path) -> bytes | None:
    """Return file bytes up to 64 KB, or None if the file does not exist."""
    try:
        stat = path.stat()
    except FileNotFoundError:
        return None
    except OSError:
        raise ConfigError("config_unreadable") from None
    if not path.is_file() or stat.st_size > _MAX_CONFIG_BYTES:
        raise ConfigError("config_unreadable")
    try:
        with path.open("rb") as handle:
            raw = handle.read(_MAX_CONFIG_BYTES + 1)
    except OSError:
        raise ConfigError("config_unreadable") from None
    if len(raw) > _MAX_CONFIG_BYTES:
        raise ConfigError("config_unreadable")
    return raw


def _parse_toml(raw_bytes: bytes) -> dict[str, Any]:
    """Decode UTF-8 and parse TOML without letting tomllib echo file contents in errors."""
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise ConfigError("config_unreadable") from None
    try:
        return tomllib.loads(text)
    except (ValueError, RecursionError):
        raise ConfigError("config_malformed") from None


def _validate_optional_uuid(value: object) -> str | None:
    if value is None or value == "":
        return None
    if not isinstance(value, str):
        raise ConfigError("config_bad_value")
    try:
        parsed = uuid.UUID(value)
    except ValueError:
        raise ConfigError("config_bad_value") from None
    if str(parsed) != value.lower():
        raise ConfigError("config_bad_value")
    return str(parsed)


def _validate_server_url(value: object, *, allow_insecure_dev: bool) -> str | None:
    if value is None or value == "":
        return None
    if not isinstance(value, str) or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ConfigError("config_bad_value")
    try:
        parts = urlsplit(value)
        host = parts.hostname
        port = parts.port
    except ValueError:
        raise ConfigError("config_bad_value") from None
    if not host or parts.username is not None or parts.password is not None:
        raise ConfigError("config_bad_value")
    if ":" not in host and normalize_host(host) is None:  # an IPv6 literal has colons and is left alone
        raise ConfigError("config_bad_value")  # an empty label, a doubled trailing dot, a name IDNA cannot encode
    if port == 0 or parts.netloc.endswith(":"):
        raise ConfigError("config_bad_value")
    if value.startswith("https://"):
        return value
    if allow_insecure_dev and value.startswith("http://") and host in {"127.0.0.1", "localhost", "::1"}:
        return value
    raise ConfigError("config_bad_value")


def _validate_strategy(value: object) -> str:
    if not isinstance(value, str) or not _STRATEGY_RE.fullmatch(value):
        raise ConfigError("config_bad_value")
    return value


def _validate_lock_mode(value: object) -> Literal["windows", "overlay"]:
    if not isinstance(value, str) or value not in ("windows", "overlay"):
        raise ConfigError("config_bad_value")
    return "windows" if value == "windows" else "overlay"


def _validate_language(value: object) -> Literal["vi", "en"]:
    if not isinstance(value, str) or value not in ("vi", "en"):
        raise ConfigError("config_bad_value")
    return "vi" if value == "vi" else "en"


def _validate_dot_mode(value: object) -> DotMode:
    for mode in _DOT_MODES:
        if value == mode:
            return mode
    raise ConfigError("config_bad_value")


def _validate_dot_server(value: object) -> str | None:
    """Accept only an IPv4/IPv6 literal. Host names are refused: DoT here has no name-based SNI."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ConfigError("config_bad_value")
    # A link-local IPv6 resolver keeps its zone ("fe80::53%12", the Windows interface index) in the adapter
    # list, so the setting must be able to name it. Split the zone off, check it on its own, then re-attach it.
    address, sep, zone = value.partition("%")
    if sep and not _ZONE_RE.fullmatch(zone):
        raise ConfigError("config_bad_value")
    try:
        # `ip_address` rejects spaces, ports and host names; `str()` gives the canonical spelling
        # so later comparisons with the resolver list do not depend on how the parent typed it.
        parsed = ipaddress.ip_address(address)
    except ValueError:
        raise ConfigError("config_bad_value") from None
    if sep and parsed.version != 6:  # only IPv6 has zones
        raise ConfigError("config_bad_value")
    return f"{parsed}%{zone}" if sep else str(parsed)


def _validate_dot_pins(value: object) -> tuple[bytes, ...]:
    """Check pins that are already decoded: at most two entries, each exactly 32 raw bytes."""
    if not isinstance(value, tuple) or len(value) > _MAX_PINS:
        raise ConfigError("config_bad_value")
    for pin in value:
        if not isinstance(pin, bytes) or len(pin) != _PIN_BYTES:
            raise ConfigError("config_bad_value")
    return value


def _decode_pin_list(value: object) -> tuple[bytes, ...]:
    """Turn the TOML `dot_pin_sha256` array of hex strings into raw 32-byte pins.

    An absent key means "no pins". A present key must hold 1 or 2 strings; an empty array
    is an error (not "no pins") so a half-edited file is noticed instead of ignored.
    """
    if value is None:
        return ()
    if not isinstance(value, list) or not 1 <= len(value) <= _MAX_PINS:
        raise ConfigError("config_bad_value")
    pins: list[bytes] = []
    for entry in value:
        if not isinstance(entry, str) or not _PIN_HEX_RE.fullmatch(entry):
            raise ConfigError("config_bad_value")
        pins.append(bytes.fromhex(entry))
    return tuple(pins)
