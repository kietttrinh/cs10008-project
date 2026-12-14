"""AgentConfig: loads and validates `config.toml` with `tomllib`.

Why a dedicated loader instead of dumping TOML into a generic dict:
1. `data_dir` must never come from the config file (it is fixed by `service/paths.py`
   so a misconfiguration cannot redirect state or logs outside `ProgramData\\OGK`).
2. Fixed error codes keep mistyped tokens, paths and domains out of logs (NT2).
3. Plain `http://` is refused unless it points to `127.0.0.1` or `localhost` AND
   `allow_insecure_dev = true` is explicitly set for local lab testing.

Owner: SV-Client · Task: T-021
"""

from __future__ import annotations

import base64
import re
import tomllib
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

ErrorCode = Literal["config_unreadable", "config_malformed", "config_unknown_key", "config_bad_value"]

_MAX_CONFIG_BYTES = 64 * 1024  # 64 KB upper bound protects against accidental huge files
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
        "ca_file",
        "spki_pins",
        "lock_mode",
    }
)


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
    allow_proxy: bool = False
    ca_file: str | None = None
    spki_pins: list[str] | None = None
    # "windows": the tray calls the Windows lock. "overlay": the tray draws the lock screen
    # (T-079). Chosen here explicitly; the agent never falls back from one to the other.
    lock_mode: Literal["windows", "overlay"] = "windows"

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

    @property
    def standalone(self) -> bool:
        """True when no `server_url` is configured (the agent runs locally without a server)."""
        return self.server_url is None


def load_config(path: Path) -> AgentConfig:
    """Load `AgentConfig` from `path`, returning defaults when `path` does not exist.

    Owner: SV-Client · Task: T-021
    """
    raw_bytes = _read_bytes_limited(path)
    if raw_bytes is None:
        return AgentConfig()
    data = _parse_toml(raw_bytes)
    for key in data:
        if key not in _ALLOWED_KEYS:
            raise ConfigError("config_unknown_key")
    return AgentConfig(
        device_id=data.get("device_id"),
        child_id=data.get("child_id"),
        server_url=data.get("server_url"),
        strategy=data.get("strategy", "degraded_safe"),
        language=data.get("language", "vi"),
        allow_insecure_dev=data.get("allow_insecure_dev", False),
        allow_proxy=data.get("allow_proxy", False),
        ca_file=data.get("ca_file"),
        spki_pins=data.get("spki_pins"),
        lock_mode=data.get("lock_mode", "windows"),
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
