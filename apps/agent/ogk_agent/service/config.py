"""AgentConfig: loads and validates `config.toml` with `tomllib`.

Why a dedicated loader instead of dumping TOML into a generic dict:
1. `data_dir` must never come from the config file (it is fixed by `service/paths.py`
   so a misconfiguration cannot redirect state or logs outside `ProgramData\\OGK`).
2. Error messages must carry only an error code and the key name, never the raw value,
   so a mistyped token, path or domain in `config.toml` never leaks into logs (NT2).
3. Plain `http://` is refused unless it points to `127.0.0.1` or `localhost` AND
   `allow_insecure_dev = true` is explicitly set for local lab testing.

Owner: SV-Client · Task: T-021
"""

from __future__ import annotations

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
_ALLOWED_KEYS = frozenset({"device_id", "child_id", "server_url", "strategy", "language", "allow_insecure_dev"})


class ConfigError(ValueError):
    """Raised when `config.toml` cannot be read or fails validation.

    The string representation contains only `code` (and `key` when relevant), never
    the value from the file, so logging the error is always privacy-safe.

    Owner: SV-Client · Task: T-021
    """

    def __init__(self, code: ErrorCode, key: str | None = None) -> None:
        self.code: ErrorCode = code
        self.key: str | None = key
        super().__init__(f"{code}:{key}" if key else code)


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

    def __post_init__(self) -> None:
        object.__setattr__(self, "device_id", _validate_optional_uuid("device_id", self.device_id))
        object.__setattr__(self, "child_id", _validate_optional_uuid("child_id", self.child_id))
        if not isinstance(self.allow_insecure_dev, bool):
            raise ConfigError("config_bad_value", "allow_insecure_dev")
        object.__setattr__(
            self,
            "server_url",
            _validate_server_url(self.server_url, allow_insecure_dev=self.allow_insecure_dev),
        )
        object.__setattr__(self, "strategy", _validate_strategy(self.strategy))
        object.__setattr__(self, "language", _validate_language(self.language))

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
            raise ConfigError("config_unknown_key", str(key))
    return AgentConfig(
        device_id=data.get("device_id"),
        child_id=data.get("child_id"),
        server_url=data.get("server_url"),
        strategy=data.get("strategy", "degraded_safe"),
        language=data.get("language", "vi"),
        allow_insecure_dev=data.get("allow_insecure_dev", False),
    )


def _read_bytes_limited(path: Path) -> bytes | None:
    """Return file bytes up to 64 KB, or None if the file does not exist."""
    try:
        stat = path.stat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ConfigError("config_unreadable") from exc
    if not path.is_file() or stat.st_size > _MAX_CONFIG_BYTES:
        raise ConfigError("config_unreadable")
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ConfigError("config_unreadable") from exc
    if len(raw) > _MAX_CONFIG_BYTES:
        raise ConfigError("config_unreadable")
    return raw


def _parse_toml(raw_bytes: bytes) -> dict[str, Any]:
    """Decode UTF-8 and parse TOML without letting tomllib echo file contents in errors."""
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ConfigError("config_unreadable") from exc
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError("config_malformed") from exc


def _validate_optional_uuid(key: str, value: object) -> str | None:
    if value is None or value == "":
        return None
    if not isinstance(value, str):
        raise ConfigError("config_bad_value", key)
    try:
        parsed = uuid.UUID(value)
    except ValueError as exc:
        raise ConfigError("config_bad_value", key) from exc
    if str(parsed) != value.lower():
        raise ConfigError("config_bad_value", key)
    return str(parsed)


def _validate_server_url(value: object, *, allow_insecure_dev: bool) -> str | None:
    if value is None or value == "":
        return None
    if not isinstance(value, str) or any(ch.isspace() for ch in value):
        raise ConfigError("config_bad_value", "server_url")
    parts = urlsplit(value)
    host = (parts.hostname or "").lower()
    if not host:
        raise ConfigError("config_bad_value", "server_url")
    if value.startswith("https://"):
        return value
    if allow_insecure_dev and value.startswith("http://") and host in {"127.0.0.1", "localhost"}:
        return value
    raise ConfigError("config_bad_value", "server_url")


def _validate_strategy(value: object) -> str:
    if not isinstance(value, str) or not _STRATEGY_RE.match(value):
        raise ConfigError("config_bad_value", "strategy")
    return value


def _validate_language(value: object) -> Literal["vi", "en"]:
    if not isinstance(value, str) or value not in ("vi", "en"):
        raise ConfigError("config_bad_value", "language")
    return "vi" if value == "vi" else "en"
