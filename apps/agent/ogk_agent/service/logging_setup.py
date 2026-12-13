"""Structured JSON logging setup with allowlist privacy filtering (NT2).

The formatter cleans records at the output because dependencies can log through
Python logging without running any of our structlog processors.

Owner: SV-Client · Task: T-021
"""

from __future__ import annotations

import logging
from collections.abc import Mapping, MutableMapping
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

import structlog

LOG_MAX_BYTES = 2 * 1024 * 1024  # 2 MB per file
LOG_BACKUP_COUNT = 5  # 5 backups x 2 MB

# Allowlist: the ONLY keys that may reach the log file (docs/en/02_ARCHITECTURE.md section 9).
# An allowlist is safer than a denylist because a new key someone adds later is dropped
# by default instead of leaking until somebody remembers to block it.
# A test scans every `log.<level>(...)` call, so adding a log key forces a decision here.
ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        # Counters and retry numbers: plain integers, no identity.
        "attempt",
        "count",
        # Number of the lock-screen presentation (a counter that makes stale replies recognisable).
        "generation",
        # Fixed machine codes such as "config_bad_value" (never free text).
        "code",
        # NT4 decision code such as "app_hash_match": one value of a fixed enumeration.
        "reason_code",
        # Command kind of a verified, signed command (lock, unlock, add_minutes): a fixed enumeration.
        "kind",
        # Python class names (`type(event).__name__`), not event contents.
        "error_type",
        "event_type",
        # Structlog standard fields: message name, level, time and logger name.
        "event",
        "level",
        "logger",
        "timestamp",
        # Function names from our own code (`__qualname__`), not user data.
        "handler",
        # Fixed agent module names such as "dns_guard".
        "module",
        # Policy version number.
        "version",
    }
)

# Second layer: keys that could carry what the child opened, visited or typed (NT2).
# Kept so a key is still dropped if someone ever adds it to ALLOWED_KEYS by mistake.
DENYLIST_KEYS: frozenset[str] = frozenset(
    {
        "subject",
        "domain",
        "url",
        "path",
        "title",
        "exe",
        "exe_name",
        "query",
        "qname",
        "text",
        "content",
        "token",
        "access_token",
        "refresh_token",
        "password",
        "secret",
        "client_secret",
        "authorization",
        "api_key",
        "exc_info",
        "stack_info",
        "name",
        "host",
        "hostname",
        "app",
        "file",
        "sha256",
        "display",
        "set_by",
        "set_by_display",
    }
)


def drop_private_keys(
    _logger: Any, _method_name: str, event_dict: MutableMapping[str, Any]
) -> MutableMapping[str, Any]:
    """Structlog processor that keeps only `ALLOWED_KEYS` (at every level) before JSON rendering.

    Owner: SV-Client · Task: T-021
    """
    return _clean_fields(event_dict)


def _is_allowed_key(key: object) -> bool:
    """A key passes only if it is on the allowlist, not on the denylist, and not a URL."""
    if not isinstance(key, str) or "://" in key:
        return False
    folded = key.casefold()
    return folded in ALLOWED_KEYS and folded not in DENYLIST_KEYS


def _clean_fields(fields: Mapping[object, Any]) -> dict[str, Any]:
    return {key: _clean_value(value) for key, value in fields.items() if isinstance(key, str) and _is_allowed_key(key)}


def _clean_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        return _clean_fields(value)
    if isinstance(value, (list, tuple)):
        return [_clean_value(item) for item in value]
    if isinstance(value, str) and "://" in value:
        return "url_redacted"
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    # Any other object would be written with repr(), which may contain a path or a name.
    return "value_redacted"


def _foreign_fields(_logger: Any, _method_name: str, event_dict: dict[str, Any]) -> dict[str, Any]:
    """Keep dictionary messages structured so keys outside the allowlist can be removed."""
    event_dict.pop("message", None)
    args = event_dict.pop("positional_args")
    record = event_dict["_record"]
    if isinstance(record.msg, Mapping):
        event_dict.update(_clean_fields(record.msg))
        if "event" not in record.msg:
            event_dict["event"] = "structured_log"
    elif args:
        # Keep top-level string arguments intact so a URL hides the whole formatted message.
        safe_args = (
            _clean_fields(args)
            if isinstance(args, Mapping)
            else tuple(arg if isinstance(arg, str) else _clean_value(arg) for arg in args)
        )
        try:
            event_dict["event"] = str(record.msg) % safe_args
        except (KeyError, TypeError, ValueError):
            event_dict["event"] = "log_arguments_redacted"
    return event_dict


def _output_formatter() -> logging.Formatter:
    return structlog.stdlib.ProcessorFormatter(
        use_get_message=False,
        pass_foreign_args=True,
        foreign_pre_chain=[
            structlog.stdlib.ExtraAdder(),
            _foreign_fields,
            structlog.stdlib.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
        ],
        processors=[
            structlog.stdlib.ProcessorFormatter.remove_processors_meta,
            drop_private_keys,
            structlog.processors.JSONRenderer(),
        ],
    )


def configure_logging(data_dir: Path, *, level: str = "INFO", console: bool = False) -> None:
    """Configure stdlib + structlog to write rotating JSON lines to `<data_dir>/logs/agent.log`.

    Calling this function more than once replaces the previous OGK-managed handlers
    instead of adding duplicates.

    Owner: SV-Client · Task: T-021
    """
    logs_dir = data_dir / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    log_path = logs_dir / "agent.log"

    numeric_level = getattr(logging, level.upper(), logging.INFO)
    root = logging.getLogger()
    _remove_managed_handlers(root)
    root.setLevel(numeric_level)

    file_handler = RotatingFileHandler(
        log_path,
        maxBytes=LOG_MAX_BYTES,
        backupCount=LOG_BACKUP_COUNT,
        encoding="utf-8",
    )
    file_handler.setFormatter(_output_formatter())
    file_handler._ogk_managed = True  # type: ignore[attr-defined]
    root.addHandler(file_handler)

    if console:
        stream_handler = logging.StreamHandler()
        stream_handler.setFormatter(_output_formatter())
        stream_handler._ogk_managed = True  # type: ignore[attr-defined]
        root.addHandler(stream_handler)

    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.stdlib.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            structlog.stdlib.ProcessorFormatter.wrap_for_formatter,
        ],
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=False,
    )


def _remove_managed_handlers(logger: logging.Logger) -> None:
    """Remove and close handlers previously added by `configure_logging`."""
    for handler in list(logger.handlers):
        if getattr(handler, "_ogk_managed", False):
            logger.removeHandler(handler)
            handler.close()
