"""Structured JSON logging setup with privacy-key filtering (NT2).

Why a denylist processor before rendering: even though modules are written to log only
codes and counters, a processor that drops keys like `domain`, `url`, `path`, `title`
or `exe_name` guarantees at a single choke-point that what the child did never reaches
`logs/agent.log` (see docs/en/02_ARCHITECTURE.md §9).

Owner: SV-Client · Task: T-021
"""

from __future__ import annotations

import logging
from collections.abc import MutableMapping
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

import structlog

LOG_MAX_BYTES = 2 * 1024 * 1024  # 2 MB per file
LOG_BACKUP_COUNT = 5  # 5 backups x 2 MB

# Keys that could carry what the child opened, visited or typed (NT2).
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
    }
)


def drop_private_keys(
    _logger: Any, _method_name: str, event_dict: MutableMapping[str, Any]
) -> MutableMapping[str, Any]:
    """Structlog processor that strips any key in `DENYLIST_KEYS` before JSON rendering.

    Owner: SV-Client · Task: T-021
    """
    for key in DENYLIST_KEYS:
        event_dict.pop(key, None)
    return event_dict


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
    file_handler.setFormatter(logging.Formatter("%(message)s"))
    file_handler._ogk_managed = True  # type: ignore[attr-defined]
    root.addHandler(file_handler)

    if console:
        stream_handler = logging.StreamHandler()
        stream_handler.setFormatter(logging.Formatter("%(message)s"))
        stream_handler._ogk_managed = True  # type: ignore[attr-defined]
        root.addHandler(stream_handler)

    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.stdlib.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            drop_private_keys,
            structlog.processors.JSONRenderer(),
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
