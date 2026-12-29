"""Server logging: JSON lines through structlog, a level from ``OGK_LOG_LEVEL``, an allowlist of keys.

Logs must never carry an email, a password, a cookie, a token, a pairing code or a ``subject``
(02 §9, 04 "Logs containing personal data"). An **allowlist** keeps only the keys listed below,
at every level: a key someone adds later is dropped by default instead of leaking (the agent does
the same, ``ogk_agent/service/logging_setup.py``). A test scans every ``log.<level>(...)`` call of
the server, so a new key forces a decision here. The default level is INFO: DEBUG lines such as
one per heartbeat are not written unless asked for.

Owner: SV-Server · Task: T-050, T-094
"""

from __future__ import annotations

import logging
from collections.abc import Mapping, MutableMapping
from typing import Any

import structlog

ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        # structlog's own fields: message name, level, time.
        "event",
        "level",
        "timestamp",
        # Ids (UUIDs) of rows, never names or emails.
        "device_id",
        "parent_id",
        "child_id",
        "cmd_id",
        # Fixed machine codes such as "invalid_refresh" (never a pairing code: those are not logged).
        "code",
        # Policy version, HTTP or row status: numbers or one value of a fixed enumeration.
        "version",
        "status",
        # Counts of a renewal round and whether a publish changed anything: integers, a boolean.
        "renewed",
        "skipped",
        "failed",
        "changed",
        # Counts of one events batch (T-040): integers only, never an eid, subject or ts.
        "accepted",
        "duplicate",
        "rejected",
        "child_not_bound",
        "ts_out_of_window",
        # A fixed enumeration, never free text: which kind of rule route ran ("domain", "app", "category",
        # "safesearch", "preset", T-032) or which urgent command was sent (T-044).
        "kind",
        # Urgent commands (T-044): ``pushed`` is a boolean, ``closed`` a WebSocket close code.
        "closed",
        "pushed",
        # Counts of one child-request expiry round (T-048): integers, never a request id or subject.
        "expired",
        "notices",
        # Unbinding a child (T-094): a boolean, whether the device has no child left; ``revoked`` an integer,
        # the idle PCs revoked in one round.
        "device_idle",
        "revoked",
        # How many rows an audit page returned (T-047): an integer, never a row, an id or a value.
        "rows",
        # Mail flows (T-085): trap counters (integers), which flow ("signup", "reset", "password_changed")
        # and the class name of an SMTP failure (e.g. "SMTPAuthenticationError"); never an address or a link.
        "honeypot",
        "too_fast",
        "purpose",
        "error_class",
        # A refused SMTP login (review #145): the reply code (an integer such as 535) and how long all
        # sending pauses, in seconds; never the user name or the server's message text.
        "smtp_code",
        "pause_sec",
        # T-046, integers only: PCs that must purge a child's queue, uploads refused while a purge is open,
        # and the rows each step of the retention round deleted (never a row, a subject or a time).
        "devices",
        "history",
        "purge_pending",
        "events",
        "rollups",
        "requests",
        "policies",
        "commands",
        "removals",
        "sessions",
        "refresh_tokens",
        "enroll_codes",
        "erase_accounts",
        "accounts",
        "audit",
    }
)


def keep_allowed_keys(_logger: Any, _method: str, event_dict: MutableMapping[str, Any]) -> dict[str, Any]:
    """Structlog processor: only ``ALLOWED_KEYS``, values reduced to plain JSON scalars."""
    return {key: _scalar(value) for key, value in event_dict.items() if key in ALLOWED_KEYS}


def _scalar(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return "url_redacted" if "://" in value else value
    if isinstance(value, Mapping):
        return "value_redacted"  # nested data could hide any key
    return "value_redacted"  # repr() of an object may contain a path, a name or a secret


def configure_logging(level: str = "INFO") -> None:
    """Configure structlog for the server process (called by ``main.py`` at startup)."""
    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            keep_allowed_keys,
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(logging.getLevelNamesMapping()[level]),
        logger_factory=structlog.PrintLoggerFactory(),
        cache_logger_on_first_use=False,
    )
