"""Owner: SV-Client — NT2, F4.6 (structlog + stdlib rotating JSON logging, T-021).

Tests verify that:
- `configure_logging(data_dir)` creates `<data_dir>/logs/agent.log` with a
  `RotatingFileHandler` configured for 5 backups x 2 MB in UTF-8.
- Calling `configure_logging` twice does not duplicate handlers (idempotent setup).
- `drop_private_keys` strips every key in the privacy denylist (`subject`, `domain`,
  `url`, `path`, `title`, `exe`, `exe_name`, `query`, `qname`, `text`, `content`)
  while preserving allowed operational keys (`module`, `attempt`, `code`, etc.).
- No PII appears in a JSON line produced by `log.info("x", domain="a.example")`.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Iterator
from logging.handlers import RotatingFileHandler
from pathlib import Path

import pytest
import structlog
from ogk_agent.service.logging_setup import (
    DENYLIST_KEYS,
    LOG_BACKUP_COUNT,
    LOG_MAX_BYTES,
    configure_logging,
    drop_private_keys,
)


@pytest.fixture(autouse=True)
def restore_logging_state() -> Iterator[None]:
    """Reset root logger handlers and structlog defaults after each test."""
    root = logging.getLogger()
    old_handlers = list(root.handlers)
    old_level = root.level
    yield
    for handler in list(root.handlers):
        if handler not in old_handlers:
            root.removeHandler(handler)
            handler.close()
    root.setLevel(old_level)
    structlog.reset_defaults()


def test_drop_private_keys_removes_all_denied_keys_and_keeps_allowed_ones() -> None:
    expected_denied = {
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
    assert DENYLIST_KEYS == expected_denied

    event_dict: dict[str, object] = {key: f"secret-{key}.example" for key in expected_denied}
    event_dict["event"] = "check"
    event_dict["module"] = "dns_guard"
    event_dict["attempt"] = 2

    cleaned = drop_private_keys(None, "info", event_dict)
    assert set(cleaned.keys()) == {"event", "module", "attempt"}
    assert cleaned["module"] == "dns_guard"
    assert cleaned["attempt"] == 2
    assert "secret-" not in repr(cleaned)


def test_configure_logging_creates_file_and_sets_rotation_constants(tmp_path: Path) -> None:
    configure_logging(tmp_path)
    log_file = tmp_path / "logs" / "agent.log"
    assert log_file.is_file()

    root = logging.getLogger()
    rotating = [h for h in root.handlers if isinstance(h, RotatingFileHandler)]
    assert len(rotating) == 1
    handler = rotating[0]
    assert LOG_BACKUP_COUNT == 5
    assert LOG_MAX_BYTES == 2 * 1024 * 1024
    assert handler.backupCount == 5
    assert handler.maxBytes == 2 * 1024 * 1024
    assert (handler.encoding or "").lower() == "utf-8"
    assert Path(handler.baseFilename) == log_file


def test_configure_logging_is_idempotent_and_does_not_duplicate_handlers(tmp_path: Path) -> None:
    configure_logging(tmp_path, console=True)
    configure_logging(tmp_path, console=True)

    root = logging.getLogger()
    ogk_handlers = [h for h in root.handlers if getattr(h, "_ogk_managed", False)]
    # Exactly 2 managed handlers when console=True (1 rotating file + 1 stream), never 4.
    assert len(ogk_handlers) == 2

    configure_logging(tmp_path, console=False)
    ogk_handlers_after = [h for h in root.handlers if getattr(h, "_ogk_managed", False)]
    assert len(ogk_handlers_after) == 1

    log = structlog.get_logger()
    log.info("single_write", code="ok")
    lines = (tmp_path / "logs" / "agent.log").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1


def test_log_line_omits_denied_keys_and_keeps_allowed_keys_as_json(tmp_path: Path) -> None:
    configure_logging(tmp_path)
    log = structlog.get_logger()
    log.info(
        "x",
        domain="a.example",
        subject="game.exe",
        url="https://a.example/secret",
        path="C:\\Users\\child\\doc.txt",
        title="Secret Window",
        exe="C:\\game.exe",
        exe_name="game.exe",
        query="a.example",
        qname="a.example",
        text="private message",
        content="private body",
        module="screen_time",
        policy_version=7,
    )

    log_file = tmp_path / "logs" / "agent.log"
    raw_text = log_file.read_text(encoding="utf-8")
    assert "a.example" not in raw_text
    assert "game.exe" not in raw_text
    assert "Secret Window" not in raw_text
    assert "private" not in raw_text

    lines = raw_text.splitlines()
    assert len(lines) == 1
    payload = json.loads(lines[0])
    assert payload["event"] == "x"
    assert payload["module"] == "screen_time"
    assert payload["policy_version"] == 7
    for denied in DENYLIST_KEYS:
        assert denied not in payload


def test_file_handler_redacts_structured_and_stdlib_records(tmp_path: Path) -> None:
    configure_logging(tmp_path)
    structlog.get_logger().info(
        "check",
        token="private-token",
        details=[{"exe_name": "private.exe", "code": "ok"}, {"password": "private-pass"}],
    )
    log = logging.getLogger("dependency")
    log.info({"event": "dependency_check", "details": {"Authorization": "private-header", "code": "ok"}})
    log.info("download failed for %s", "https://private.example/secret")
    log.info(
        "finished",
        extra={"secret": "private-secret", "details": {"token": "private-other", "attempt": 1}},
    )

    lines = (tmp_path / "logs" / "agent.log").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 4
    assert all("private" not in line for line in lines)
    assert json.loads(lines[0])["details"] == [{"code": "ok"}, {}]
    assert json.loads(lines[1])["details"] == {"code": "ok"}
    assert json.loads(lines[2])["event"] == "url_redacted"
    assert json.loads(lines[3])["details"] == {"attempt": 1}


def test_log_formatter_cleans_logging_arguments_and_exception_details(tmp_path: Path) -> None:
    configure_logging(tmp_path)
    log = logging.getLogger("dependency")
    try:
        raise RuntimeError("private-exception")
    except RuntimeError:
        log.exception("operation_failed")
    log.info("params=%s", [{"password": "private-password", "attempt": 2}])
    log.info("result=%(result)s", {"result": {"Authorization": "private-header", "code": "ok"}})

    lines = (tmp_path / "logs" / "agent.log").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 3
    assert all("private" not in line for line in lines)
    assert json.loads(lines[0])["event"] == "operation_failed"
    assert "attempt" in json.loads(lines[1])["event"]
    assert "ok" in json.loads(lines[2])["event"]
