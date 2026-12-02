"""Owner: SV-Client — NT2, F4.6 (structlog + stdlib rotating JSON logging, T-021).

Tests verify that:
- `configure_logging(data_dir)` creates `<data_dir>/logs/agent.log` with a
  `RotatingFileHandler` configured for 5 backups x 2 MB in UTF-8.
- Calling `configure_logging` twice does not duplicate handlers (idempotent setup).
- `drop_private_keys` keeps only keys in the `ALLOWED_KEYS` allowlist (at every nesting
  level) and still strips every key in the `DENYLIST_KEYS` second layer.
- Every keyword used by a real `log.<level>(...)` call in `ogk_agent` is on the allowlist.
- No PII appears in a JSON line produced by `log.info("x", domain="a.example")`.
"""

from __future__ import annotations

import ast
import json
import logging
import warnings
from collections.abc import Iterator
from logging.handlers import RotatingFileHandler
from pathlib import Path

import pytest
import structlog
from ogk_agent.service.logging_setup import (
    ALLOWED_KEYS,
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
        version=7,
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
    assert payload["version"] == 7
    for denied in DENYLIST_KEYS:
        assert denied not in payload


def test_file_handler_redacts_structured_and_stdlib_records(tmp_path: Path) -> None:
    configure_logging(tmp_path)
    structlog.get_logger().info(
        "check",
        token="private-token",
        code=[{"exe_name": "private.exe", "attempt": 1}, {"password": "private-pass"}],
    )
    log = logging.getLogger("dependency")
    log.info({"event": "dependency_check", "code": {"Authorization": "private-header", "attempt": 1}})
    log.info("download failed for %s", "https://private.example/secret")
    log.info(
        "finished",
        extra={"secret": "private-secret", "code": {"token": "private-other", "attempt": 1}},
    )

    lines = (tmp_path / "logs" / "agent.log").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 4
    assert all("private" not in line for line in lines)
    assert json.loads(lines[0])["code"] == [{"attempt": 1}, {}]
    assert json.loads(lines[1])["code"] == {"attempt": 1}
    assert json.loads(lines[2])["event"] == "url_redacted"
    assert json.loads(lines[3])["code"] == {"attempt": 1}


def test_log_formatter_cleans_logging_arguments_and_exception_details(tmp_path: Path) -> None:
    configure_logging(tmp_path)
    log = logging.getLogger("dependency")
    try:
        raise RuntimeError("private-exception")
    except RuntimeError:
        log.exception("operation_failed")
    log.info("params=%s", [{"password": "private-password", "attempt": 2}])
    log.info("result=%(code)s", {"code": {"Authorization": "private-header", "code": "ok"}})

    lines = (tmp_path / "logs" / "agent.log").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 3
    assert all("private" not in line for line in lines)
    assert json.loads(lines[0])["event"] == "operation_failed"
    assert "attempt" in json.loads(lines[1])["event"]
    assert "ok" in json.loads(lines[2])["event"]


def test_nt2_unknown_key_is_dropped_by_default() -> None:
    # A brand-new key must not reach the file until someone adds it to the allowlist.
    cleaned = drop_private_keys(None, "info", {"event": "x", "anything_new": "value", "code": "ok"})
    assert cleaned == {"event": "x", "code": "ok"}


def test_nt2_allowed_key_is_kept() -> None:
    fields = {key: 1 for key in ALLOWED_KEYS}
    assert drop_private_keys(None, "info", fields) == fields


def test_nt2_objects_under_an_allowed_key_are_not_written_with_their_repr() -> None:
    # A path or any other object would be rendered with repr() and could carry a private value.
    cleaned = drop_private_keys(None, "info", {"event": "x", "code": Path("/Users/child/secret.txt"), "count": 3})
    assert cleaned == {"event": "x", "code": "value_redacted", "count": 3}


def test_nt2_nested_keys_outside_the_allowlist_are_dropped() -> None:
    event_dict = {
        "event": "x",
        "code": {"attempt": 1, "anything_new": "a", "deeper": {"count": 2, "other": "b"}},
        "count": [{"module": "m", "unlisted": "c"}, "plain", ["nested", {"unlisted": "d"}]],
    }
    cleaned = drop_private_keys(None, "info", event_dict)
    assert cleaned["code"] == {"attempt": 1}
    assert cleaned["count"] == [{"module": "m"}, "plain", ["nested", {}]]


def test_nt2_key_containing_a_url_is_dropped_and_url_values_are_redacted() -> None:
    cleaned = drop_private_keys(None, "info", {"https://a.example/x": "v", "code": "https://a.example/y", "event": "x"})
    assert cleaned == {"code": "url_redacted", "event": "x"}


def test_nt2_allowlist_and_denylist_are_disjoint() -> None:
    # Both layers agree today; an overlap would mean a private key was allowed by mistake.
    assert not ALLOWED_KEYS & DENYLIST_KEYS


def test_nt2_foreign_logger_unknown_keys_are_dropped(tmp_path: Path) -> None:
    configure_logging(tmp_path)
    log = logging.getLogger("dependency")
    log.info({"event": "dependency_check", "anything_new": "private-new", "code": "ok"})
    log.info("finished", extra={"anything_new": "private-extra", "attempt": 3})
    log.info("fetch %s failed", "https://private.example/x")
    # A mapping argument whose key is not allowed is dropped, so the message is withheld.
    log.info("value=%(anything_new)s", {"anything_new": "private-arg"})

    lines = (tmp_path / "logs" / "agent.log").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 4
    assert all("private" not in line for line in lines)
    first, second, third, fourth = (json.loads(line) for line in lines)
    assert first["code"] == "ok" and "anything_new" not in first
    assert second["attempt"] == 3 and "anything_new" not in second
    assert third["event"] == "url_redacted"
    assert fourth["event"] == "log_arguments_redacted"


def test_nt2_every_real_log_call_keyword_is_allowed() -> None:
    # Scan the source so a future log call with a new key fails here and forces a decision.
    source_root = Path(__file__).resolve().parents[2] / "ogk_agent"
    log_methods = {"debug", "info", "warning", "error", "exception", "critical"}
    used: set[str] = set()
    for path in source_root.rglob("*.py"):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)  # a Windows path in a docstring
            tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not _is_log_call(node, log_methods):
                continue
            for keyword in node.keywords:  # type: ignore[attr-defined]
                assert keyword.arg is not None, f"{path}: `**kwargs` hides log keys"
                used.add(keyword.arg)
    assert {"code", "module", "attempt"} <= used  # the scan really found calls
    assert used <= ALLOWED_KEYS, f"log keys missing from ALLOWED_KEYS: {sorted(used - ALLOWED_KEYS)}"


def _is_log_call(node: ast.AST, methods: set[str]) -> bool:
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in methods
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "log"
    )
