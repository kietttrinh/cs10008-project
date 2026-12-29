"""Server logging: JSON, INFO by default, allowlisted keys only (spec T-050 §2, 02 §9).

Owner: SV-Server · Task: T-050
"""

from __future__ import annotations

import ast
import json
from collections.abc import Iterator
from pathlib import Path

import pytest
import structlog
from ogk_server.infra.logging_setup import ALLOWED_KEYS, configure_logging, keep_allowed_keys

SERVER_SRC = Path(__file__).resolve().parents[2] / "ogk_server"
LEVELS = {"debug", "info", "warning", "error", "exception", "critical"}


@pytest.fixture
def restore_structlog() -> Iterator[None]:
    previous = structlog.get_config()
    yield
    structlog.configure(**previous)


def test_processor_keeps_only_allowlisted_keys() -> None:
    event = {
        "event": "login_failed",
        "level": "info",
        "parent_id": "0192f0c4-0000-7000-8000-000000000001",
        "email": "lan@ogk.example",
        "password": "hunter2-hunter2",  # pragma: allowlist secret
        "cookie": "__Host-ogk_sid=abc",
        "token": "eyJ...",
        "subject": "game.example",
    }
    assert keep_allowed_keys(None, "info", event) == {
        "event": "login_failed",
        "level": "info",
        "parent_id": "0192f0c4-0000-7000-8000-000000000001",
    }


def test_processor_redacts_urls_and_objects() -> None:
    cleaned = keep_allowed_keys(None, "info", {"event": "x", "code": "https://evil.example/?t=1", "status": object()})
    assert cleaned == {"event": "x", "code": "url_redacted", "status": "value_redacted"}
    assert keep_allowed_keys(None, "info", {"event": "x", "version": {"email": "a@b"}})["version"] == "value_redacted"


@pytest.mark.usefixtures("restore_structlog")
def test_info_by_default_and_json_lines(capsys: pytest.CaptureFixture[str]) -> None:
    configure_logging()
    log = structlog.get_logger("test")
    log.debug("heartbeat_recorded", device_id="d")  # one per PC per minute: hidden at INFO
    log.info("device_enrolled", device_id="d", email="lan@ogk.example")
    lines = capsys.readouterr().out.strip().splitlines()
    assert len(lines) == 1
    record = json.loads(lines[0])
    assert (record["event"], record["device_id"], record["level"]) == ("device_enrolled", "d", "info")
    assert "email" not in record and "timestamp" in record


@pytest.mark.usefixtures("restore_structlog")
def test_debug_level_can_be_asked_for(capsys: pytest.CaptureFixture[str]) -> None:
    configure_logging("DEBUG")
    structlog.get_logger("test").debug("heartbeat_recorded", device_id="d")
    assert "heartbeat_recorded" in capsys.readouterr().out


def _log_call_keys() -> list[tuple[str, int, str]]:
    """Every keyword of every ``<logger>.<level>(...)`` call in the server code."""
    found: list[tuple[str, int, str]] = []
    for path in SERVER_SRC.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            is_log_call = (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in LEVELS
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in {"log", "logger"}
            )
            if is_log_call:
                found += [(path.name, node.lineno, kw.arg or "**") for kw in node.keywords]  # type: ignore[attr-defined]
    return found


def test_log_key_outside_allowlist_fails() -> None:
    """A key outside ALLOWED_KEYS would be dropped silently: decide in logging_setup.py instead."""
    keys = _log_call_keys()
    assert keys, "the scan found no log call at all"
    assert [k for k in keys if k[2] not in ALLOWED_KEYS] == []


def test_allowlist_has_no_personal_data_key() -> None:
    assert not ALLOWED_KEYS & {"email", "password", "token", "cookie", "subject", "code_plain", "name", "ip"}
