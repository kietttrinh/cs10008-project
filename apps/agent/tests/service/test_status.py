"""Owner: SV-Client — F4.6, NT2 (`StatusWriter`, `read_status`, `format_status` and CLI `status`, T-021).

The status file (`status.json`) is read by `ogk-service status` for developers and VM
verification. It must only hold the exact 10 operational keys (+ `updated_at` injected by
`StatusWriter.write`), never a domain or an executable name (NT2).
"""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from ogk_agent.service.__main__ import main
from ogk_agent.service.status import StatusUnavailable, StatusWriter, format_status, read_status

FIXED_NOW = datetime(2026, 10, 27, 9, 15, 2, tzinfo=UTC)


def _valid_status(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "phase": "ACTIVE",
        "used_sec": 120,
        "remaining_sec": 5280,
        "quota_sec": 5400,
        "flags": ["clock_tamper"],
        "policy_version": 42,
        "last_policy_error": None,
        "offline_mode": "normal",
        "gate_open": True,
        "budgets_left": {"games": 1800, "social": 600},
    }
    base.update(overrides)
    return base


def test_status_round_trip_and_format_status(tmp_path: Path) -> None:
    path = tmp_path / "status.json"
    writer = StatusWriter(path)
    payload = _valid_status()
    writer.write(payload, updated_at=FIXED_NOW)

    loaded = read_status(path)
    assert loaded == {**payload, "updated_at": FIXED_NOW.isoformat()}

    text = format_status(loaded)
    assert "ACTIVE" in text
    assert "120" in text
    assert "5280" in text
    assert "5400" in text
    assert "clock_tamper" in text
    assert "42" in text
    assert "normal" in text


def test_status_writer_is_atomic_via_os_replace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "nested" / "status.json"
    replaced: list[tuple[Path, Path]] = []
    real_replace = os.replace

    def tracking_replace(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> None:
        src_path, dst_path = Path(src), Path(dst)
        assert src_path.parent == dst_path.parent
        assert src_path != dst_path
        assert src_path.is_file()
        replaced.append((src_path, dst_path))
        real_replace(src_path, dst_path)

    monkeypatch.setattr(os, "replace", tracking_replace)
    StatusWriter(path).write(_valid_status(), updated_at=FIXED_NOW)
    assert len(replaced) == 1
    assert replaced[0][1] == path
    assert not replaced[0][0].exists()
    assert path.is_file()


def test_status_rejects_missing_or_extra_keys(tmp_path: Path) -> None:
    writer = StatusWriter(tmp_path / "status.json")

    # Any extra key (for example a domain or app name) raises ValueError.
    for extra_key in ("domain", "app", "exe_name", "subject", "updated_at", "unknown"):
        bad = _valid_status()
        bad[extra_key] = "a.example"
        with pytest.raises(ValueError):
            writer.write(bad, updated_at=FIXED_NOW)

    # Missing any required key raises ValueError.
    for required_key in list(_valid_status().keys()):
        incomplete = _valid_status()
        del incomplete[required_key]
        with pytest.raises(ValueError):
            writer.write(incomplete, updated_at=FIXED_NOW)


@pytest.mark.parametrize(
    "phase",
    ["IDLE", "ACTIVE", "WARNING", "GRACE", "LOCKED", "SUSPENDED_NO_UI"],
)
def test_status_accepts_every_allowed_phase_and_nullable_fields(tmp_path: Path, phase: str) -> None:
    path = tmp_path / "status.json"
    StatusWriter(path).write(
        _valid_status(
            phase=phase,
            flags=[],
            last_policy_error="bad_signature",
            offline_mode=None,
            gate_open=False,
            budgets_left={},
        ),
        updated_at=FIXED_NOW,
    )
    assert read_status(path)["phase"] == phase


@pytest.mark.parametrize(
    "overrides",
    [
        {"phase": "RUNNING"},
        {"phase": "active"},
        {"phase": 123},
        {"used_sec": -1},
        {"used_sec": "120"},
        {"used_sec": True},
        {"remaining_sec": -5},
        {"remaining_sec": False},
        {"quota_sec": -1},
        {"quota_sec": 1.5},
        {"flags": "clock_tamper"},
        {"flags": ["BAD_FLAG"]},
        {"flags": ["has-hyphen"]},
        {"flags": ["a.example"]},
        {"flags": [""]},
        {"flags": ["a" * 33]},
        {"flags": ["ok"] * 17},
        {"flags": [123]},
        {"policy_version": -1},
        {"policy_version": True},
        {"policy_version": "42"},
        {"last_policy_error": "BadCode"},
        {"last_policy_error": "a.example"},
        {"last_policy_error": ""},
        {"last_policy_error": 123},
        {"offline_mode": "fail_open"},
        {"offline_mode": 123},
        {"gate_open": 1},
        {"gate_open": "true"},
        {"budgets_left": []},
        {"budgets_left": {"games": -1}},
        {"budgets_left": {"games": True}},
        {"budgets_left": {"games": "100"}},
        {"budgets_left": {"BadCategory": 100}},
        {"budgets_left": {"a.example": 100}},
        {"budgets_left": {f"cat_{i}": 10 for i in range(65)}},
    ],
)
def test_status_rejects_bad_types_and_out_of_range_values(tmp_path: Path, overrides: dict[str, Any]) -> None:
    writer = StatusWriter(tmp_path / "status.json")
    with pytest.raises(ValueError):
        writer.write(_valid_status(**overrides), updated_at=FIXED_NOW)


def test_read_status_raises_status_unavailable_when_missing_or_corrupt(tmp_path: Path) -> None:
    missing = tmp_path / "missing.json"
    with pytest.raises(StatusUnavailable):
        read_status(missing)

    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text("{not-json", encoding="utf-8")
    with pytest.raises(StatusUnavailable):
        read_status(corrupt)

    tampered = tmp_path / "tampered.json"
    tampered.write_text('{"domain": "a.example"}', encoding="utf-8")
    with pytest.raises(StatusUnavailable):
        read_status(tampered)


def test_cli_status_returns_0_and_prints_fields_when_file_exists(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("ogk_agent.service.paths.service_data_dir", lambda: tmp_path)
    status_path = tmp_path / "status.json"
    StatusWriter(status_path).write(_valid_status(), updated_at=FIXED_NOW)

    code = main(["ogk-service", "status"], platform="darwin")
    assert code == 0
    out = capsys.readouterr().out
    assert "ACTIVE" in out
    assert "120" in out
    assert "5280" in out
    assert "clock_tamper" in out


def test_cli_status_returns_1_with_one_line_message_when_file_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("ogk_agent.service.paths.service_data_dir", lambda: tmp_path)
    code = main(["ogk-service", "status"], platform="darwin")
    assert code == 1
    captured = capsys.readouterr()
    msg = (captured.err or captured.out).strip()
    assert msg
    assert "\n" not in msg


@pytest.mark.parametrize(
    "raw",
    [b"\xff", b"{", b'{"used_sec":' + b"9" * 5000 + b"}", b"[" * 4000 + b"]" * 4000],
)
def test_status_normalises_decoder_failures(tmp_path: Path, raw: bytes) -> None:
    path = tmp_path / "status.json"
    path.write_bytes(raw)
    with pytest.raises(StatusUnavailable, match=r"^status_(malformed|invalid_schema)$"):
        read_status(path)


def test_status_bounds_the_file_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "status.json"
    path.write_bytes(b" " * (64 * 1024) + b"{}")

    def reject_unbounded_read(_path: Path) -> bytes:
        pytest.fail("status must bound the read before allocating bytes")

    monkeypatch.setattr(Path, "read_bytes", reject_unbounded_read)
    with pytest.raises(StatusUnavailable, match=r"^status_unreadable$"):
        read_status(path)


@pytest.mark.parametrize(
    "overrides",
    [
        {"updated_at": "private.example"},
        {"updated_at": "2026-01-01T00:00:00"},
        {"updated_at": "0001-01-01T00:00:00+01:00"},
        {"flags": ["clock_tamper\n"]},
        {"last_policy_error": "malformed\n"},
        {"budgets_left": {"_games": 10}},
    ],
)
def test_status_refuses_invalid_disk_fields(tmp_path: Path, overrides: dict[str, object]) -> None:
    path = tmp_path / "status.json"
    snapshot = {"updated_at": FIXED_NOW.isoformat(), **_valid_status(), **overrides}
    path.write_text(json.dumps(snapshot), encoding="utf-8")
    with pytest.raises(StatusUnavailable):
        read_status(path)


def test_status_normalises_aware_timestamps_and_preserves_numbered_categories(tmp_path: Path) -> None:
    path = tmp_path / "status.json"
    offset_time = datetime.fromisoformat("2026-01-01T07:00:00+07:00")
    payload = _valid_status(budgets_left={"games2": 120})
    with pytest.raises(ValueError, match="invalid_updated_at"):
        StatusWriter(path).write(payload, updated_at=offset_time.replace(tzinfo=None))
    StatusWriter(path).write(payload, updated_at=offset_time)
    assert json.loads(path.read_text(encoding="utf-8"))["updated_at"] == "2026-01-01T00:00:00+00:00"
    path.write_text(json.dumps({**payload, "updated_at": "2026-01-01T00:00:00Z"}), encoding="utf-8")
    assert read_status(path) == {**payload, "updated_at": "2026-01-01T00:00:00+00:00"}
