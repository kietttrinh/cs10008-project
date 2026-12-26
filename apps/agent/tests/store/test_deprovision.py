"""Tests for the atomic deprovision tombstone (`deprovision.json`).

Owner: SV-Client · Task: T-084
"""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from uuid import UUID

import pytest
from ogk_agent.store.deprovision import (
    MAX_DEPROVISION_BYTES,
    DeprovisionRecord,
    DeprovisionStore,
    DeprovisionStoreCorrupt,
)

AN_ID = "aaaaaaaa-1111-4111-8111-111111111111"
MINH_ID = "bbbbbbbb-2222-4222-8222-222222222222"
T0 = datetime(2026, 12, 20, 10, 0, tzinfo=UTC)
T1 = datetime(2026, 12, 20, 10, 5, tzinfo=UTC)


def test_missing_tombstone_is_empty(tmp_path: Path) -> None:
    store = DeprovisionStore(tmp_path / "deprovision.json")
    assert store.load() is None
    assert store.list() == ()
    store.clear()  # no-op when already absent
    store.clear(AN_ID)


def test_add_list_and_clear_round_trip_and_scope_upgrade(tmp_path: Path) -> None:
    path = tmp_path / "deprovision.json"
    store = DeprovisionStore(path)

    first = store.add(UUID(AN_ID), scope="profile", started_at=T0)
    assert first == DeprovisionRecord(child_ids=(AN_ID,), scope="profile", started_at=T0)
    assert store.list() == (AN_ID,)
    assert json.loads(path.read_text(encoding="utf-8")) == {
        "child_ids": [AN_ID],
        "scope": "profile",
        "started_at": T0.isoformat(),
    }

    # Adding the same child again is idempotent; adding a second child with device scope upgrades scope
    # while preserving the original started_at timestamp.
    store.add(AN_ID, scope="profile", started_at=T1)
    second = store.add(MINH_ID, scope="device", started_at=T1)
    assert second == DeprovisionRecord(child_ids=(AN_ID, MINH_ID), scope="device", started_at=T0)
    assert store.list() == (AN_ID, MINH_ID)

    # A later profile-scoped add never downgrades a device-scoped tombstone.
    after_dup = store.add(AN_ID, scope="profile", started_at=T1)
    assert after_dup.scope == "device"

    # Removing one child keeps the other; removing the last child deletes the file.
    store.clear(AN_ID)
    assert store.list() == (MINH_ID,)
    assert path.exists()

    store.clear(MINH_ID)
    assert store.load() is None
    assert store.list() == ()
    assert not path.exists()


def test_clear_without_child_removes_whole_tombstone(tmp_path: Path) -> None:
    path = tmp_path / "deprovision.json"
    store = DeprovisionStore(path)
    store.add(AN_ID, scope="profile", started_at=T0)
    store.add(MINH_ID, scope="profile", started_at=T0)

    store.clear()
    assert not path.exists()
    assert store.load() is None


def test_tombstone_survives_crash_during_replace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "deprovision.json"
    store = DeprovisionStore(path)
    store.add(AN_ID, scope="profile", started_at=T0)

    def boom(src: object, dst: object) -> None:
        raise OSError("simulated power cut")

    monkeypatch.setattr(os, "replace", boom)
    with pytest.raises(OSError, match="power cut"):
        store.add(MINH_ID, scope="device", started_at=T1)
    monkeypatch.undo()

    # A fresh reader after restart still sees the intact tombstone and no temp files.
    restarted = DeprovisionStore(path)
    assert restarted.load() == DeprovisionRecord(child_ids=(AN_ID,), scope="profile", started_at=T0)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["deprovision.json"]


def test_add_validates_inputs(tmp_path: Path) -> None:
    store = DeprovisionStore(tmp_path / "deprovision.json")
    with pytest.raises(ValueError, match="invalid_child_id"):
        store.add("../evil", scope="profile", started_at=T0)
    with pytest.raises(ValueError, match="invalid_scope"):
        store.add(AN_ID, scope="family", started_at=T0)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="invalid_started_at"):
        store.add(AN_ID, scope="profile", started_at=datetime(2026, 12, 20, 10, 0))
    with pytest.raises(ValueError, match="invalid_started_at"):
        store.add(AN_ID, scope="profile", started_at=datetime(2026, 12, 20, 10, 0, tzinfo=timezone(timedelta(hours=7))))


@pytest.mark.parametrize(
    "raw",
    [
        b"{bad json",
        b"\xff\xfe",
        b"[]",
        json.dumps({"child_ids": [], "scope": "profile", "started_at": T0.isoformat()}).encode(),
        json.dumps({"child_ids": [AN_ID, AN_ID], "scope": "profile", "started_at": T0.isoformat()}).encode(),
        json.dumps({"child_ids": [AN_ID.upper()], "scope": "profile", "started_at": T0.isoformat()}).encode(),
        json.dumps({"child_ids": ["../bad"], "scope": "profile", "started_at": T0.isoformat()}).encode(),
        json.dumps({"child_ids": [AN_ID], "scope": "other", "started_at": T0.isoformat()}).encode(),
        json.dumps({"child_ids": [AN_ID], "scope": "profile", "started_at": "2026-12-20T10:00:00"}).encode(),
        json.dumps({"child_ids": [AN_ID], "scope": "profile", "started_at": "2026-12-20T10:00:00+07:00"}).encode(),
        json.dumps({"child_ids": [AN_ID], "scope": "profile", "started_at": 12345}).encode(),
        json.dumps({"child_ids": [AN_ID], "scope": "profile", "started_at": T0.isoformat(), "extra": 1}).encode(),
        (
            f'{{"child_ids": ["{AN_ID}"], "child_ids": ["{MINH_ID}"],'
            f' "scope": "profile", "started_at": "{T0.isoformat()}"}}'
        ).encode(),
        b" " * (MAX_DEPROVISION_BYTES + 1),
    ],
)
def test_damaged_tombstone_raises_corrupt(tmp_path: Path, raw: bytes) -> None:
    path = tmp_path / "deprovision.json"
    path.write_bytes(raw)
    store = DeprovisionStore(path)
    with pytest.raises(DeprovisionStoreCorrupt, match="deprovision_corrupt") as exc_info:
        store.load()
    assert exc_info.value.__cause__ is None
    assert exc_info.value.__context__ is None or exc_info.value.__suppress_context__ is True
    with pytest.raises(DeprovisionStoreCorrupt, match="deprovision_corrupt") as list_exc:
        store.list()
    assert list_exc.value.__cause__ is None
    assert list_exc.value.__context__ is None or list_exc.value.__suppress_context__ is True


def test_unreadable_tombstone_raises_corrupt_from_none(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "deprovision.json"
    path.write_text("{}", encoding="utf-8")

    def denied(*_args: object, **_kwargs: object) -> bytes:
        raise PermissionError(13, "Access is denied")

    monkeypatch.setattr("ogk_agent.store.deprovision.read_bytes_with_retry", denied)
    store = DeprovisionStore(path)
    with pytest.raises(DeprovisionStoreCorrupt, match="deprovision_corrupt") as exc_info:
        store.load()
    assert exc_info.value.__cause__ is None
    assert exc_info.value.__suppress_context__ is True


def test_write_removes_abandoned_temp_siblings_of_same_store(tmp_path: Path) -> None:
    """Writing deprovision.json cleans abandoned `<name>.<hex>.tmp` siblings without touching other stores."""
    path = tmp_path / "deprovision.json"
    stale = tmp_path / f"deprovision.json.{'a' * 32}.tmp"
    other_store_tmp = tmp_path / f"profiles.json.{'b' * 32}.tmp"
    unrelated_tmp = tmp_path / "deprovision.json.notes.tmp"
    stale.write_text("stale", encoding="utf-8")
    other_store_tmp.write_text("other", encoding="utf-8")
    unrelated_tmp.write_text("notes", encoding="utf-8")

    store = DeprovisionStore(path)
    store.add(AN_ID, scope="profile", started_at=T0)

    assert not stale.exists()
    assert other_store_tmp.exists()
    assert unrelated_tmp.exists()
