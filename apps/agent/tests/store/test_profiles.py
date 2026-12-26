"""Tests for local Windows SID-to-child profile storage.

Owner: SV-Client · Task: T-084
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from uuid import UUID

import pytest
import structlog
from ogk_agent.store.profiles import (
    MAX_PROFILES_BYTES,
    ProfileLimitError,
    ProfileStore,
    ProfileStoreCorrupt,
)
from ogk_core.protocol.messages import MAX_PROFILES_PER_DEVICE

SID_AN = "S-1-5-21-3623811015-3361044348-30300820-1001"
SID_MINH = "S-1-5-21-3623811015-3361044348-30300820-1002"
SID_LAN = "S-1-5-21-3623811015-3361044348-30300820-1003"
SID_FOURTH = "S-1-5-21-3623811015-3361044348-30300820-1004"

CHILD_AN = "aaaaaaaa-1111-4111-8111-111111111111"
CHILD_MINH = "bbbbbbbb-2222-4222-8222-222222222222"
CHILD_LAN = "cccccccc-3333-4333-8333-333333333333"
CHILD_FOURTH = "dddddddd-4444-4444-8444-444444444444"


def test_missing_file_behaves_as_empty_map(tmp_path: Path) -> None:
    store = ProfileStore(tmp_path / "profiles.json")
    assert store.load() == {}
    assert store.child_of(SID_AN) is None
    assert store.children() == frozenset()


def test_bind_lookup_children_and_unbind_round_trip(tmp_path: Path) -> None:
    path = tmp_path / "profiles.json"
    store = ProfileStore(path)

    store.bind(SID_AN, UUID(CHILD_AN))
    store.bind(SID_MINH, CHILD_MINH)

    assert store.load() == {SID_AN: CHILD_AN, SID_MINH: CHILD_MINH}
    assert store.child_of(SID_AN) == CHILD_AN
    assert store.child_of(SID_MINH) == CHILD_MINH
    assert store.child_of(SID_LAN) is None
    assert store.children() == frozenset({CHILD_AN, CHILD_MINH})
    assert sorted(p.name for p in tmp_path.iterdir()) == ["profiles.json"]

    assert store.unbind(CHILD_AN) is True
    assert store.unbind(CHILD_AN) is False
    assert store.load() == {SID_MINH: CHILD_MINH}
    assert store.child_of(SID_AN) is None
    assert store.children() == frozenset({CHILD_MINH})


def test_rebinding_same_child_to_new_sid_replaces_old_sid(tmp_path: Path) -> None:
    store = ProfileStore(tmp_path / "profiles.json")
    store.bind(SID_AN, CHILD_AN)
    store.bind(SID_MINH, CHILD_AN)

    assert store.load() == {SID_MINH: CHILD_AN}
    assert store.child_of(SID_AN) is None
    assert store.child_of(SID_MINH) == CHILD_AN


def test_bind_enforces_max_profiles_per_device(tmp_path: Path) -> None:
    assert MAX_PROFILES_PER_DEVICE == 3
    store = ProfileStore(tmp_path / "profiles.json")
    store.bind(SID_AN, CHILD_AN)
    store.bind(SID_MINH, CHILD_MINH)
    store.bind(SID_LAN, CHILD_LAN)

    with pytest.raises(ProfileLimitError, match="profile_limit") as exc_info:
        store.bind(SID_FOURTH, CHILD_FOURTH)

    assert SID_FOURTH not in str(exc_info.value)
    assert store.children() == frozenset({CHILD_AN, CHILD_MINH, CHILD_LAN})


@pytest.mark.parametrize(
    "bad_sid",
    [
        "",
        "S-1-",
        "S-1-5",
        "S-1-5-",
        "S-1--5-1001",
        "S-2-5-21-1001",
        "S-1-5-21-abc",
        f"{SID_AN}\n",
        f" {SID_AN}",
        "S-1-5-٢١-1001",  # Unicode digits must not match
        "S-1-5-" + "1" * 200,
    ],
)
def test_bind_rejects_invalid_sid_without_leaking_it(tmp_path: Path, bad_sid: str) -> None:
    store = ProfileStore(tmp_path / "profiles.json")
    with pytest.raises(ValueError, match="invalid_sid") as exc_info:
        store.bind(bad_sid, CHILD_AN)
    if bad_sid:
        assert bad_sid not in str(exc_info.value)


@pytest.mark.parametrize("bad_child", ["not-a-uuid", CHILD_AN.upper(), "../evil", ""])
def test_bind_and_unbind_reject_invalid_child_id(tmp_path: Path, bad_child: str) -> None:
    store = ProfileStore(tmp_path / "profiles.json")
    with pytest.raises(ValueError, match="invalid_child_id"):
        store.bind(SID_AN, bad_child)
    with pytest.raises(ValueError, match="invalid_child_id"):
        store.unbind(bad_child)


@pytest.mark.parametrize(
    "raw",
    [
        b"{not json",
        b"\xff\xfe\x00",
        b"[]",
        b"null",
        b"123",
        json.dumps({"not-a-sid": CHILD_AN}).encode(),
        json.dumps({SID_AN: "not-a-uuid"}).encode(),
        json.dumps({SID_AN: CHILD_AN.upper()}).encode(),
        json.dumps({SID_AN: 123}).encode(),
        f'{{"{SID_AN}": "{CHILD_AN}", "{SID_AN}": "{CHILD_MINH}"}}'.encode(),
        json.dumps(
            {
                SID_AN: CHILD_AN,
                SID_MINH: CHILD_MINH,
                SID_LAN: CHILD_LAN,
                SID_FOURTH: CHILD_FOURTH,
            }
        ).encode(),
        b" " * (MAX_PROFILES_BYTES + 1),
    ],
)
def test_damaged_file_is_reported_as_corrupt_not_empty(tmp_path: Path, raw: bytes) -> None:
    path = tmp_path / "profiles.json"
    path.write_bytes(raw)
    store = ProfileStore(path)

    with structlog.testing.capture_logs() as logs:
        for call in (
            store.load,
            lambda: store.child_of(SID_AN),
            store.children,
            lambda: store.bind(SID_AN, CHILD_AN),
            lambda: store.unbind(CHILD_AN),
        ):
            with pytest.raises(ProfileStoreCorrupt, match="profiles_corrupt") as exc_info:
                call()
            assert SID_AN not in str(exc_info.value)
            assert SID_MINH not in str(exc_info.value)

    assert logs
    for entry in logs:
        rendered = str(entry)
        assert SID_AN not in rendered
        assert SID_MINH not in rendered
        assert entry["event"] == "profiles_corrupt"


def test_repr_never_exposes_sids(tmp_path: Path) -> None:
    store = ProfileStore(tmp_path / "profiles.json")
    store.bind(SID_AN, CHILD_AN)
    assert SID_AN not in repr(store)


def test_crash_during_replace_keeps_previous_file_and_removes_temp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "profiles.json"
    store = ProfileStore(path)
    store.bind(SID_AN, CHILD_AN)

    def boom(src: object, dst: object) -> None:
        raise OSError("simulated power cut")

    monkeypatch.setattr(os, "replace", boom)
    with pytest.raises(OSError, match="power cut"):
        store.bind(SID_MINH, CHILD_MINH)
    monkeypatch.undo()

    assert store.load() == {SID_AN: CHILD_AN}
    assert sorted(p.name for p in tmp_path.iterdir()) == ["profiles.json"]
