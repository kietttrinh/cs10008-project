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
    AccountAlreadyBoundError,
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


def test_bind_same_pair_again_succeeds(tmp_path: Path) -> None:
    store = ProfileStore(tmp_path / "profiles.json")
    store.bind(SID_AN, CHILD_AN)
    store.bind(SID_AN, CHILD_AN)
    assert store.load() == {SID_AN: CHILD_AN}


def test_bind_refuses_account_already_bound_to_another_child(tmp_path: Path) -> None:
    store = ProfileStore(tmp_path / "profiles.json")
    store.bind(SID_AN, CHILD_AN)

    with pytest.raises(AccountAlreadyBoundError, match="account_already_bound") as exc_info:
        store.bind(SID_AN, CHILD_MINH)

    assert SID_AN not in str(exc_info.value)
    assert store.load() == {SID_AN: CHILD_AN}

    # Even when CHILD_MINH already has its own SID, trying to take SID_AN must fail without dropping CHILD_AN.
    store.bind(SID_MINH, CHILD_MINH)
    with pytest.raises(AccountAlreadyBoundError, match="account_already_bound"):
        store.bind(SID_AN, CHILD_MINH)
    assert store.load() == {SID_AN: CHILD_AN, SID_MINH: CHILD_MINH}


def test_bind_accepts_canonical_zero_sid_segments(tmp_path: Path) -> None:
    store = ProfileStore(tmp_path / "profiles.json")
    store.bind("S-1-0-0", CHILD_AN)
    store.bind("S-1-1-0", CHILD_MINH)
    assert store.load() == {"S-1-0-0": CHILD_AN, "S-1-1-0": CHILD_MINH}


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
        "S-1-05-21-1",
        "S-1-5-021-1",
        "S-1-5-21-00",
        "S-1-5-21-01001",
        "S-1-00-0",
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
        f'{{"{SID_AN}": '.encode(),
        b"\xff\xfe\x00",
        b"[]",
        b"null",
        b"123",
        json.dumps({"not-a-sid": CHILD_AN}).encode(),
        json.dumps({"S-1-05-21-1": CHILD_AN}).encode(),
        json.dumps({"S-1-5-21-01001": CHILD_AN}).encode(),
        json.dumps({SID_AN: "not-a-uuid"}).encode(),
        json.dumps({SID_AN: CHILD_AN.upper()}).encode(),
        json.dumps({SID_AN: 123}).encode(),
        f'{{"{SID_AN}": "{CHILD_AN}", "{SID_AN}": "{CHILD_MINH}"}}'.encode(),
        json.dumps({SID_AN: CHILD_AN, SID_MINH: CHILD_AN}).encode(),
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
            assert exc_info.value.__cause__ is None
            assert exc_info.value.__context__ is None or exc_info.value.__suppress_context__ is True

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


def test_unreadable_profiles_raises_corrupt_from_none(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "profiles.json"
    path.write_text("{}", encoding="utf-8")

    def denied(*_args: object, **_kwargs: object) -> bytes:
        raise PermissionError(13, "Access is denied")

    monkeypatch.setattr("ogk_agent.store.profiles.read_bytes_with_retry", denied)
    store = ProfileStore(path)
    with pytest.raises(ProfileStoreCorrupt, match="profiles_corrupt") as exc_info:
        store.load()
    assert exc_info.value.__cause__ is None
    assert exc_info.value.__suppress_context__ is True


def test_write_removes_abandoned_temp_siblings_of_same_store(tmp_path: Path) -> None:
    """Writing profiles.json removes stale `<name>.<hex>.tmp` copies so unbound SIDs cannot linger."""
    path = tmp_path / "profiles.json"
    stale_from_crash = tmp_path / f"profiles.json.{'f' * 32}.tmp"
    other_store_tmp = tmp_path / f"deprovision.json.{'e' * 32}.tmp"
    unrelated_tmp = tmp_path / "profiles.json.keep.tmp"
    stale_from_crash.write_text(json.dumps({SID_MINH: CHILD_MINH}), encoding="utf-8")
    other_store_tmp.write_text("other", encoding="utf-8")
    unrelated_tmp.write_text("keep", encoding="utf-8")

    store = ProfileStore(path)
    store.bind(SID_AN, CHILD_AN)

    assert not stale_from_crash.exists()
    assert other_store_tmp.exists()
    assert unrelated_tmp.exists()

    # Unbinding also cleans any abandoned temp file before writing.
    stale_before_unbind = tmp_path / f"profiles.json.{'0' * 32}.tmp"
    stale_before_unbind.write_text(json.dumps({SID_AN: CHILD_AN}), encoding="utf-8")
    assert store.unbind(CHILD_AN) is True
    assert not stale_before_unbind.exists()
