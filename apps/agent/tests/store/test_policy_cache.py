"""PolicyCache: the signed policy must survive a crash and must never come back half-valid.

Owner: SV-Client · Task: T-010
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from ogk_agent.store.policy_cache import PolicyCache, PolicyCacheCorrupt
from ogk_core.protocol.messages import SignedEnvelope


def _envelope(version: int = 1) -> SignedEnvelope:
    return SignedEnvelope(body={"version": version, "child_id": "c-1"}, kid="srv-1", sig="c2ln")


def test_load_returns_none_when_nothing_was_ever_saved(tmp_path: Path) -> None:
    assert PolicyCache(tmp_path / "policy.json").load() is None


def test_round_trip_keeps_every_field_of_the_envelope(tmp_path: Path) -> None:
    cache = PolicyCache(tmp_path / "policy.json")
    env = _envelope(7)
    cache.save(env)
    loaded = cache.load()
    assert loaded == env
    assert loaded is not None
    assert (loaded.body, loaded.alg, loaded.kid, loaded.sig) == (env.body, "Ed25519", "srv-1", "c2ln")


def test_missing_parent_folder_is_created(tmp_path: Path) -> None:
    path = tmp_path / "a" / "b" / "policy.json"
    PolicyCache(path).save(_envelope())
    assert path.is_file()


def test_two_saves_keep_the_last_one_and_leave_no_temp_file(tmp_path: Path) -> None:
    path = tmp_path / "policy.json"
    cache = PolicyCache(path)
    cache.save(_envelope(1))
    cache.save(_envelope(2))
    loaded = cache.load()
    assert loaded is not None
    assert loaded.body["version"] == 2
    assert sorted(p.name for p in tmp_path.iterdir()) == ["policy.json"]


def test_a_crash_during_replace_keeps_the_old_file_and_removes_the_temp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "policy.json"
    cache = PolicyCache(path)
    cache.save(_envelope(1))

    def boom(src: object, dst: object) -> None:
        raise OSError("simulated power cut")

    monkeypatch.setattr(os, "replace", boom)
    with pytest.raises(OSError, match="power cut"):
        cache.save(_envelope(2))
    monkeypatch.undo()

    loaded = cache.load()
    assert loaded is not None
    assert loaded.body["version"] == 1  # old file intact
    assert sorted(p.name for p in tmp_path.iterdir()) == ["policy.json"]  # no .tmp left


def test_corrupt_json_is_reported_not_returned(tmp_path: Path) -> None:
    path = tmp_path / "policy.json"
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(PolicyCacheCorrupt):
        PolicyCache(path).load()


def test_binary_garbage_is_reported(tmp_path: Path) -> None:
    path = tmp_path / "policy.json"
    path.write_bytes(b"\xff\xfe\x00\x01")
    with pytest.raises(PolicyCacheCorrupt):
        PolicyCache(path).load()


@pytest.mark.parametrize(
    "text",
    [
        "[]",
        '{"body": {}}',  # kid and sig missing
        '{"body": "x", "kid": "k", "sig": "s"}',  # body is not an object
        '{"body": {}, "kid": "k", "sig": "s", "extra": 1}',  # unknown field (extra=forbid)
        '{"body": {}, "alg": "RS256", "kid": "k", "sig": "s"}',  # wrong algorithm
    ],
)
def test_wrong_shape_is_reported(tmp_path: Path, text: str) -> None:
    path = tmp_path / "policy.json"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(PolicyCacheCorrupt):
        PolicyCache(path).load()


def test_a_file_bigger_than_2_mb_is_refused_without_parsing_it(tmp_path: Path) -> None:
    path = tmp_path / "policy.json"
    path.write_bytes(b" " * (2 * 1024 * 1024 + 1))
    with pytest.raises(PolicyCacheCorrupt, match="too big"):
        PolicyCache(path).load()
