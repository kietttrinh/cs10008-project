"""PolicyCache: the signed policy must survive a crash and must never come back half-valid.

Owner: SV-Client · Task: T-010
"""

from __future__ import annotations

import json
import os
import threading
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from threading import Barrier
from unittest.mock import Mock

import pytest
from ogk_agent.store.policy_cache import MAX_CACHE_BYTES, PolicyCache, PolicyCacheCorrupt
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


def test_a_file_bigger_than_8_mib_is_refused_without_parsing_it(tmp_path: Path) -> None:
    path = tmp_path / "policy.json"
    path.write_bytes(b" " * (8 * 1024 * 1024 + 1))
    with pytest.raises(PolicyCacheCorrupt, match="too big"):
        PolicyCache(path).load()


def test_load_bounds_the_read_even_if_the_file_grows(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "policy.json"
    cache = PolicyCache(path)
    envelope = _envelope()
    cache.save(envelope)
    open_file = Path.open
    reader = Mock()

    @contextmanager
    def record_reads(self: Path, mode: str) -> Iterator[Mock]:
        with open_file(self, mode) as handle:
            reader.read.side_effect = handle.read
            yield reader

    monkeypatch.setattr(Path, "open", record_reads)
    assert cache.load() == envelope
    reader.read.assert_called_once_with(MAX_CACHE_BYTES + 1)


def test_oversize_save_leaves_previous_file_intact(tmp_path: Path) -> None:
    path = tmp_path / "policy.json"
    cache = PolicyCache(path)
    cache.save(_envelope(5))
    original = path.read_bytes()
    oversize = _envelope(6)
    oversize.body["padding"] = "x" * (8 * 1024 * 1024)

    with pytest.raises(ValueError):
        cache.save(oversize)

    assert path.read_bytes() == original
    assert sorted(p.name for p in tmp_path.iterdir()) == ["policy.json"]


def test_concurrent_saves_publish_complete_envelopes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "policy.json"
    cache = PolicyCache(path)
    first, second = _envelope(5), _envelope(6)
    both_ready = Barrier(2)
    replace = os.replace

    waited: set[int] = set()

    def replace_together(source: Path, destination: Path) -> None:
        # Meet at the barrier only on each thread's FIRST attempt: a retry after the
        # Windows "access denied" must not wait for a partner that already went through.
        thread = threading.get_ident()
        if thread not in waited:
            waited.add(thread)
            both_ready.wait(timeout=5)
        replace(source, destination)

    monkeypatch.setattr(os, "replace", replace_together)
    with ThreadPoolExecutor(max_workers=2) as workers:
        writes = [workers.submit(cache.save, envelope) for envelope in (first, second)]
        for write in writes:
            write.result(timeout=5)

    assert cache.load() in (first, second)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["policy.json"]


@pytest.mark.parametrize(("version", "expected"), [(-3, 0), (5, 5), (2**31 + 1, 2**31)])
def test_floor_roundtrips_clamped_version(tmp_path: Path, version: int, expected: int) -> None:
    path = tmp_path / "policy.json"
    PolicyCache(path).save_floor(version)
    assert json.loads((tmp_path / "policy.floor").read_bytes()) == {"version": expected}
    assert PolicyCache(path).load_floor() == expected


@pytest.mark.parametrize("raw", [None, b"{", b"[]", b'{"version":true}', b'{"version":"5"}'])
def test_missing_or_corrupt_floor_loads_as_zero(tmp_path: Path, raw: bytes | None) -> None:
    if raw is not None:
        (tmp_path / "policy.floor").write_bytes(raw)
    assert PolicyCache(tmp_path / "policy.json").load_floor() == 0


def test_policy_floor_is_per_child(tmp_path: Path) -> None:
    """Two children in one folder must each keep their own rollback floor."""
    policies = tmp_path / "policies"
    an_id = "11111111-1111-4111-8111-111111111111"
    minh_id = "22222222-2222-4222-8222-222222222222"
    an_cache = PolicyCache(policies / f"{an_id}.json")
    minh_cache = PolicyCache(policies / f"{minh_id}.json")

    an_cache.save_floor(10)
    minh_cache.save_floor(2)

    assert an_cache.load_floor() == 10
    assert minh_cache.load_floor() == 2
    assert json.loads((policies / f"{an_id}.floor").read_bytes()) == {"version": 10}
    assert json.loads((policies / f"{minh_id}.floor").read_bytes()) == {"version": 2}
    assert not (policies / "policy.floor").exists()


def test_replace_retries_a_transient_permission_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Windows answers "access denied" while another writer is replacing the same file: retry, then succeed."""
    cache = PolicyCache(tmp_path / "policy.json")
    real_replace = os.replace
    failures = {"left": 2}

    def flaky_replace(source: Path, destination: Path) -> None:
        if failures["left"]:
            failures["left"] -= 1
            raise PermissionError(13, "Access is denied")
        real_replace(source, destination)

    monkeypatch.setattr(os, "replace", flaky_replace)
    cache.save(_envelope(5))
    assert failures["left"] == 0
    assert cache.load() == _envelope(5)


def test_replace_gives_up_and_cleans_up_on_a_permanent_permission_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cache = PolicyCache(tmp_path / "policy.json")

    def denied(source: Path, destination: Path) -> None:
        raise PermissionError(13, "Access is denied")

    monkeypatch.setattr(os, "replace", denied)
    monkeypatch.setattr("ogk_agent.store.atomic.time.sleep", lambda _s: None)
    with pytest.raises(PermissionError):
        cache.save(_envelope(5))
    assert list(tmp_path.iterdir()) == []


def test_a_floor_that_cannot_be_read_is_never_lowered(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cache = PolicyCache(tmp_path / "policy.json")
    assert cache.load_floor() == 0 and not cache.floor_unreadable  # missing stays 0
    cache.save_floor(9)
    real, busy = Path.open, [True]

    def held(self: Path, *args: object, **kwargs: object) -> object:
        if busy[0] and self == cache.floor_path:
            raise PermissionError("held by a scanner")
        return real(self, *args, **kwargs)  # type: ignore[call-overload]

    monkeypatch.setattr(Path, "open", held)
    assert cache.floor_unreadable and cache.load_floor() > 1_000_000
    with pytest.raises(OSError, match="policy_floor_unreadable"):
        cache.save_floor(2)
    busy[0] = False
    assert cache.load_floor() == 9


def test_the_marker_of_an_unreadable_floor_is_never_stored(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cache = PolicyCache(tmp_path / "policy.json")
    cache.save_floor(9)
    with monkeypatch.context() as held:
        held.setattr(PolicyCache, "read_floor", lambda _self: None)
        marker = cache.load_floor()
    with pytest.raises(OSError, match="policy_floor_unreadable"):
        cache.save_floor(marker)  # asked while the file was held, saved after it was released
    assert cache.load_floor() == 9
