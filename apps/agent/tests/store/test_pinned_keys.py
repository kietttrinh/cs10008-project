"""Pinned keys: the only place the agent learns which signer to trust (never from a policy).

Owner: SV-Client · Task: T-010
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ogk_agent.store.pinned_keys import PinnedKeysError, dump_public_key, load_pinned_keys


def _pub_b64() -> str:
    return dump_public_key(Ed25519PrivateKey.generate().public_key())


def _write(tmp_path: Path, data: Any) -> Path:
    path = tmp_path / "keys.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_a_good_file_with_two_keys_loads_and_the_keys_verify(tmp_path: Path) -> None:
    sk1, sk2 = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    path = _write(
        tmp_path,
        {
            "keys": [
                {"kid": "srv-2026-10", "public_key": dump_public_key(sk1.public_key())},
                {"kid": "srv-2026-11", "public_key": dump_public_key(sk2.public_key())},
            ]
        },
    )
    keys = load_pinned_keys(path)
    assert set(keys) == {"srv-2026-10", "srv-2026-11"}
    keys["srv-2026-11"].verify(sk2.sign(b"hello"), b"hello")  # raises if it is the wrong key


def test_dump_public_key_is_base64_of_32_raw_bytes() -> None:
    assert len(base64.b64decode(_pub_b64(), validate=True)) == 32


def test_missing_file(tmp_path: Path) -> None:
    with pytest.raises(PinnedKeysError):
        load_pinned_keys(tmp_path / "keys.json")


def test_bad_json(tmp_path: Path) -> None:
    path = tmp_path / "keys.json"
    path.write_text("{oops", encoding="utf-8")
    with pytest.raises(PinnedKeysError):
        load_pinned_keys(path)


@pytest.mark.parametrize("data", [[], {}, {"keys": "x"}, {"keys": []}, {"keys": [1]}, {"keys": [{"kid": "a"}]}])
def test_wrong_shape(tmp_path: Path, data: Any) -> None:
    with pytest.raises(PinnedKeysError):
        load_pinned_keys(_write(tmp_path, data))


def test_unknown_field_in_an_entry_is_refused(tmp_path: Path) -> None:
    entry = {"kid": "a", "public_key": _pub_b64(), "role": "admin"}
    with pytest.raises(PinnedKeysError):
        load_pinned_keys(_write(tmp_path, {"keys": [entry]}))


def test_bad_base64(tmp_path: Path) -> None:
    with pytest.raises(PinnedKeysError):
        load_pinned_keys(_write(tmp_path, {"keys": [{"kid": "a", "public_key": "!!not base64!!"}]}))


@pytest.mark.parametrize("raw", [b"", b"x" * 31, b"x" * 33, b"x" * 64])
def test_wrong_key_length(tmp_path: Path, raw: bytes) -> None:
    entry = {"kid": "a", "public_key": base64.b64encode(raw).decode()}
    with pytest.raises(PinnedKeysError):
        load_pinned_keys(_write(tmp_path, {"keys": [entry]}))


def test_more_than_two_keys(tmp_path: Path) -> None:
    keys = [{"kid": f"k{i}", "public_key": _pub_b64()} for i in range(3)]
    with pytest.raises(PinnedKeysError, match="at most 2"):
        load_pinned_keys(_write(tmp_path, {"keys": keys}))


def test_duplicate_kid(tmp_path: Path) -> None:
    keys = [{"kid": "same", "public_key": _pub_b64()}, {"kid": "same", "public_key": _pub_b64()}]
    with pytest.raises(PinnedKeysError, match="duplicate"):
        load_pinned_keys(_write(tmp_path, {"keys": keys}))


@pytest.mark.parametrize("kid", ["", "a" * 65, "has space", "slash/x", "tab\t", "unié", 5])
def test_bad_kid(tmp_path: Path, kid: Any) -> None:
    with pytest.raises(PinnedKeysError):
        load_pinned_keys(_write(tmp_path, {"keys": [{"kid": kid, "public_key": _pub_b64()}]}))


def test_kid_of_64_chars_with_allowed_punctuation_is_fine(tmp_path: Path) -> None:
    kid = "A" * 60 + "._-9"
    assert list(load_pinned_keys(_write(tmp_path, {"keys": [{"kid": kid, "public_key": _pub_b64()}]}))) == [kid]
