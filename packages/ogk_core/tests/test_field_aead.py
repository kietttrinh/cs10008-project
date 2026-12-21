"""AES-256-GCM seal/unseal of one database field (04 §4.1). Owner: SV-Server · Task: T-051."""

from __future__ import annotations

import base64
import math

import pytest
from ogk_core.crypto.field_aead import KEY_LEN, SealError, seal, unseal

KEY = bytes(range(32))
OTHER_KEY = bytes(range(1, 33))
AAD = b"parent:account_name_enc:00000000-0000-4000-8000-000000000001"

# Sealed once with nonce bytes(range(100, 112)): if the format ever changes, rows already
# stored in a database stop decrypting, and this vector fails first.
KNOWN_TOKEN = "ZGVmZ2hpamtsbW5vBfpk3/xAiQdUAqpnHVNM6HVYJU4="  # pragma: allowlist secret (test vector)


def test_f5_seal_round_trip() -> None:
    token = seal(KEY, AAD, "Mẹ".encode())
    assert unseal(KEY, AAD, token) == "Mẹ".encode()


@pytest.mark.parametrize("size", [0, 1, 2, 3, 20, 254])
def test_f5_seal_length_formula(size: int) -> None:
    token = seal(KEY, AAD, b"x" * size)
    assert len(token) == 4 * math.ceil((28 + size) / 3)
    assert base64.b64decode(token, validate=True)  # standard alphabet with padding


def test_f5_seal_uses_fresh_nonce() -> None:
    first, second = seal(KEY, AAD, b"An"), seal(KEY, AAD, b"An")
    assert first != second
    assert base64.b64decode(first)[:12] != base64.b64decode(second)[:12]


def test_f5_unseal_known_vector() -> None:
    assert unseal(KEY, AAD, KNOWN_TOKEN) == "Mẹ".encode()


def test_f5_unseal_rejects_tamper() -> None:
    raw = base64.b64decode(seal(KEY, AAD, b"lan@example.test"))
    for index in range(len(raw)):  # nonce, ciphertext and tag are all covered
        changed = bytearray(raw)
        changed[index] ^= 0x01
        with pytest.raises(SealError):
            unseal(KEY, AAD, base64.b64encode(bytes(changed)).decode())


def test_f5_unseal_rejects_wrong_aad() -> None:
    token = seal(KEY, AAD, b"An")
    with pytest.raises(SealError):
        unseal(KEY, AAD.replace(b"0001", b"0002"), token)


def test_f5_unseal_rejects_wrong_key() -> None:
    token = seal(KEY, AAD, b"An")
    with pytest.raises(SealError):
        unseal(OTHER_KEY, AAD, token)


@pytest.mark.parametrize(
    "token",
    ["", "not base64!", "QUJD", base64.b64encode(b"x" * 27).decode(), KNOWN_TOKEN[:-4], "Mẹ"],
)
def test_f5_unseal_rejects_malformed(token: str) -> None:
    with pytest.raises(SealError):
        unseal(KEY, AAD, token)


def test_f5_seal_error_holds_no_data() -> None:
    with pytest.raises(SealError) as caught:
        unseal(KEY, AAD, KNOWN_TOKEN[:-8] + "AAAAAAA=")
    assert str(caught.value) == "field_unseal_failed"
    assert caught.value.__cause__ is None and caught.value.__suppress_context__


@pytest.mark.parametrize("bad_key", [b"", b"k" * 16, b"k" * 31, b"k" * 33])
def test_f5_key_must_be_32_bytes(bad_key: bytes) -> None:
    assert KEY_LEN == 32
    with pytest.raises(ValueError, match="32"):
        seal(bad_key, AAD, b"An")
    with pytest.raises(ValueError, match="32"):
        unseal(bad_key, AAD, KNOWN_TOKEN)
