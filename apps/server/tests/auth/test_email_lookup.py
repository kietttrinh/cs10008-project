"""EmailHasher: keyed HMAC lookup of a parent's email (spec T-050 D2).

Owner: SV-Server · Task: T-050
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re

import pytest
from ogk_server.auth.email_lookup import EmailHasher

KEY = b"\x07" * 32


def test_hash_is_hmac_sha256_of_the_normalised_email() -> None:
    expected = hmac.new(KEY, b"lan@ogk.example", hashlib.sha256).hexdigest()
    assert EmailHasher(KEY).hash(" Lan@OGK.example ") == expected


def test_hash_is_64_hex_characters() -> None:
    assert re.fullmatch(r"[0-9a-f]{64}", EmailHasher(KEY).hash("lan@ogk.example"))


def test_spellings_of_one_address_give_one_hash() -> None:
    hasher = EmailHasher(KEY)
    assert hasher.hash("LAN@ogk.example") == hasher.hash("ｌａｎ@ogk.example") == hasher.hash("lan@ogk.example")


def test_hash_depends_on_the_key() -> None:
    """A leaked database without the key file cannot confirm a guessed email."""
    email = "lan@ogk.example"
    assert EmailHasher(KEY).hash(email) != EmailHasher(os.urandom(32)).hash(email)
    assert EmailHasher(KEY).hash(email) != hashlib.sha256(email.encode()).hexdigest()


@pytest.mark.parametrize("length", [0, 16, 31, 33])
def test_refuses_a_key_of_the_wrong_length(length: int) -> None:
    with pytest.raises(ValueError, match="32 bytes"):
        EmailHasher(b"k" * length)


def test_repr_hides_the_key() -> None:
    assert KEY.hex() not in repr(EmailHasher(KEY)) and repr(KEY) not in repr(EmailHasher(KEY))
