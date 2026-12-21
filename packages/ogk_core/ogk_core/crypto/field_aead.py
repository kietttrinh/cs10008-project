"""AES-256-GCM for one stored field: ``base64(nonce 12 B ‖ ciphertext ‖ tag 16 B)`` (04 §4.1).

The caller passes the AAD (the server uses ``table:column:row_id``), so a token copied to another
row or column fails to open. A fresh random 96-bit nonce is drawn for every seal. The format is
frozen: rows already in a database depend on it (``test_f5_unseal_known_vector``).

Owner: SV-Server · Task: T-051
"""

from __future__ import annotations

import base64
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_LEN = 32
NONCE_LEN = 12
TAG_LEN = 16


class SealError(Exception):
    """A token that does not open: tampered, wrong key or AAD, or malformed. Holds no data."""

    def __init__(self) -> None:
        super().__init__("field_unseal_failed")


def seal(key: bytes, aad: bytes, plaintext: bytes) -> str:
    """Encrypt ``plaintext`` bound to ``aad``; the token is standard base64 with padding."""
    nonce = os.urandom(NONCE_LEN)
    return base64.b64encode(nonce + _aead(key).encrypt(nonce, plaintext, aad)).decode("ascii")


def unseal(key: bytes, aad: bytes, token: str) -> bytes:
    """Decrypt a token made by ``seal`` with the same key and AAD; ``SealError`` otherwise."""
    aead = _aead(key)
    try:
        raw = base64.b64decode(token, validate=True)
    except ValueError:  # binascii.Error, or a non-ASCII str
        raise SealError from None
    if len(raw) < NONCE_LEN + TAG_LEN:
        raise SealError
    try:
        return aead.decrypt(raw[:NONCE_LEN], raw[NONCE_LEN:], aad)
    except InvalidTag:
        raise SealError from None


def _aead(key: bytes) -> AESGCM:
    if len(key) != KEY_LEN:
        raise ValueError(f"an AES-256-GCM key must be exactly {KEY_LEN} bytes")
    return AESGCM(key)
