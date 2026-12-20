"""``FieldCipher`` adapters for the ``*_enc`` columns (04 §4.1).

``AesGcmFieldCipher`` stores ``base64(nonce 12 B ‖ ciphertext ‖ tag 16 B)`` with AAD
``table:column:row_id``, so a value copied to another row or column does not decrypt. The key is
``OGK_DATA_KEY_FILE`` (``settings.load_server_keys``). ``PlainFieldCipher`` (identity, spec T-050
§8 R3) stays only until the callers move to the column-aware port.

Owner: SV-Server · Task: T-050 (identity), T-051 (AES-256-GCM)
"""

from __future__ import annotations

import uuid

from ogk_core.crypto.field_aead import KEY_LEN, SealError, seal, unseal

from ogk_server.application.ports import EncryptedColumn, FieldDecryptError


class AesGcmFieldCipher:
    """AES-256-GCM per value. Implements ``application.ports.FieldCipher``."""

    __slots__ = ("_key",)

    def __init__(self, key: bytes) -> None:
        if len(key) != KEY_LEN:
            raise ValueError(f"the data key must be exactly {KEY_LEN} bytes")
        self._key = key

    def __repr__(self) -> str:
        return "AesGcmFieldCipher(<key hidden>)"

    def encrypt(self, column: EncryptedColumn, row_id: uuid.UUID, plaintext: str) -> str:
        return seal(self._key, _aad(column, row_id), plaintext.encode("utf-8"))

    def decrypt(self, column: EncryptedColumn, row_id: uuid.UUID, stored: str) -> str:
        try:
            return unseal(self._key, _aad(column, row_id), stored).decode("utf-8")
        except (SealError, UnicodeDecodeError):
            raise FieldDecryptError(column) from None


def _aad(column: EncryptedColumn, row_id: uuid.UUID) -> bytes:
    """``table:column:row_id``; ``str(UUID)`` is always lowercase with hyphens."""
    return f"{column.value}:{row_id}".encode("ascii")


class PlainFieldCipher:
    """Identity cipher (no encryption yet). Implements ``application.ports.FieldCipher``."""

    def encrypt(self, plaintext: str) -> str:
        return plaintext

    def decrypt(self, stored: str) -> str:
        return stored
