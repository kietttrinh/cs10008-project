"""``FieldCipher`` adapters for the ``*_enc`` columns (04 §4.1).

``PlainFieldCipher`` stores the text as it is: an **open risk** until T-051 replaces it with the
AES-256-GCM adapter and migrates the rows written meanwhile (spec T-050 §8 R3). Every ``*_enc``
write of T-050 goes through the port, so T-051 changes one adapter, not the callers.

Owner: SV-Server · Task: T-050 (identity), T-051 (AES-256-GCM)
"""

from __future__ import annotations


class PlainFieldCipher:
    """Identity cipher (no encryption yet). Implements ``application.ports.FieldCipher``."""

    def encrypt(self, plaintext: str) -> str:
        return plaintext

    def decrypt(self, stored: str) -> str:
        return stored
