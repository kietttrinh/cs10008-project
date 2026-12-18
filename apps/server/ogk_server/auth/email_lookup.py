"""Keyed lookup hash of a parent's email: ``HMAC-SHA256(k_lookup, normalise_email(email))``.

``parent.email_hash`` is how login finds an account without decrypting every ``email_enc``. A
plain SHA-256 would let anyone holding a leaked database confirm a guessed email offline; with a
key kept outside the database (``OGK_LOOKUP_KEY_FILE``, spec T-050 D2) they cannot.

Owner: SV-Server · Task: T-050
"""

from __future__ import annotations

import hashlib
import hmac

from ogk_server.application.emails import normalise_email
from ogk_server.settings import LOOKUP_KEY_LEN


class EmailHasher:
    """Pure crypto, no database. 64 hex characters, which fits the ``email_hash_len`` CHECK."""

    def __init__(self, key: bytes) -> None:
        if len(key) != LOOKUP_KEY_LEN:
            raise ValueError(f"the lookup key must be {LOOKUP_KEY_LEN} bytes")
        self._key = key

    def __repr__(self) -> str:
        return "EmailHasher(<key hidden>)"

    def hash(self, email: str) -> str:
        """The ``email_hash`` of any spelling of ``email`` (normalised here, so callers cannot forget)."""
        return hmac.new(self._key, normalise_email(email).encode(), hashlib.sha256).hexdigest()
