"""Recovery codes and the shape of what a parent types in the second step (spec T-099 §3.1, §3.2).

A recovery code is 80 random bits written as 16 Crockford base32 characters, ``XXXX-XXXX-XXXX-XXXX``.
Only its SHA-256 is stored; 80 bits cannot be searched, so no slow hash is needed. One input field
takes both kinds of code: 6 digits is a TOTP code, 16 base32 characters a recovery code.

Owner: SV-Server · Task: T-099
"""

from __future__ import annotations

import hashlib
import re
import secrets

from ogk_core.protocol.messages import CROCKFORD_ALPHABET

RECOVERY_CODES = 10
_LENGTH = 16
_LOOK_ALIKES = str.maketrans({"O": "0", "I": "1", "L": "1"})
_SEPARATORS = re.compile(r"[\s-]+")
_TOTP = re.compile(r"[0-9]{6}")


def new_recovery_codes() -> list[str]:
    """Ten new codes as the parent sees them, once."""
    return [_group("".join(secrets.choice(CROCKFORD_ALPHABET) for _ in range(_LENGTH))) for _ in range(RECOVERY_CODES)]


def _group(code: str) -> str:
    return "-".join(code[i : i + 4] for i in range(0, _LENGTH, 4))


def normalise_code(typed: str) -> str | None:
    """The canonical TOTP or recovery code, whatever the case, spaces and hyphens; None for anything else."""
    text = _SEPARATORS.sub("", typed)
    if is_totp(text):
        return text
    text = text.upper().translate(_LOOK_ALIKES)
    return text if len(text) == _LENGTH and all(ch in CROCKFORD_ALPHABET for ch in text) else None


def is_totp(code: str) -> bool:
    return _TOTP.fullmatch(code) is not None


def recovery_code_hash(code: str) -> str:
    """SHA-256 of the canonical 16 characters: what ``recovery_code.code_hash`` holds."""
    return hashlib.sha256((normalise_code(code) or "").encode()).hexdigest()
