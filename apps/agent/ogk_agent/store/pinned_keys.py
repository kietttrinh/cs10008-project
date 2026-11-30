"""The pinned server public keys: the only trust anchor of the agent.

The keys come from one local file (`keys.json` in the OGK data folder) written at install
time. They are NEVER read from a policy: otherwise an attacker could ship a policy that
carries its own signer. Two slots allow a key rotation (old + new key valid together).

File format:
    {"keys": [{"kid": "srv-2026-10", "public_key": "<base64 of the raw 32-byte key>"}]}

Owner: SV-Client · Task: T-010
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

MAX_KEYS = 2
ED25519_KEY_BYTES = 32
_KID_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")
_MAX_FILE_BYTES = 16 * 1024


class PinnedKeysError(Exception):
    """keys.json is missing or invalid. The agent must not guess: no keys means no policy is trusted.

    Owner: SV-Client · Task: T-010
    """


def dump_public_key(public_key: Ed25519PublicKey) -> str:
    """Base64 of the raw 32 bytes, the text form stored in keys.json.

    Owner: SV-Client · Task: T-010
    """
    return base64.b64encode(public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)).decode("ascii")


def load_pinned_keys(path: Path) -> dict[str, Ed25519PublicKey]:
    """Read keys.json and return {kid: public key}. Any problem raises PinnedKeysError.

    Owner: SV-Client · Task: T-010
    """
    entries = _read_entries(path)
    keys: dict[str, Ed25519PublicKey] = {}
    for entry in entries:
        kid, public_key = _parse_entry(entry)
        if kid in keys:
            raise PinnedKeysError("duplicate kid")
        keys[kid] = public_key
    return keys


def _read_entries(path: Path) -> list[Any]:
    """Load the file and check the outer shape: {"keys": [1 or 2 items]}, nothing else."""
    try:
        if path.stat().st_size > _MAX_FILE_BYTES:
            raise PinnedKeysError("keys file too big")
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise PinnedKeysError("keys file missing or unreadable") from exc
    except ValueError as exc:  # JSONDecodeError and UnicodeDecodeError
        raise PinnedKeysError("keys file is not valid JSON") from exc
    if not isinstance(data, dict) or set(data) != {"keys"} or not isinstance(data["keys"], list):
        raise PinnedKeysError('keys file must be {"keys": [...]}')
    entries: list[Any] = data["keys"]
    if not 1 <= len(entries) <= MAX_KEYS:
        raise PinnedKeysError(f"need 1 to {MAX_KEYS} keys (at most {MAX_KEYS} for rotation)")
    return entries


def _parse_entry(entry: Any) -> tuple[str, Ed25519PublicKey]:
    """Check one entry strictly (names, kid pattern, base64, 32 bytes) so a typo can never become a weaker setup."""
    if not isinstance(entry, dict) or set(entry) != {"kid", "public_key"}:
        raise PinnedKeysError("each key needs exactly kid and public_key")
    kid, encoded = entry["kid"], entry["public_key"]
    if not isinstance(kid, str) or not _KID_RE.fullmatch(kid):
        raise PinnedKeysError("bad kid: 1-64 characters of A-Z a-z 0-9 . _ -")
    if not isinstance(encoded, str):
        raise PinnedKeysError("public_key must be a base64 string")
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise PinnedKeysError("public_key is not valid base64") from exc
    if len(raw) != ED25519_KEY_BYTES:
        raise PinnedKeysError("public_key must be 32 raw bytes")
    try:
        return kid, Ed25519PublicKey.from_public_bytes(raw)
    except ValueError as exc:
        raise PinnedKeysError("public_key is not a valid Ed25519 key") from exc
