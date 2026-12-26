"""Keep a stable, local installation identity across pairing attempts.

Owner: SV-Client · Task: T-109
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ogk_agent.setup.bundle import BundleError, _write_atomic
from ogk_agent.store.pinned_keys import dump_public_key

INSTALL_SALT_FILENAME = "install_salt"
_SALT_BYTES = 32


@dataclass(frozen=True, slots=True)
class PairingIdentity:
    """Hold the new key pair without exposing either key in a representation."""

    fingerprint_hash: str = field(repr=False)
    public_key: str = field(repr=False)
    private_key: bytes = field(repr=False)


def _load_or_create_salt(data_dir: Path) -> bytes:
    """Persist the salt before enrollment so a fresh code can replace an unfinished device."""
    path = data_dir / INSTALL_SALT_FILENAME
    if path.is_symlink():
        raise BundleError("identity_salt_invalid")
    try:
        with path.open("rb") as stream:
            salt = stream.read(_SALT_BYTES + 1)
    except FileNotFoundError:
        salt = secrets.token_bytes(_SALT_BYTES)
        _write_atomic(path, salt)
    if len(salt) != _SALT_BYTES:
        raise BundleError("identity_salt_invalid")
    return salt


def create_identity(data_dir: Path, machine_guid: str) -> PairingIdentity:
    """Hash the local machine identifier with the saved salt and create a fresh signing key."""
    salt = _load_or_create_salt(data_dir)
    fingerprint = hashlib.sha256(machine_guid.encode("utf-8") + salt).hexdigest()
    private_key = Ed25519PrivateKey.generate()
    return PairingIdentity(fingerprint, dump_public_key(private_key.public_key()), private_key.private_bytes_raw())
