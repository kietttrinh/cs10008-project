"""Server configuration from ``OGK_*`` environment variables, and loading of the server's keys.

Two separate signing keys (spec T-011 §5): the *token* key signs device access JWTs and never
leaves the server; the *policy* key signs policies and commands, and agents pin its public key
(ADR-0002). A leak of one must not compromise the other. A third key, the *lookup* key, is the
HMAC key of ``parent.email_hash`` (spec T-050 D2): without it a leaked database cannot be used to
confirm an email. A fourth key, the *data* key, encrypts the ``*_enc`` columns with AES-256-GCM
(spec T-051); it must differ from the lookup key, so one leaked file never opens both. A key file
holds 32 raw bytes, is readable by its owner only (``chmod 600``) and is never committed (04 §5.1).

Owner: SV-Server · Task: T-011, T-046, T-050, T-051, T-094
"""

from __future__ import annotations

import hmac
import os
import stat
from dataclasses import dataclass, field
from ipaddress import IPv4Address
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ogk_core.protocol.messages import KID_PATTERN
from pydantic import Field, IPvAnyAddress, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import make_url

ED25519_RAW_KEY_LEN = 32
LOOKUP_KEY_LEN = 32  # HMAC-SHA256 key of the email lookup hash (spec T-050 D2)
DATA_KEY_LEN = 32  # AES-256-GCM key of the *_enc columns (spec T-051)
DEFAULT_MAX_BODY_BYTES = 262_144  # the Caddy ``request_body max_size`` of 05 §3
_LOCAL_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})  # plain http allowed: local development only
_DEFAULT_PORTS = {"http": 80, "https": 443}


class KeyFileError(ValueError):
    """A key file is missing, readable by others, or not a raw Ed25519 key. Never carries key bytes."""


DATA_DIR = Path(__file__).resolve().parents[3] / "data"  # the repo's data/ folder


class Settings(BaseSettings):
    """Server settings, read once at startup from ``OGK_*`` variables (02 §9). Immutable.

    The key files and kids have no default: a server must never run with a built-in secret.
    ``OGK_DATABASE_URL`` is the same variable Alembic reads (``migrations/env.py``).
    """

    model_config = SettingsConfigDict(env_prefix="OGK_", extra="forbid", frozen=True)

    database_url: str = "sqlite+aiosqlite:///./ogk.db"
    token_key_file: Path
    token_kid: str = Field(pattern=KID_PATTERN)
    policy_key_file: Path
    policy_kid: str = Field(pattern=KID_PATTERN)
    # Peers whose X-Forwarded-For is trusted (04 §5.2): Caddy on the same host. JSON list in env.
    trusted_proxies: frozenset[IPvAnyAddress] = frozenset({IPv4Address("127.0.0.1")})
    # Seconds between policy renewal rounds (F4.7, spec T-020 §8); 0 turns the job off.
    policy_renewal_sec: int = Field(default=3600, ge=0, le=86_400)
    # Seconds between daily-rollup rounds (F3.2, spec T-041); 0 turns the worker off.
    rollup_sec: int = Field(default=300, ge=0, le=3_600)
    # Seconds between child-request expiry rounds (NT3, spec T-048 D3); 0 turns the worker off.
    request_sweep_sec: int = Field(default=60, ge=0, le=3_600)
    # Seconds between idle-device rounds (F4.1, spec T-094 D4); 0 turns the worker off.
    idle_sweep_sec: int = Field(default=3600, ge=0, le=86_400)
    # Seconds between retention rounds (F3.4, spec T-046); 0 turns the worker off.
    retention_sec: int = Field(default=3600, ge=0, le=86_400)
    lookup_key_file: Path
    data_key_file: Path  # AES-256-GCM of the *_enc columns (spec T-051 D4)
    # The dashboard's origin, e.g. ``https://ogk.example``: the CSRF ``Origin`` check (T-050) and the
    # links in mails (T-085) use it, never the request's Host header (02 §9).
    public_origin: str
    # The built-in catalog and the NT6 allowlist (T-032): read once at startup, a bad file stops the server.
    categories_file: Path = DATA_DIR / "categories.csv"
    nt6_file: Path = DATA_DIR / "nt6_allowlist.json"
    log_level: Literal["DEBUG", "INFO", "WARNING"] = "INFO"
    max_body_bytes: int = Field(default=DEFAULT_MAX_BODY_BYTES, ge=1024, le=16 * 1024 * 1024)

    @field_validator("database_url")
    @classmethod
    def _file_or_server_database(cls, value: str) -> str:
        """An in-memory SQLite gives each pooled connection its own empty database: writes vanish."""
        url = make_url(value)
        if url.get_backend_name() == "sqlite" and _sqlite_in_memory(url.database, url.query.get("mode")):
            raise ValueError("an in-memory SQLite database is refused: set OGK_DATABASE_URL to a file")
        return value

    @field_validator("public_origin")
    @classmethod
    def _canonical_origin(cls, value: str) -> str:
        """Exactly what a browser sends in ``Origin``, so the CSRF check is a plain string compare."""
        if canonical_origin(value) != value:
            raise ValueError("OGK_PUBLIC_ORIGIN must be a canonical origin such as https://ogk.example")
        host = urlsplit(value).hostname
        if not value.startswith("https://") and host not in _LOCAL_HOSTS:
            raise ValueError("OGK_PUBLIC_ORIGIN must use https (plain http only for 127.0.0.1, ::1, localhost)")
        return value


def canonical_origin(value: str) -> str | None:
    """``scheme://host[:port]`` as a browser serializes it (lower case, no default port); None if not an origin.

    Anything else (a path, even ``/``, a query, a fragment, user info) means it is not an origin.
    """
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        return None
    host = parts.hostname
    if parts.scheme not in _DEFAULT_PORTS or not host or parts.username is not None or parts.password is not None:
        return None
    if parts.path or parts.query or parts.fragment or value.endswith(("?", "#")):
        return None
    netloc = f"[{host}]" if ":" in host else host
    if port is not None and port != _DEFAULT_PORTS[parts.scheme]:
        netloc = f"{netloc}:{port}"
    return f"{parts.scheme}://{netloc}"


def _sqlite_in_memory(database: str | None, mode: object) -> bool:
    """``…:///:memory:``, no path at all, or a ``file:…?mode=memory`` URI."""
    return not database or database == ":memory:" or mode == "memory" or "mode=memory" in database


@dataclass(frozen=True)
class SigningKey:
    """A private key and the id (``kid``) that tells verifiers which public key to use."""

    kid: str
    private: Ed25519PrivateKey = field(repr=False)


@dataclass(frozen=True)
class ServerKeys:
    """The server keys, loaded once by the composition root (``main.py``)."""

    token: SigningKey
    policy: SigningKey
    lookup: bytes = field(repr=False)  # HMAC key of parent.email_hash
    data: bytes = field(repr=False)  # AES-256-GCM key of the *_enc columns


def load_signing_key(path: Path) -> Ed25519PrivateKey:
    """Read a raw 32-byte Ed25519 private key file (see ``load_raw_key``)."""
    return Ed25519PrivateKey.from_private_bytes(load_raw_key(path, ED25519_RAW_KEY_LEN))


def load_raw_key(path: Path, length: int) -> bytes:
    """Read a key file of exactly ``length`` raw bytes; on POSIX refuse a file others can read.

    ``fstat`` on the open file (not ``stat`` on the path) so the checked file is the one read.
    Windows has no POSIX modes; protect the file with an ACL there (SYSTEM/Administrators only).
    """
    try:
        with path.open("rb") as file:
            info = os.fstat(file.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise KeyFileError(f"key file is not a regular file: {path}")
            if os.name == "posix" and info.st_mode & 0o077:
                raise KeyFileError(f"key file must be readable by its owner only (chmod 600): {path}")
            raw = file.read(length + 1)  # one extra byte reveals a too-long file
    except FileNotFoundError:
        raise KeyFileError(f"key file not found: {path}") from None
    except IsADirectoryError:
        raise KeyFileError(f"key file is not a regular file: {path}") from None
    except PermissionError:
        if path.is_dir():  # Windows raises PermissionError, not IsADirectoryError, for a folder
            raise KeyFileError(f"key file is not a regular file: {path}") from None
        raise KeyFileError(f"key file cannot be read by the server user: {path}") from None
    if len(raw) != length:
        raise KeyFileError(f"key file must hold exactly {length} raw bytes: {path}")
    return raw


def load_server_keys(settings: Settings) -> ServerKeys:
    """Load the four keys; refuse two signing keys that share a kid or a key, or a data key equal to another."""
    if settings.token_kid == settings.policy_kid:
        raise KeyFileError("token_kid and policy_kid must differ")
    token = SigningKey(settings.token_kid, load_signing_key(settings.token_key_file))
    policy = SigningKey(settings.policy_kid, load_signing_key(settings.policy_key_file))
    if _public_bytes(token.private) == _public_bytes(policy.private):
        raise KeyFileError("the token key and the policy key must be two different keys")
    lookup = load_raw_key(settings.lookup_key_file, LOOKUP_KEY_LEN)
    data = load_raw_key(settings.data_key_file, DATA_KEY_LEN)
    if hmac.compare_digest(data, lookup):
        raise KeyFileError("the data key and the lookup key must be two different keys")
    if any(hmac.compare_digest(data, key.private.private_bytes_raw()) for key in (token, policy)):
        raise KeyFileError("the data key must differ from the signing keys")
    return ServerKeys(token=token, policy=policy, lookup=lookup, data=data)


def _public_bytes(key: Ed25519PrivateKey) -> bytes:
    """Compare keys by their public half: no secret bytes are compared or kept around."""
    return key.public_key().public_bytes_raw()
