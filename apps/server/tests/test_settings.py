"""Server settings from OGK_* variables and loading of the server keys (token, policy, lookup).

Owner: SV-Server · Task: T-011, T-050
"""

from __future__ import annotations

import os
import sys
from ipaddress import IPv4Address, IPv6Address
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from ogk_server.settings import (
    KeyFileError,
    Settings,
    canonical_origin,
    load_raw_key,
    load_server_keys,
    load_signing_key,
)
from pydantic import ValidationError

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes; Windows uses ACLs")


def _write_key(path: Path, raw: bytes | None = None, mode: int = 0o600) -> Path:
    path.write_bytes(raw if raw is not None else Ed25519PrivateKey.generate().private_bytes_raw())
    path.chmod(mode)
    return path


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    """A complete, valid OGK_* environment with two distinct key files."""
    values = {
        "OGK_TOKEN_KEY_FILE": str(_write_key(tmp_path / "token.key")),
        "OGK_TOKEN_KID": "tok-2026-11",
        "OGK_POLICY_KEY_FILE": str(_write_key(tmp_path / "policy.key")),
        "OGK_POLICY_KID": "srv-2026-11",
        "OGK_LOOKUP_KEY_FILE": str(_write_key(tmp_path / "lookup.key", os.urandom(32))),
        "OGK_DATA_KEY_FILE": str(_write_key(tmp_path / "data.key", os.urandom(32))),
        "OGK_PUBLIC_ORIGIN": "https://ogk.example",
    }
    for name, value in values.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("OGK_DATABASE_URL", raising=False)
    for name in ("OGK_TRUSTED_PROXIES", "OGK_LOG_LEVEL", "OGK_MAX_BODY_BYTES"):
        monkeypatch.delenv(name, raising=False)
    return values


# --- Settings --------------------------------------------------------------------------------


def test_settings_read_ogk_environment_with_safe_defaults(env: dict[str, str]) -> None:
    settings = Settings()
    assert settings.token_key_file == Path(env["OGK_TOKEN_KEY_FILE"])
    assert settings.policy_kid == "srv-2026-11"
    assert settings.database_url == "sqlite+aiosqlite:///./ogk.db"
    assert settings.trusted_proxies == frozenset({IPv4Address("127.0.0.1")})  # Caddy on the same host
    assert settings.lookup_key_file == Path(env["OGK_LOOKUP_KEY_FILE"])
    assert settings.data_key_file == Path(env["OGK_DATA_KEY_FILE"])
    assert settings.public_origin == "https://ogk.example"
    assert (settings.log_level, settings.max_body_bytes) == ("INFO", 262_144)  # never DEBUG by default


@pytest.mark.parametrize(
    "missing",
    [
        "OGK_TOKEN_KEY_FILE",
        "OGK_TOKEN_KID",
        "OGK_POLICY_KEY_FILE",
        "OGK_POLICY_KID",
        "OGK_LOOKUP_KEY_FILE",
        "OGK_DATA_KEY_FILE",  # AES-256-GCM of the *_enc columns (T-051): test_f5_data_key_required
        "OGK_PUBLIC_ORIGIN",  # login checks Origin against it (spec T-050 §3)
    ],
)
def test_settings_require_every_key_and_the_public_origin(
    env: dict[str, str], monkeypatch: pytest.MonkeyPatch, missing: str
) -> None:
    """No built-in key: a server must never start with a default (and thus public) secret."""
    monkeypatch.delenv(missing)
    with pytest.raises(ValidationError, match="missing"):
        Settings()


def test_settings_parse_trusted_proxies_as_ip_addresses(env: dict[str, str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OGK_TRUSTED_PROXIES", '["10.0.0.2", "::1"]')
    assert Settings().trusted_proxies == frozenset({IPv4Address("10.0.0.2"), IPv6Address("::1")})


@pytest.mark.parametrize(
    ("name", "bad"),
    [
        ("OGK_TRUSTED_PROXIES", '["caddy.local"]'),  # a host name is not an address: no DNS lookups here
        ("OGK_TOKEN_KID", "tok 2026"),
        ("OGK_POLICY_KID", "k" * 33),  # policy.kid is String(32)
        ("OGK_LOG_LEVEL", "TRACE"),
        ("OGK_LOG_LEVEL", "ERROR"),  # would hide the WARNINGs the security tests rely on
        ("OGK_MAX_BODY_BYTES", "0"),
        ("OGK_MAX_BODY_BYTES", "999999999"),
    ],
)
def test_settings_reject_malformed_values(
    env: dict[str, str], monkeypatch: pytest.MonkeyPatch, name: str, bad: str
) -> None:
    monkeypatch.setenv(name, bad)
    with pytest.raises(ValidationError):
        Settings()


def test_settings_ignore_ogk_variables_of_other_tasks(env: dict[str, str], monkeypatch: pytest.MonkeyPatch) -> None:
    """e.g. OGK_DATA_KEY (T-051) set on the host must not stop this server from starting."""
    monkeypatch.setenv("OGK_DATA_KEY", "x")
    assert Settings().token_kid == "tok-2026-11"


def test_settings_are_immutable(env: dict[str, str]) -> None:
    settings = Settings()
    with pytest.raises(ValidationError):
        settings.token_kid = "other"  # type: ignore[misc]


@pytest.mark.parametrize(
    "origin",
    [
        "https://ogk.example",
        "https://dash.ogk.example:8443",
        "http://127.0.0.1:8000",  # local development without TLS
        "http://localhost:8000",
        "http://[::1]:8000",
    ],
)
def test_settings_accept_a_canonical_public_origin(
    env: dict[str, str], monkeypatch: pytest.MonkeyPatch, origin: str
) -> None:
    monkeypatch.setenv("OGK_PUBLIC_ORIGIN", origin)
    assert Settings().public_origin == origin


@pytest.mark.parametrize(
    "origin",
    [
        "http://ogk.example",  # a real host without TLS: cookies and passwords in clear text
        "https://ogk.example/",  # a browser's Origin never has a path, not even "/"
        "https://ogk.example/dashboard",
        "https://OGK.example",  # browsers send the host in lower case
        "https://ogk.example:443",  # browsers drop the default port
        "https://ogk.example?x=1",
        "https://ogk.example#top",
        "https://user@ogk.example",
        "ogk.example",
        "ftp://ogk.example",
        "https://ogk.example:99999",
        "",
    ],
)
def test_settings_refuse_a_public_origin_a_browser_would_never_send(
    env: dict[str, str], monkeypatch: pytest.MonkeyPatch, origin: str
) -> None:
    monkeypatch.setenv("OGK_PUBLIC_ORIGIN", origin)
    with pytest.raises(ValidationError, match="OGK_PUBLIC_ORIGIN"):
        Settings()


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("https://Ogk.Example", "https://ogk.example"),
        ("https://ogk.example:443", "https://ogk.example"),
        ("http://[::1]:80", "http://[::1]"),
        ("https://ogk.example/", None),
        ("null", None),  # what a sandboxed page sends
        ("https://ogk.example:x", None),
    ],
)
def test_canonical_origin(value: str, expected: str | None) -> None:
    assert canonical_origin(value) == expected


# --- load_signing_key ------------------------------------------------------------------------


def test_load_signing_key_reads_a_raw_32_byte_key(tmp_path: Path) -> None:
    sk = Ed25519PrivateKey.generate()
    loaded = load_signing_key(_write_key(tmp_path / "k", sk.private_bytes_raw()))
    assert loaded.public_key().public_bytes_raw() == sk.public_key().public_bytes_raw()


@posix_only
def test_load_signing_key_accepts_an_owner_read_only_file(tmp_path: Path) -> None:
    load_signing_key(_write_key(tmp_path / "k", mode=0o400))


@posix_only
@pytest.mark.parametrize("mode", [0o640, 0o604, 0o644, 0o660])
def test_load_signing_key_refuses_a_file_others_can_read(tmp_path: Path, mode: int) -> None:
    with pytest.raises(KeyFileError, match="owner only"):
        load_signing_key(_write_key(tmp_path / "k", mode=mode))


@pytest.mark.parametrize("length", [0, 31, 33])
def test_load_signing_key_refuses_a_wrong_length(tmp_path: Path, length: int) -> None:
    with pytest.raises(KeyFileError, match="32 raw bytes"):
        load_signing_key(_write_key(tmp_path / "k", b"k" * length))


def test_load_signing_key_refuses_a_pem_file(tmp_path: Path) -> None:
    """Only the raw format is accepted, so there is exactly one way to provision a key."""
    pem = Ed25519PrivateKey.generate().private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    with pytest.raises(KeyFileError, match="32 raw bytes"):
        load_signing_key(_write_key(tmp_path / "k", pem))


def test_load_signing_key_reports_a_missing_file(tmp_path: Path) -> None:
    with pytest.raises(KeyFileError, match="not found"):
        load_signing_key(tmp_path / "nope.key")


def test_load_signing_key_refuses_a_directory(tmp_path: Path) -> None:
    with pytest.raises(KeyFileError, match="regular file"):
        load_signing_key(tmp_path)


@posix_only
@pytest.mark.skipif(sys.platform != "win32" and os.geteuid() == 0, reason="root can read a 000 file")
def test_load_signing_key_reports_an_unreadable_file(tmp_path: Path) -> None:
    """A clear startup error instead of a raw PermissionError (also what Windows raises for a folder)."""
    with pytest.raises(KeyFileError, match="cannot be read"):
        load_signing_key(_write_key(tmp_path / "k", mode=0o000))


def test_key_errors_never_reveal_key_bytes(tmp_path: Path) -> None:
    raw = b"\x01" * 33
    with pytest.raises(KeyFileError) as caught:
        load_signing_key(_write_key(tmp_path / "k", raw))
    assert raw.hex() not in str(caught.value) and repr(raw) not in str(caught.value)


# --- load_raw_key (lookup key) ---------------------------------------------------------------


def test_load_raw_key_reads_exactly_the_requested_length(tmp_path: Path) -> None:
    raw = os.urandom(32)
    assert load_raw_key(_write_key(tmp_path / "k", raw), 32) == raw


@posix_only
def test_settings_refuse_unsafe_lookup_key(env: dict[str, str]) -> None:
    """Spec T-050 §5: the lookup key is a secret like the signing keys; the server must not start."""
    Path(env["OGK_LOOKUP_KEY_FILE"]).chmod(0o644)
    with pytest.raises(KeyFileError, match="owner only"):
        load_server_keys(Settings())


@pytest.mark.parametrize("length", [16, 31, 64])
def test_lookup_key_must_be_32_raw_bytes(env: dict[str, str], length: int) -> None:
    _write_key(Path(env["OGK_LOOKUP_KEY_FILE"]), b"k" * length)
    with pytest.raises(KeyFileError, match="32 raw bytes"):
        load_server_keys(Settings())


def test_missing_lookup_key_stops_the_server(env: dict[str, str]) -> None:
    Path(env["OGK_LOOKUP_KEY_FILE"]).unlink()
    with pytest.raises(KeyFileError, match="not found"):
        load_server_keys(Settings())


# --- data key (T-051) ------------------------------------------------------------------------


def test_f5_data_key_required(env: dict[str, str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OGK_DATA_KEY_FILE")
    with pytest.raises(ValidationError, match="data_key_file"):
        Settings()


@posix_only
def test_f5_data_key_file_must_be_owner_only(env: dict[str, str]) -> None:
    Path(env["OGK_DATA_KEY_FILE"]).chmod(0o640)
    with pytest.raises(KeyFileError, match="owner only"):
        load_server_keys(Settings())


@pytest.mark.parametrize("length", [0, 16, 31, 33, 64])
def test_f5_data_key_must_be_32_raw_bytes(env: dict[str, str], length: int) -> None:
    _write_key(Path(env["OGK_DATA_KEY_FILE"]), b"d" * length)
    with pytest.raises(KeyFileError, match="32 raw bytes"):
        load_server_keys(Settings())


def test_f5_data_key_file_rules(env: dict[str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    Path(env["OGK_DATA_KEY_FILE"]).unlink()
    with pytest.raises(KeyFileError, match="not found") as caught:
        load_server_keys(Settings())
    assert env["OGK_DATA_KEY_FILE"] in str(caught.value)
    monkeypatch.setenv("OGK_DATA_KEY_FILE", str(tmp_path))  # a folder
    with pytest.raises(KeyFileError, match="not a regular file"):
        load_server_keys(Settings())


def test_f5_data_key_differs_from_lookup_key(
    env: dict[str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One leaked key must not open both the email lookup and the encrypted columns."""
    copy = _write_key(tmp_path / "copy.key", Path(env["OGK_LOOKUP_KEY_FILE"]).read_bytes())
    monkeypatch.setenv("OGK_DATA_KEY_FILE", str(copy))
    with pytest.raises(KeyFileError, match="the data key and the lookup key must be two different keys"):
        load_server_keys(Settings())


@pytest.mark.parametrize("signing", ["OGK_TOKEN_KEY_FILE", "OGK_POLICY_KEY_FILE"])
def test_f5_data_key_must_differ_from_signing_keys(
    env: dict[str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, signing: str
) -> None:
    """An Ed25519 seed is also 32 raw bytes: the same file must never be both a signing and the data key."""
    copy = _write_key(tmp_path / "copy.key", Path(env[signing]).read_bytes())
    monkeypatch.setenv("OGK_DATA_KEY_FILE", str(copy))
    with pytest.raises(KeyFileError, match="the data key must differ from the signing keys"):
        load_server_keys(Settings())


def test_f5_load_server_keys_returns_the_data_key(env: dict[str, str]) -> None:
    keys = load_server_keys(Settings())
    assert keys.data == Path(env["OGK_DATA_KEY_FILE"]).read_bytes()
    assert repr(keys.data) not in repr(keys) and "data=" not in repr(keys)


# --- load_server_keys ------------------------------------------------------------------------


def test_load_server_keys_returns_both_keys_with_their_kids(env: dict[str, str]) -> None:
    keys = load_server_keys(Settings())
    assert (keys.token.kid, keys.policy.kid) == ("tok-2026-11", "srv-2026-11")
    assert keys.lookup == Path(env["OGK_LOOKUP_KEY_FILE"]).read_bytes()
    assert keys.token.private.public_key().public_bytes_raw() != keys.policy.private.public_key().public_bytes_raw()


def test_server_keys_never_show_private_keys_in_repr(env: dict[str, str]) -> None:
    keys = load_server_keys(Settings())
    assert "Ed25519PrivateKey" not in repr(keys)
    assert repr(keys.lookup) not in repr(keys) and "lookup" not in repr(keys)


def test_f4_5_token_and_policy_keys_must_be_different(env: dict[str, str], monkeypatch: pytest.MonkeyPatch) -> None:
    """A leaked JWT key must not let anyone sign policies or commands (spec T-011 §5)."""
    monkeypatch.setenv("OGK_POLICY_KEY_FILE", env["OGK_TOKEN_KEY_FILE"])
    with pytest.raises(KeyFileError, match="two different keys"):
        load_server_keys(Settings())


def test_f4_5_same_key_bytes_in_two_files_is_still_one_key(
    env: dict[str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    copy = _write_key(tmp_path / "copy.key", Path(env["OGK_TOKEN_KEY_FILE"]).read_bytes())
    monkeypatch.setenv("OGK_POLICY_KEY_FILE", str(copy))
    with pytest.raises(KeyFileError, match="two different keys"):
        load_server_keys(Settings())


def test_f4_5_token_and_policy_kids_must_be_different(env: dict[str, str], monkeypatch: pytest.MonkeyPatch) -> None:
    """Agents pick the verification key by kid: one kid for two keys would be ambiguous."""
    monkeypatch.setenv("OGK_POLICY_KID", env["OGK_TOKEN_KID"])
    with pytest.raises(KeyFileError, match="kid"):
        load_server_keys(Settings())


@pytest.mark.parametrize(
    "url",
    [
        "sqlite+aiosqlite:///:memory:",
        "sqlite+aiosqlite://",  # no path = in memory too
        "sqlite+aiosqlite:///",
        "sqlite+aiosqlite:///file:ogk?mode=memory&cache=shared&uri=true",
        "sqlite:///:memory:",
    ],
)
def test_settings_refuse_an_in_memory_database(env: dict[str, str], monkeypatch: pytest.MonkeyPatch, url: str) -> None:
    """Each pooled connection would get its own empty database: writes vanish, WAL is off (review PR #50)."""
    monkeypatch.setenv("OGK_DATABASE_URL", url)
    with pytest.raises(ValidationError, match="in-memory"):
        Settings()


@pytest.mark.parametrize(
    "url", ["sqlite+aiosqlite:///./ogk.db", "sqlite+aiosqlite:////var/lib/ogk/ogk.db", "postgresql+asyncpg://db/ogk"]
)
def test_settings_accept_a_file_or_server_database(
    env: dict[str, str], monkeypatch: pytest.MonkeyPatch, url: str
) -> None:
    monkeypatch.setenv("OGK_DATABASE_URL", url)
    assert Settings().database_url == url
