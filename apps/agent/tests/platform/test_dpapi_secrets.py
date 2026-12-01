"""DPAPI local secret store and folder ACL check (F5).

Tests run on every OS using a tiny fake DPAPI surface; the single real Windows
roundtrip at the bottom is marked `windows` and skipped elsewhere.

Owner: SV-Client · Task: T-053
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

import pytest
from ogk_agent.platform.windows.secrets import (
    APPLICATION_ENTROPY,
    CRYPTPROTECT_LOCAL_MACHINE,
    CRYPTPROTECT_UI_FORBIDDEN,
    DPAPI_PROTECT_FLAGS,
    DPAPI_UNPROTECT_FLAGS,
    FOLDER_OPEN_CODE,
    MAX_BLOB_BYTES,
    MAX_SECRET_BYTES,
    SID_ADMINISTRATORS,
    SID_AUTHENTICATED_USERS,
    SID_EVERYONE,
    SID_SYSTEM,
    SID_USERS,
    AclEntry,
    DpapiSecretStore,
    SecretStoreError,
    check_secrets_folder_acl,
)

_FILE_READ_DATA = 0x00000001
_FILE_WRITE_DATA = 0x00000002
_FILE_ALL_ACCESS = 0x001F01FF
_SYNCHRONIZE = 0x00100000


class _FakeDpapiApi:
    """Deterministic fake for the two Windows DPAPI calls, for non-Windows tests.

    XORs the plaintext with a SHA-256 stream derived from `entropy` and appends a
    16-byte tag so any byte change or wrong entropy fails decryption.
    """

    def __init__(self, *, fail_protect: Exception | None = None, fail_unprotect: Exception | None = None) -> None:
        self.fail_protect = fail_protect
        self.fail_unprotect = fail_unprotect
        self.protect_calls: list[tuple[bytes, int]] = []
        self.unprotect_calls: list[tuple[bytes, int]] = []

    def protect(self, data: bytes, entropy: bytes, flags: int) -> bytes:
        self.protect_calls.append((entropy, flags))
        if self.fail_protect is not None:
            raise self.fail_protect
        masked = _xor_stream(data, entropy)
        tag = hashlib.sha256(entropy + masked).digest()[:16]
        return b"FAKE" + tag + masked

    def unprotect(self, blob: bytes, entropy: bytes, flags: int) -> bytes:
        self.unprotect_calls.append((entropy, flags))
        if self.fail_unprotect is not None:
            raise self.fail_unprotect
        if len(blob) < 20 or not blob.startswith(b"FAKE"):
            raise RuntimeError("corrupt_blob")
        tag, masked = blob[4:20], blob[20:]
        expected = hashlib.sha256(entropy + masked).digest()[:16]
        if tag != expected:
            raise RuntimeError("bad_tag")
        return _xor_stream(masked, entropy)


def _xor_stream(data: bytes, entropy: bytes) -> bytes:
    """Mask `data` with a repeating SHA-256 keystream so clear text never appears in the blob."""
    out = bytearray(len(data))
    offset = 0
    counter = 0
    while offset < len(data):
        block = hashlib.sha256(entropy + counter.to_bytes(4, "big")).digest()
        chunk = data[offset : offset + len(block)]
        for i, byte in enumerate(chunk):
            out[offset + i] = byte ^ block[i]
        offset += len(chunk)
        counter += 1
    return bytes(out)


# ---------------------------------------------------------------- DpapiSecretStore


def test_f5_dpapi_store_roundtrip_with_fake_api(tmp_path: Path) -> None:
    api = _FakeDpapiApi()
    store = DpapiSecretStore(tmp_path, api=api)

    assert store.load("refresh_token") is None
    store.save("refresh_token", b"token-value-1")
    assert store.load("refresh_token") == b"token-value-1"

    store.save("refresh_token", b"token-value-2")
    assert store.load("refresh_token") == b"token-value-2"

    # Machine scope and UI-forbidden flag must be passed on protect; UI-forbidden on unprotect.
    assert api.protect_calls == [
        (APPLICATION_ENTROPY, DPAPI_PROTECT_FLAGS),
        (APPLICATION_ENTROPY, DPAPI_PROTECT_FLAGS),
    ]
    assert DPAPI_PROTECT_FLAGS == (CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN)
    assert api.unprotect_calls == [
        (APPLICATION_ENTROPY, DPAPI_UNPROTECT_FLAGS),
        (APPLICATION_ENTROPY, DPAPI_UNPROTECT_FLAGS),
    ]

    store.delete("refresh_token")
    store.delete("refresh_token")  # idempotent when already missing
    assert store.load("refresh_token") is None


def test_f5_refresh_token_never_plain_on_disk(tmp_path: Path) -> None:
    store = DpapiSecretStore(tmp_path, api=_FakeDpapiApi())
    plain = b"refresh-token-must-never-be-plain-987654"

    store.save("refresh_token", plain)

    raw_on_disk = (tmp_path / "refresh_token.bin").read_bytes()
    assert plain not in raw_on_disk
    assert b"refresh-token" not in raw_on_disk
    assert store.load("refresh_token") == plain


@pytest.mark.parametrize("name", ["", "Refresh", "a b", "..", "a/b", "a\\b", "x" * 33])
def test_f5_dpapi_store_refuses_bad_names(tmp_path: Path, name: str) -> None:
    store = DpapiSecretStore(tmp_path, api=_FakeDpapiApi())
    with pytest.raises(ValueError, match="secret_name"):
        store.save(name, b"value")
    with pytest.raises(ValueError, match="secret_name"):
        store.load(name)
    with pytest.raises(ValueError, match="secret_name"):
        store.delete(name)


def test_f5_damaged_file_raises_code_never_partial_value(tmp_path: Path) -> None:
    store = DpapiSecretStore(tmp_path, api=_FakeDpapiApi())
    store.save("device_key", b"super-secret-device-key")

    secret_file = tmp_path / "device_key.bin"
    corrupted = bytearray(secret_file.read_bytes())
    corrupted[-1] ^= 0xFF
    secret_file.write_bytes(bytes(corrupted))

    with pytest.raises(SecretStoreError) as exc_info:
        store.load("device_key")
    assert exc_info.value.code == "secret_decrypt_failed"

    secret_file.write_bytes(b"")
    with pytest.raises(SecretStoreError) as empty_exc:
        store.load("device_key")
    assert empty_exc.value.code == "secret_decrypt_failed"


def test_f5_secret_size_limit_64kb(tmp_path: Path) -> None:
    store = DpapiSecretStore(tmp_path, api=_FakeDpapiApi())
    exact_limit = b"a" * MAX_SECRET_BYTES

    store.save("max_secret", exact_limit)
    assert store.load("max_secret") == exact_limit

    with pytest.raises(SecretStoreError) as too_big:
        store.save("max_secret", b"a" * (MAX_SECRET_BYTES + 1))
    assert too_big.value.code == "secret_too_large"
    # Existing secret must stay intact when a too-large save is refused.
    assert store.load("max_secret") == exact_limit

    (tmp_path / "oversized.bin").write_bytes(b"x" * (MAX_BLOB_BYTES + 1))
    with pytest.raises(SecretStoreError) as read_big:
        store.load("oversized")
    assert read_big.value.code == "secret_too_large"


def test_f5_atomic_replace_keeps_previous_secret_on_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = DpapiSecretStore(tmp_path, api=_FakeDpapiApi())
    store.save("refresh_token", b"previous-good-token")

    def _fail_replace(_src: Path, _dst: Path) -> None:
        raise PermissionError("locked")

    monkeypatch.setattr("ogk_agent.platform.windows.secrets.replace_with_retry", _fail_replace)

    with pytest.raises(SecretStoreError) as exc_info:
        store.save("refresh_token", b"replacement-token")
    assert exc_info.value.code == "secret_write_failed"
    assert store.load("refresh_token") == b"previous-good-token"
    assert list(tmp_path.glob("*.tmp")) == []


def test_f5_secret_never_in_error_text(tmp_path: Path) -> None:
    folder = tmp_path / "private_folder_marker_xyz"
    secret = b"never-leak-this-secret-42"
    leaking_api = _FakeDpapiApi(
        fail_protect=RuntimeError(f"encrypt failed for {secret!r} at {folder}"),
        fail_unprotect=RuntimeError(f"decrypt failed for {secret!r} at {folder}"),
    )
    store = DpapiSecretStore(folder, api=leaking_api)

    assert "private_folder_marker_xyz" not in repr(store)

    with pytest.raises(SecretStoreError) as enc_exc:
        store.save("refresh_token", secret)
    assert enc_exc.value.code == "secret_encrypt_failed"
    for text in (str(enc_exc.value), repr(enc_exc.value)):
        assert "never-leak-this-secret-42" not in text
        assert "private_folder_marker_xyz" not in text

    folder.mkdir(parents=True, exist_ok=True)
    (folder / "refresh_token.bin").write_bytes(b"some-encrypted-bytes")
    with pytest.raises(SecretStoreError) as dec_exc:
        store.load("refresh_token")
    assert dec_exc.value.code == "secret_decrypt_failed"
    for text in (str(dec_exc.value), repr(dec_exc.value)):
        assert "never-leak-this-secret-42" not in text
        assert "private_folder_marker_xyz" not in text


# ---------------------------------------------------------------- folder ACL check


def test_f5_acl_returns_none_when_only_system_and_admins_have_access(tmp_path: Path) -> None:
    entries = [
        AclEntry(sid=SID_SYSTEM, allowed=True, mask=_FILE_ALL_ACCESS),
        AclEntry(sid=SID_ADMINISTRATORS, allowed=True, mask=_FILE_ALL_ACCESS),
    ]
    assert check_secrets_folder_acl(tmp_path, acl_reader=lambda _p: entries) is None


@pytest.mark.parametrize("sid", [SID_USERS, SID_AUTHENTICATED_USERS, SID_EVERYONE])
@pytest.mark.parametrize("mask", [_FILE_READ_DATA, _FILE_WRITE_DATA, _FILE_ALL_ACCESS])
def test_f5_acl_reports_open_for_users_authenticated_users_or_everyone(tmp_path: Path, sid: str, mask: int) -> None:
    entries = [
        AclEntry(sid=SID_SYSTEM, allowed=True, mask=_FILE_ALL_ACCESS),
        AclEntry(sid=SID_ADMINISTRATORS, allowed=True, mask=_FILE_ALL_ACCESS),
        AclEntry(sid=sid, allowed=True, mask=mask),
    ]
    assert check_secrets_folder_acl(tmp_path, acl_reader=lambda _p: entries) == FOLDER_OPEN_CODE


def test_f5_acl_reports_open_for_null_dacl(tmp_path: Path) -> None:
    # A NULL DACL in Windows grants Everyone full access.
    assert check_secrets_folder_acl(tmp_path, acl_reader=lambda _p: None) == FOLDER_OPEN_CODE


def test_f5_acl_ignores_denied_or_non_rw_entries(tmp_path: Path) -> None:
    denied_then_allowed = [
        AclEntry(sid=SID_USERS, allowed=False, mask=_FILE_READ_DATA | _FILE_WRITE_DATA),
        AclEntry(sid=SID_USERS, allowed=True, mask=_FILE_READ_DATA | _FILE_WRITE_DATA),
        AclEntry(sid=SID_SYSTEM, allowed=True, mask=_FILE_ALL_ACCESS),
    ]
    assert check_secrets_folder_acl(tmp_path, acl_reader=lambda _p: denied_then_allowed) is None

    sync_only = [
        AclEntry(sid=SID_USERS, allowed=True, mask=_SYNCHRONIZE),
        AclEntry(sid=SID_SYSTEM, allowed=True, mask=_FILE_ALL_ACCESS),
    ]
    assert check_secrets_folder_acl(tmp_path, acl_reader=lambda _p: sync_only) is None


def test_f5_acl_reports_open_when_reader_fails(tmp_path: Path) -> None:
    def _broken_reader(_path: Path) -> list[AclEntry]:
        raise OSError("cannot read acl")

    assert check_secrets_folder_acl(tmp_path, acl_reader=_broken_reader) == FOLDER_OPEN_CODE


# ---------------------------------------------------------------- Windows only


@pytest.mark.windows
@pytest.mark.skipif(sys.platform != "win32", reason="needs pywin32 (Windows only)")
def test_f5_windows_dpapi_real_roundtrip(tmp_path: Path) -> None:
    store = DpapiSecretStore(tmp_path)
    plain = b"windows-dpapi-roundtrip-secret"

    store.save("refresh_token", plain)
    raw = (tmp_path / "refresh_token.bin").read_bytes()
    assert plain not in raw
    assert store.load("refresh_token") == plain

    store.delete("refresh_token")
    assert store.load("refresh_token") is None
