"""SecretStore backed by Windows DPAPI (machine scope) and a folder ACL check.

DPAPI encrypts each secret into `<folder>/<name>.bin` using a key tied to this
Windows machine plus a fixed application entropy. Because machine scope allows
any local process that can read the file to decrypt it, the real access barrier
is the folder's Windows access list (SYSTEM and Administrators only). The agent
checks that ACL at startup with `check_secrets_folder_acl`.

Both `win32crypt` and `win32security` are imported lazily inside the real
helpers so this module can be imported and tested on macOS and Linux with fakes.

Owner: SV-Client · Task: T-053
"""

from __future__ import annotations

import contextlib
import os
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Protocol
from uuid import uuid4

import structlog

from ogk_agent.platform.ports import check_secret_name
from ogk_agent.store.atomic import replace_with_retry

__all__ = [
    "APPLICATION_ENTROPY",
    "CRYPTPROTECT_LOCAL_MACHINE",
    "CRYPTPROTECT_UI_FORBIDDEN",
    "DPAPI_PROTECT_FLAGS",
    "DPAPI_UNPROTECT_FLAGS",
    "FOLDER_OPEN_CODE",
    "MAX_BLOB_BYTES",
    "MAX_SECRET_BYTES",
    "SID_ADMINISTRATORS",
    "SID_AUTHENTICATED_USERS",
    "SID_EVERYONE",
    "SID_SYSTEM",
    "SID_USERS",
    "AclEntry",
    "AclReader",
    "DpapiApi",
    "DpapiSecretStore",
    "SecretErrorCode",
    "SecretStoreError",
    "check_secrets_folder_acl",
]

log = structlog.get_logger()

# Win32 DPAPI flags from dpapi.h.
CRYPTPROTECT_UI_FORBIDDEN = 0x01
CRYPTPROTECT_LOCAL_MACHINE = 0x04
DPAPI_PROTECT_FLAGS = CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN
# CryptUnprotectData reads the scope from the blob itself; only UI_FORBIDDEN applies.
DPAPI_UNPROTECT_FLAGS = CRYPTPROTECT_UI_FORBIDDEN

# Fixed application entropy so blobs from other programs cannot be decrypted here.
APPLICATION_ENTROPY = b"ogk-agent-secret-v1"

# Plaintext limit (64 KB) and a small margin for the DPAPI header and MAC on disk.
MAX_SECRET_BYTES = 64 * 1024
MAX_BLOB_BYTES = MAX_SECRET_BYTES + 4 * 1024

FOLDER_OPEN_CODE = "secrets_folder_open"

# Well-known Windows SIDs (locale-independent, unlike account display names).
SID_EVERYONE = "S-1-1-0"
SID_AUTHENTICATED_USERS = "S-1-5-11"
SID_SYSTEM = "S-1-5-18"
SID_ADMINISTRATORS = "S-1-5-32-544"
SID_USERS = "S-1-5-32-545"

_TRUSTED_SIDS = frozenset({SID_SYSTEM, SID_ADMINISTRATORS})

# Windows file/folder access mask bits (winnt.h) that grant read or write ability.
_READ_ACCESS_MASK = 0x00000001 | 0x00000008 | 0x00000080 | 0x80000000
_WRITE_ACCESS_MASK = (
    0x00000002
    | 0x00000004
    | 0x00000010
    | 0x00000040
    | 0x00000100
    | 0x00010000
    | 0x00040000
    | 0x00080000
    | 0x40000000
    | 0x10000000
)
_READ_OR_WRITE_MASK = _READ_ACCESS_MASK | _WRITE_ACCESS_MASK

SecretErrorCode = Literal[
    "secret_too_large",
    "secret_encrypt_failed",
    "secret_decrypt_failed",
    "secret_read_failed",
    "secret_write_failed",
    "secret_delete_failed",
]


class SecretStoreError(Exception):
    """Raised when a secret cannot be read, written, deleted or decrypted.

    Carries only a fixed code so neither a secret value nor a file path can
    leak into exception text or logs.

    Owner: SV-Client · Task: T-053
    """

    def __init__(self, code: SecretErrorCode) -> None:
        self.code = code
        super().__init__(code)

    def __repr__(self) -> str:
        return f"SecretStoreError({self.code!r})"


class DpapiApi(Protocol):
    """Tiny surface around the two Windows DPAPI calls so tests can inject a fake.

    Owner: SV-Client · Task: T-053
    """

    def protect(self, data: bytes, entropy: bytes, flags: int) -> bytes:
        """Encrypt `data` using DPAPI."""

    def unprotect(self, blob: bytes, entropy: bytes, flags: int) -> bytes:
        """Decrypt `blob` using DPAPI."""


class _Win32DpapiApi:
    """Real DPAPI adapter backed by `pywin32` (`win32crypt`).

    Owner: SV-Client · Task: T-053
    """

    def protect(self, data: bytes, entropy: bytes, flags: int) -> bytes:
        import win32crypt

        encrypted = win32crypt.CryptProtectData(data, None, entropy, None, None, flags)
        return bytes(encrypted)

    def unprotect(self, blob: bytes, entropy: bytes, flags: int) -> bytes:
        import win32crypt

        _, plaintext = win32crypt.CryptUnprotectData(blob, entropy, None, None, flags)
        return bytes(plaintext)


class DpapiSecretStore:
    """`SecretStore` implementation that saves one DPAPI-encrypted `.bin` file per secret.

    Owner: SV-Client · Task: T-053
    """

    def __init__(
        self,
        folder: Path,
        api: DpapiApi | None = None,
        *,
        entropy: bytes = APPLICATION_ENTROPY,
    ) -> None:
        self._folder = folder
        self._api: DpapiApi = _Win32DpapiApi() if api is None else api
        self._entropy = entropy

    def load(self, name: str) -> bytes | None:
        """Read and decrypt `<name>.bin`, or return None when the file does not exist."""
        blob = self._read_blob(self._path_for(name))
        if blob is None:
            return None
        if not blob:
            log.warning("secret_load_failed", code="secret_decrypt_failed")
            raise SecretStoreError("secret_decrypt_failed")
        try:
            plaintext = self._api.unprotect(blob, self._entropy, DPAPI_UNPROTECT_FLAGS)
        except Exception:
            log.warning("secret_load_failed", code="secret_decrypt_failed")
            raise SecretStoreError("secret_decrypt_failed") from None
        if len(plaintext) > MAX_SECRET_BYTES:
            log.warning("secret_load_failed", code="secret_too_large")
            raise SecretStoreError("secret_too_large")
        return plaintext

    def save(self, name: str, value: bytes) -> None:
        """Encrypt `value` with DPAPI and atomically replace `<name>.bin`."""
        target = self._path_for(name)
        raw = bytes(value)
        if len(raw) > MAX_SECRET_BYTES:
            log.warning("secret_save_failed", code="secret_too_large")
            raise SecretStoreError("secret_too_large")
        try:
            blob = self._api.protect(raw, self._entropy, DPAPI_PROTECT_FLAGS)
        except Exception:
            log.warning("secret_save_failed", code="secret_encrypt_failed")
            raise SecretStoreError("secret_encrypt_failed") from None
        self._write_atomic(target, blob)

    def delete(self, name: str) -> None:
        """Remove `<name>.bin`; removing a missing secret is not an error."""
        target = self._path_for(name)
        try:
            target.unlink(missing_ok=True)
        except OSError:
            log.warning("secret_delete_failed", code="secret_delete_failed")
            raise SecretStoreError("secret_delete_failed") from None

    def __repr__(self) -> str:
        # Never include the folder path or any secret value in repr.
        return "DpapiSecretStore()"

    def _path_for(self, name: str) -> Path:
        return self._folder / f"{check_secret_name(name)}.bin"

    @staticmethod
    def _read_blob(path: Path) -> bytes | None:
        """Read up to `MAX_BLOB_BYTES + 1` bytes so a huge file cannot exhaust memory."""
        try:
            with path.open("rb") as handle:
                blob = handle.read(MAX_BLOB_BYTES + 1)
        except FileNotFoundError:
            return None
        except OSError:
            log.warning("secret_load_failed", code="secret_read_failed")
            raise SecretStoreError("secret_read_failed") from None
        if len(blob) > MAX_BLOB_BYTES:
            log.warning("secret_load_failed", code="secret_too_large")
            raise SecretStoreError("secret_too_large")
        return blob

    @staticmethod
    def _write_atomic(path: Path, blob: bytes) -> None:
        """Write to a sibling temp file, fsync, then replace so readers never see a half write."""
        tmp = path.with_name(f"{path.name}.{uuid4().hex}.tmp")
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with tmp.open("wb") as handle:
                handle.write(blob)
                handle.flush()
                os.fsync(handle.fileno())
            replace_with_retry(tmp, path)
        except OSError:
            with contextlib.suppress(OSError):
                tmp.unlink(missing_ok=True)
            log.warning("secret_save_failed", code="secret_write_failed")
            raise SecretStoreError("secret_write_failed") from None
        except BaseException:
            with contextlib.suppress(OSError):
                tmp.unlink(missing_ok=True)
            raise


@dataclass(frozen=True, slots=True)
class AclEntry:
    """One Access Control Entry (ACE) from a Windows folder DACL.

    Owner: SV-Client · Task: T-053
    """

    sid: str
    allowed: bool
    mask: int


AclReader = Callable[[Path], Sequence[AclEntry] | None]


def check_secrets_folder_acl(folder: Path, *, acl_reader: AclReader | None = None) -> str | None:
    """Return `secrets_folder_open` if any non-privileged account can read or write `folder`.

    Returns `None` when only SYSTEM and Administrators hold read/write access.
    Fail-closed: a NULL DACL or an unreadable ACL is also reported as open.

    Owner: SV-Client · Task: T-053
    """
    reader = _read_windows_dacl if acl_reader is None else acl_reader
    try:
        entries = reader(folder)
    except Exception:
        log.warning("secrets_folder_acl_unreadable", code=FOLDER_OPEN_CODE)
        return FOLDER_OPEN_CODE
    if entries is None:
        log.warning("secrets_folder_acl_open", code=FOLDER_OPEN_CODE)
        return FOLDER_OPEN_CODE
    if _has_untrusted_rw_access(entries):
        log.warning("secrets_folder_acl_open", code=FOLDER_OPEN_CODE)
        return FOLDER_OPEN_CODE
    return None


def _has_untrusted_rw_access(entries: Sequence[AclEntry]) -> bool:
    """Evaluate ACEs in Windows DACL order; DENY bits mask later ALLOW bits for the same SID."""
    denied_by_sid: dict[str, int] = {}
    for entry in entries:
        if not entry.allowed:
            denied_by_sid[entry.sid] = denied_by_sid.get(entry.sid, 0) | entry.mask
            continue
        if entry.sid in _TRUSTED_SIDS:
            continue
        effective = entry.mask & ~denied_by_sid.get(entry.sid, 0)
        if effective & _READ_OR_WRITE_MASK:
            return True
    return False


def _read_windows_dacl(folder: Path) -> list[AclEntry] | None:
    """Read `folder`'s DACL via `pywin32`. Returns None when the folder has a NULL DACL."""
    import win32security

    security_desc = win32security.GetFileSecurity(str(folder), win32security.DACL_SECURITY_INFORMATION)
    dacl = security_desc.GetSecurityDescriptorDacl()
    if dacl is None:
        return None
    entries: list[AclEntry] = []
    for index in range(dacl.GetAceCount()):
        (ace_type, _ace_flags), mask, sid = dacl.GetAce(index)
        if ace_type == win32security.ACCESS_ALLOWED_ACE_TYPE:
            allowed = True
        elif ace_type == win32security.ACCESS_DENIED_ACE_TYPE:
            allowed = False
        else:
            continue
        entries.append(AclEntry(sid=str(win32security.ConvertSidToStringSid(sid)), allowed=allowed, mask=int(mask)))
    return entries
