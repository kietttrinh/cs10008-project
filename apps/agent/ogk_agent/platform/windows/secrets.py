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
import stat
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
    "OwnerReader",
    "ReparseChecker",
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

# Windows file attribute flag set on junctions, symbolic links and other reparse points.
_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400

# Windows file/folder access mask bits (winnt.h) that grant read or write ability.
_READ_ACCESS_MASK = (
    0x00000001  # FILE_READ_DATA / FILE_LIST_DIRECTORY
    | 0x00000008  # FILE_READ_EA
    | 0x00000080  # FILE_READ_ATTRIBUTES
    | 0x80000000  # GENERIC_READ
)
_WRITE_ACCESS_MASK = (
    0x00000002  # FILE_WRITE_DATA / FILE_ADD_FILE
    | 0x00000004  # FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY
    | 0x00000010  # FILE_WRITE_EA
    | 0x00000040  # FILE_DELETE_CHILD
    | 0x00000100  # FILE_WRITE_ATTRIBUTES
    | 0x00010000  # DELETE
    | 0x00040000  # WRITE_DAC
    | 0x00080000  # WRITE_OWNER
    | 0x40000000  # GENERIC_WRITE
    | 0x10000000  # GENERIC_ALL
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

    The installer or provisioning step must create the secrets folder ahead of time
    with a restricted access list (SYSTEM and Administrators only). `save` never
    creates a missing folder because a freshly created folder would inherit a
    user-readable access list.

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
        """Encrypt `value` with DPAPI and atomically replace `<name>.bin`.

        The installer or provisioning step creates the folder with a restricted access
        list; if the folder does not exist, this raises `secret_write_failed`.
        """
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
            # Never mkdir here: a re-created folder would inherit a user-readable ACL.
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
OwnerReader = Callable[[Path], str | None]
ReparseChecker = Callable[[Path], bool]


def check_secrets_folder_acl(
    folder: Path,
    *,
    acl_reader: AclReader | None = None,
    owner_reader: OwnerReader | None = None,
    reparse_checker: ReparseChecker | None = None,
) -> str | None:
    """Return `secrets_folder_open` if `folder` is unsafe for machine-scope DPAPI secrets.

    Returns `None` only when neither `folder` nor its parent is a reparse point,
    both `folder` and its parent are owned by SYSTEM or Administrators, and only
    SYSTEM and Administrators hold read/write allow entries on `folder`.
    Fail-closed: a NULL DACL, unknown ACE type, or unreadable metadata reports open.

    Owner: SV-Client · Task: T-053
    """
    dacl_fn = _read_windows_dacl if acl_reader is None else acl_reader
    owner_fn = _read_windows_owner if owner_reader is None else owner_reader
    reparse_fn = _is_windows_reparse_point if reparse_checker is None else reparse_checker
    targets = (folder, folder.parent)
    # Check reparse points first so a junction or symlink cannot redirect the owner/ACL read.
    if not _check_no_reparse_points(targets, reparse_fn):
        return FOLDER_OPEN_CODE
    # An owner can always rewrite the ACL later, so both folder and parent must be privileged.
    if not _check_trusted_owners(targets, owner_fn):
        return FOLDER_OPEN_CODE
    try:
        entries = dacl_fn(folder)
    except Exception:
        log.warning("secrets_folder_acl_unreadable", code=FOLDER_OPEN_CODE)
        return FOLDER_OPEN_CODE
    if entries is None or _has_untrusted_rw_access(entries):
        log.warning("secrets_folder_acl_open", code=FOLDER_OPEN_CODE)
        return FOLDER_OPEN_CODE
    return None


def _check_no_reparse_points(paths: tuple[Path, ...], checker: ReparseChecker) -> bool:
    """Return True when none of `paths` is a junction, symbolic link or other reparse point."""
    for target in paths:
        try:
            is_reparse = checker(target)
        except Exception:
            log.warning("secrets_folder_reparse_unreadable", code=FOLDER_OPEN_CODE)
            return False
        if is_reparse:
            log.warning("secrets_folder_reparse_point", code=FOLDER_OPEN_CODE)
            return False
    return True


def _check_trusted_owners(paths: tuple[Path, ...], reader: OwnerReader) -> bool:
    """Return True when every path in `paths` is owned by SYSTEM or Administrators."""
    for target in paths:
        try:
            owner_sid = reader(target)
        except Exception:
            log.warning("secrets_folder_owner_unreadable", code=FOLDER_OPEN_CODE)
            return False
        if owner_sid not in _TRUSTED_SIDS:
            log.warning("secrets_folder_untrusted_owner", code=FOLDER_OPEN_CODE)
            return False
    return True


def _has_untrusted_rw_access(entries: Sequence[AclEntry]) -> bool:
    """Return True if any ALLOW entry grants an untrusted SID a read or write right.

    DENY entries never cancel ALLOW entries here because ACE inheritance flags are
    ignored: a DENY might apply only to the folder while an ALLOW applies to files.
    """
    for entry in entries:
        if not entry.allowed:
            continue
        if entry.sid in _TRUSTED_SIDS:
            continue
        if entry.mask & _READ_OR_WRITE_MASK:
            return True
    return False


def _read_windows_dacl(folder: Path) -> list[AclEntry] | None:
    """Read `folder`'s DACL via `pywin32`.

    Returns None (fail-closed) for a NULL DACL or any ACE type this reader does
    not understand.
    """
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
            # Fail closed when an unknown ACE type (e.g. callback or object ACE) is present.
            return None
        entries.append(AclEntry(sid=str(win32security.ConvertSidToStringSid(sid)), allowed=allowed, mask=int(mask)))
    return entries


def _read_windows_owner(path: Path) -> str | None:
    """Read `path`'s owner SID via `pywin32`. Returns None when no owner SID is present."""
    import win32security

    security_desc = win32security.GetFileSecurity(str(path), win32security.OWNER_SECURITY_INFORMATION)
    owner_sid = security_desc.GetSecurityDescriptorOwner()
    if owner_sid is None:
        return None
    return str(win32security.ConvertSidToStringSid(owner_sid))


def _is_windows_reparse_point(path: Path) -> bool:
    """Return True when `path` is a junction, symbolic link or any Windows reparse point."""
    # lstat inspects the entry itself without following a link or junction to its target.
    info = os.lstat(path)
    attrs = getattr(info, "st_file_attributes", None)
    if attrs is not None:
        return bool(attrs & _FILE_ATTRIBUTE_REPARSE_POINT)
    return stat.S_ISLNK(info.st_mode)
