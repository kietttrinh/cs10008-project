"""Who owns a file on disk (Windows only), as a SID string.

AppGuard uses it to tell a file that Windows installed from a copy the child made inside a
folder under `C:\\Windows` that a standard user may write to. A file created by the child is
owned by the child; a system file is owned by SYSTEM, Administrators or TrustedInstaller.

pywin32 is imported inside the function so the module also loads on macOS and Linux. The
fake in `platform/fake/file_owner.py` answers the same way in tests.

Owner: SV-Client · Task: T-030
"""

from __future__ import annotations

import ctypes
import os
from collections.abc import Iterator
from contextlib import contextmanager
from ctypes import wintypes
from dataclasses import dataclass
from pathlib import PureWindowsPath
from typing import Any, Protocol


def read_file_owner_sid(path: str) -> str | None:
    """Return the owner SID text of `path`, or None when it cannot be read."""
    try:
        import win32security

        descriptor = win32security.GetNamedSecurityInfo(
            path, win32security.SE_FILE_OBJECT, win32security.OWNER_SECURITY_INFORMATION
        )
        return str(win32security.ConvertSidToStringSid(descriptor.GetSecurityDescriptorOwner()))
    except Exception:  # Any failure means "unknown": the caller keeps the file protected.
        return None


_TRUSTED_OWNERS = {
    "S-1-5-18",  # LocalSystem
    "S-1-5-32-544",  # Administrators
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",  # TrustedInstaller
}
_DIRECTORY = 0x10
_REPARSE_POINT = 0x400
_INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF
_INHERIT_ONLY = 0x08
_ALLOW, _DENY = 0, 1
# File writes, delete-child, generic write/all, delete, write-DACL and write-owner.
_MUTATING_RIGHTS = 0x500D0156


@dataclass(frozen=True, slots=True)
class FileAce:
    """Fields needed to decide whether an ACL entry makes a file writable.

    Owner: SV-Client · Task: T-101
    """

    kind: int
    flags: int
    mask: int
    sid: str


class ImageRefused(ValueError):
    """The installer path failed its trust checks. The message is a fixed code.

    Owner: SV-Client · Task: T-101
    """


class FileSecurityApi[Handle](Protocol):
    """The file and security calls used to verify the tray bundle.

    Owner: SV-Client · Task: T-101
    """

    def attributes(self, path: PureWindowsPath) -> int: ...

    def children(self, path: PureWindowsPath) -> list[PureWindowsPath]: ...

    def open(self, path: PureWindowsPath, *, pin: bool) -> Handle: ...

    def close(self, handle: Handle) -> None: ...

    def security(self, handle: Handle) -> tuple[str, list[FileAce] | None]: ...

    def handle_attributes(self, handle: Handle) -> int: ...

    def final_path(self, handle: Handle) -> str: ...


@contextmanager
def pin_tray_image[Handle](exe: PureWindowsPath, api: FileSecurityApi[Handle]) -> Iterator[None]:
    """Verify the installer bundle and hold the exe open while the caller starts it.

    Owner: SV-Client · Task: T-101
    """
    if not exe.is_absolute() or not exe.drive.endswith(":") or ".." in exe.parts or len(exe.parents) < 4:
        raise ImageRefused("invalid_install_path")
    for path in reversed(exe.parents):
        _checked_attributes(api, path)
        # The drive root is walked for junctions. ACL protection starts at Program Files.
        if path != PureWindowsPath(exe.anchor):
            _check_path_acl(api, path)
    if _checked_attributes(api, exe) & _DIRECTORY:
        raise ImageRefused("image_is_directory")
    handle = api.open(exe, pin=True)
    try:
        if api.handle_attributes(handle) & _REPARSE_POINT:
            raise ImageRefused("reparse_point")
        _check_security(api.security(handle))
        if api.final_path(handle).removeprefix("\\\\?\\").casefold() != str(exe).casefold():
            raise ImageRefused("final_path")
        _check_bundle(api, exe)
        yield
    finally:
        api.close(handle)


def _check_bundle[Handle](api: FileSecurityApi[Handle], exe: PureWindowsPath) -> None:
    pending = [path for path in api.children(exe.parent) if path != exe]
    while pending:
        path = pending.pop()
        attributes = _checked_attributes(api, path)
        _check_path_acl(api, path)
        if attributes & _DIRECTORY:
            pending.extend(api.children(path))


def _checked_attributes[Handle](api: FileSecurityApi[Handle], path: PureWindowsPath) -> int:
    # Resolving first would hide the junction we need to reject.
    attributes = api.attributes(path)
    if attributes < 0 or attributes == _INVALID_FILE_ATTRIBUTES:
        raise ImageRefused("invalid_attributes")
    if attributes & _REPARSE_POINT:
        raise ImageRefused("reparse_point")
    return attributes


def _check_path_acl[Handle](api: FileSecurityApi[Handle], path: PureWindowsPath) -> None:
    handle = api.open(path, pin=False)
    try:
        _check_security(api.security(handle))
    finally:
        api.close(handle)


def _check_security(security: tuple[str, list[FileAce] | None]) -> None:
    owner, dacl = security
    if owner not in _TRUSTED_OWNERS:
        raise ImageRefused("untrusted_owner")
    if dacl is None:
        raise ImageRefused("null_dacl")
    for ace in dacl:
        if ace.kind not in (_ALLOW, _DENY):
            raise ImageRefused("unknown_ace")
        if ace.kind == _ALLOW and not ace.flags & _INHERIT_ONLY:
            if ace.mask & _MUTATING_RIGHTS and ace.sid not in _TRUSTED_OWNERS:
                raise ImageRefused("writable_dacl")


class Win32FileSecurity:
    """Read file attributes, access rules and the final path of a pinned file.

    Owner: SV-Client · Task: T-101
    """

    def attributes(self, path: PureWindowsPath) -> int:
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        query = kernel.GetFileAttributesW
        query.argtypes = (wintypes.LPCWSTR,)
        query.restype = wintypes.DWORD
        value = int(query(str(path)))
        if value == _INVALID_FILE_ATTRIBUTES:
            raise ctypes.WinError(ctypes.get_last_error() or 2)
        return value

    def children(self, path: PureWindowsPath) -> list[PureWindowsPath]:
        with os.scandir(str(path)) as entries:
            return [path / entry.name for entry in entries]

    def open(self, path: PureWindowsPath, *, pin: bool) -> Any:
        import win32con
        import win32file

        access = win32con.READ_CONTROL
        share = win32con.FILE_SHARE_READ
        flags = 0x02000000  # BACKUP_SEMANTICS lets CreateFile open directories.
        if pin:
            access |= win32con.GENERIC_READ
        else:
            share |= win32con.FILE_SHARE_WRITE | win32con.FILE_SHARE_DELETE
            flags |= 0x00200000  # OPEN_REPARSE_POINT for the component ACL checks.
        return win32file.CreateFile(str(path), access, share, None, win32con.OPEN_EXISTING, flags, None)

    def close(self, handle: Any) -> None:
        handle.Close()

    def security(self, handle: Any) -> tuple[str, list[FileAce] | None]:
        import win32security

        descriptor = win32security.GetSecurityInfo(
            handle,
            win32security.SE_FILE_OBJECT,
            win32security.OWNER_SECURITY_INFORMATION | win32security.DACL_SECURITY_INFORMATION,
        )
        owner = str(win32security.ConvertSidToStringSid(descriptor.GetSecurityDescriptorOwner()))
        dacl = descriptor.GetSecurityDescriptorDacl()
        return owner, None if dacl is None else [self._ace(dacl.GetAce(i)) for i in range(dacl.GetAceCount())]

    @staticmethod
    def _ace(raw: tuple[Any, ...]) -> FileAce:
        kind, flags = raw[0]
        if kind not in (_ALLOW, _DENY):
            return FileAce(kind, flags, 0, "")
        import win32security

        return FileAce(kind, flags, raw[1], str(win32security.ConvertSidToStringSid(raw[2])))

    def handle_attributes(self, handle: Any) -> int:
        import win32file

        return int(win32file.GetFileInformationByHandle(handle)[0])

    def final_path(self, handle: Any) -> str:
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        query = kernel.GetFinalPathNameByHandleW
        query.argtypes = (wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD)
        query.restype = wintypes.DWORD
        path = ctypes.create_unicode_buffer(32768)
        size = query(int(handle), path, len(path), 0)
        if not 0 < size < len(path):
            raise ctypes.WinError(ctypes.get_last_error() if not size else 122)
        return path.value
