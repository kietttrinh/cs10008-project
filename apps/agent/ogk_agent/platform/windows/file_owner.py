"""Who owns a file on disk (Windows only), as a SID string.

AppGuard uses it to tell a file that Windows installed from a copy the child made inside a
folder under `C:\\Windows` that a standard user may write to. A file created by the child is
owned by the child; a system file is owned by SYSTEM, Administrators or TrustedInstaller.

pywin32 is imported inside the function so the module also loads on macOS and Linux. The
fake in `platform/fake/file_owner.py` answers the same way in tests.

Owner: SV-Client · Task: T-030
"""

from __future__ import annotations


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
