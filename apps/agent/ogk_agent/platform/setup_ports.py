"""Ports for the Windows setup steps (`ogk-service.exe setup <step>`).

Every Windows API call needed during install, upgrade and uninstall (SCM service
registration, account group lookup, file ACLs and reparse-point checks, 64-bit
registry access, firewall rule cleanup and user-profile enumeration) sits behind
`SetupHost`. That keeps all setup decisions in `ogk_agent.setup` where they are
tested on macOS and Linux using `FakeSetupHost`.

Owner: SV-Client · Task: T-060
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Protocol

# Well-known Windows SIDs: always compare by SID rather than localized display names.
SID_SYSTEM = "S-1-5-18"
SID_ADMINISTRATORS = "S-1-5-32-544"
SID_TRUSTED_INSTALLER = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
TRUSTED_OWNER_SIDS: frozenset[str] = frozenset({SID_SYSTEM, SID_ADMINISTRATORS, SID_TRUSTED_INSTALLER})

# Win32 registry type constants (match winreg.REG_* on Windows, usable on any OS).
REG_SZ = 1
REG_EXPAND_SZ = 2
REG_DWORD = 4

# SCM recovery policy constants matching spec §2.2 step 10 (5 s, 5 s, 30 s; reset 1 day).
SC_ACTION_RESTART = 1
EXPECTED_RECOVERY_ACTIONS: tuple[tuple[int, int], ...] = (
    (SC_ACTION_RESTART, 5000),
    (SC_ACTION_RESTART, 5000),
    (SC_ACTION_RESTART, 30000),
)
EXPECTED_RECOVERY_RESET_SEC = 86400

ChildAccountStatus = Literal["standard", "admin", "not_found"]


class SetupHostError(RuntimeError):
    """Raised when a Windows setup operation fails.

    Carries only a short fixed machine `code` so paths, account names and SIDs
    never leak into logs or error output.

    Owner: SV-Client · Task: T-060
    """

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class ServiceInfo:
    """Snapshot of a Windows service registration as reported by the SCM.

    Owner: SV-Client · Task: T-060
    """

    exists: bool
    bin_path: str | None = None
    state: str | None = None
    pid: int | None = None
    start_type: str | None = None
    failure_actions: tuple[tuple[int, int], ...] = ()
    failure_reset_sec: int = 0
    failure_flag: bool = False


@dataclass(frozen=True, slots=True)
class PathSecurity:
    """Security metadata of a file or directory on disk.

    Owner: SV-Client · Task: T-060
    """

    exists: bool
    is_reparse: bool = False
    owner_sid: str | None = None
    non_admin_writable: bool = False


@dataclass(frozen=True, slots=True)
class RegistryValue:
    """One Windows registry value (or its absence) read through the 64-bit view.

    Owner: SV-Client · Task: T-060
    """

    exists: bool
    reg_type: int | None = None
    data: int | str | None = None


@dataclass(frozen=True, slots=True, repr=False)
class AccountRow:
    """Read-only local account details for the wizard.

    Owner: SV-Client · Task: T-116
    """

    name: str
    full_name: str
    rid: int
    disabled: bool


class SetupHost(Protocol):
    """OS boundary for `ogk-service.exe setup` commands.

    Implementations perform single Windows operations and raise `SetupHostError`
    with a fixed code on failure. Business rules and step ordering live in
    `ogk_agent.setup`.

    Owner: SV-Client · Task: T-060
    """

    def is_elevated(self) -> bool:
        """Return True when the current process has Administrator privileges."""

    def child_account_status(self, account_name: str) -> ChildAccountStatus:
        """Check whether `account_name` exists and is a Standard or Administrator account."""

    def list_accounts(self) -> list[AccountRow]:
        """Read local account details so the wizard can offer eligible accounts.

        Owner: SV-Client · Task: T-116
        """

    def machine_guid(self) -> str:
        """Read the stable local machine identifier for the salted pairing fingerprint."""

    def account_sid(self, name: str) -> str:
        """Resolve a checked local account for the on-disk profile map."""

    def inspect_path(self, path: Path) -> PathSecurity:
        """Inspect `path` without following reparse points (junctions or symlinks)."""

    def harden_data_dir(self, path: Path) -> None:
        """Ensure `path` exists with a protected SYSTEM + Administrators-only DACL."""

    def lock_secrets_dir(self, path: Path) -> None:
        """Lock `path` with a protected SYSTEM-only DACL (called after sealing secrets)."""

    def prepare_dir_for_delete(self, path: Path) -> None:
        """Take ownership of `path` and grant Administrators delete rights before removal."""

    def remove_tree_safe(self, path: Path) -> None:
        """Delete `path` recursively while refusing any reparse point inside it."""

    def query_service(self, name: str) -> ServiceInfo:
        """Read current SCM registration, status, PID and recovery settings for `name`."""

    def clear_failure_actions(self, name: str) -> None:
        """Disable SCM automatic restart actions so the service stays stopped."""

    def set_service_disabled(self, name: str) -> None:
        """Set the service start type to DISABLED before stopping during uninstall."""

    def stop_service(self, name: str, *, timeout_sec: float = 30.0) -> None:
        """Stop `name` and wait for both STOPPED status and its process ID to exit."""

    def stop_tray_processes(self, expected_exe: Path) -> int:
        """Terminate running tray processes whose full image path matches `expected_exe`."""

    def install_or_update_service(
        self,
        name: str,
        bin_path: Path,
        display_name: str,
        description: str,
    ) -> None:
        """Create or update `name` in place with auto start, recovery 5/5/30 s, and read-back."""

    def start_service(self, name: str, *, timeout_sec: float = 30.0) -> None:
        """Start `name` and wait until SCM reports RUNNING."""

    def delete_service(self, name: str, *, timeout_sec: float = 30.0) -> None:
        """Delete `name` from SCM and wait out DELETE_PENDING until it is gone."""

    def read_hide_fast_user_switching(self) -> RegistryValue:
        """Read `HideFastUserSwitching` using the 64-bit registry view."""

    def write_hide_fast_user_switching(self, reg_type: int, data: int | str) -> None:
        """Write `HideFastUserSwitching` using the 64-bit registry view."""

    def delete_hide_fast_user_switching(self) -> None:
        """Delete `HideFastUserSwitching` using the 64-bit registry view (no-op if absent)."""

    def remove_ogk_firewall_rules(self) -> int:
        """Remove OGK firewall rules (`OGK-hard-*` group or `OGK block ` prefix only)."""

    def verify_dns_lookup(self, hostname: str) -> bool:
        """Return True when an ordinary OS resolver lookup for `hostname` succeeds."""

    def list_user_profile_dirs(self) -> list[Path]:
        """Return user profile root paths from `HKLM\\...\\ProfileList`."""
