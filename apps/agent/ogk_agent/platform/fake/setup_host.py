"""In-memory fake of `SetupHost` for cross-platform setup tests.

Records every call in `self.calls` and lets any test inject a `SetupHostError`
for any method name via `self.failures[method_name] = "error_code"`.

Owner: SV-Client · Task: T-060
"""

from __future__ import annotations

import shutil
from pathlib import Path

from ogk_agent.platform.setup_ports import (
    EXPECTED_RECOVERY_ACTIONS,
    EXPECTED_RECOVERY_RESET_SEC,
    REG_DWORD,
    SID_SYSTEM,
    AccountRow,
    ChildAccountStatus,
    PathSecurity,
    RegistryValue,
    ServiceInfo,
    SetupHostError,
)


class FakeSetupHost:
    """Configurable fake `SetupHost` that runs safely on macOS and Linux.

    Owner: SV-Client · Task: T-060
    """

    def __init__(
        self,
        *,
        elevated: bool = True,
        accounts: dict[str, ChildAccountStatus] | None = None,
        account_rows: list[AccountRow] | None = None,
        account_sids: dict[str, str] | None = None,
        machine_guid: str = "fake-machine",
        service: ServiceInfo | None = None,
        path_security: dict[Path, PathSecurity] | None = None,
        hide_fast_user_switching: RegistryValue | None = None,
        dns_lookup_ok: bool = True,
        profile_dirs: list[Path] | None = None,
        failures: dict[str, str] | None = None,
        firewall_rules_removed: int = 0,
    ) -> None:
        self.elevated = elevated
        self.accounts: dict[str, ChildAccountStatus] = dict(accounts or {})
        self.account_rows = list(account_rows or [])
        self._account_sids = dict(account_sids or {})
        self._machine_guid = machine_guid
        self.service = service or ServiceInfo(exists=False)
        self.path_security: dict[Path, PathSecurity] = dict(path_security or {})
        self.hide_fast_user_switching = hide_fast_user_switching or RegistryValue(exists=False)
        self.dns_lookup_ok = dns_lookup_ok
        self.profile_dirs: list[Path] = list(profile_dirs or [])
        self.failures: dict[str, str] = dict(failures or {})
        self.firewall_rules_removed = firewall_rules_removed
        self.calls: list[tuple[object, ...]] = []
        self.hardened_dirs: list[Path] = []
        self.locked_secrets_dirs: list[Path] = []
        self.locked_dirs: set[Path] = set()
        self.stopped_tray_paths: list[Path] = []
        self.installed_display_name: str | None = None
        self.installed_description: str | None = None

    def _check_fail(self, step: str) -> None:
        """Raise the configured `SetupHostError` when a test scripted a failure for `step`."""
        code = self.failures.get(step)
        if code is not None:
            raise SetupHostError(code)

    def is_elevated(self) -> bool:
        self.calls.append(("is_elevated",))
        self._check_fail("is_elevated")
        return self.elevated

    def child_account_status(self, account_name: str) -> ChildAccountStatus:
        self.calls.append(("child_account_status",))
        self._check_fail("child_account_status")
        return self.accounts.get(account_name, "not_found")

    def list_accounts(self) -> list[AccountRow]:
        """Return a fresh list so callers cannot change the fake's stored rows.

        Owner: SV-Client · Task: T-116
        """
        self.calls.append(("list_accounts",))
        self._check_fail("list_accounts")
        return list(self.account_rows)

    def machine_guid(self) -> str:
        """Return a stable identifier across fake setup runs."""
        self.calls.append(("machine_guid",))
        self._check_fail("machine_guid")
        return self._machine_guid

    def account_sid(self, name: str) -> str:
        """Model local SID lookup without putting the name or SID in the call record."""
        self.calls.append(("account_sid",))
        self._check_fail("account_sid")
        try:
            return self._account_sids[name]
        except KeyError:
            raise SetupHostError("account_lookup_failed") from None

    def inspect_path(self, path: Path) -> PathSecurity:
        self.calls.append(("inspect_path", path))
        self._check_fail("inspect_path")
        if path in self.path_security:
            return self.path_security[path]
        if path.is_symlink():
            return PathSecurity(exists=True, is_reparse=True, owner_sid=SID_SYSTEM, non_admin_writable=False)
        if path.exists():
            return PathSecurity(exists=True, is_reparse=False, owner_sid=SID_SYSTEM, non_admin_writable=False)
        return PathSecurity(exists=False)

    def _unlock_under(self, path: Path) -> None:
        """Model taking ownership of `path` and any locked descendants (e.g. `secrets`)."""
        self.locked_dirs = {p for p in self.locked_dirs if p != path and path not in p.parents}

    def harden_data_dir(self, path: Path) -> None:
        self.calls.append(("harden_data_dir", path))
        self._check_fail("harden_data_dir")
        path.mkdir(parents=True, exist_ok=True)
        self._unlock_under(path)
        self.hardened_dirs.append(path)

    def lock_secrets_dir(self, path: Path) -> None:
        self.calls.append(("lock_secrets_dir", path))
        self._check_fail("lock_secrets_dir")
        self.locked_secrets_dirs.append(path)
        self.locked_dirs.add(path)

    def prepare_dir_for_delete(self, path: Path) -> None:
        self.calls.append(("prepare_dir_for_delete", path))
        self._check_fail("prepare_dir_for_delete")
        self._unlock_under(path)

    def remove_tree_safe(self, path: Path) -> None:
        self.calls.append(("remove_tree_safe", path))
        self._check_fail("remove_tree_safe")
        if any(locked == path or path in locked.parents for locked in self.locked_dirs):
            raise PermissionError("secrets_locked_system_only")
        if path.is_symlink():
            raise SetupHostError("reparse_point_refused")
        if path.exists():
            shutil.rmtree(path)

    def query_service(self, name: str) -> ServiceInfo:
        self.calls.append(("query_service", name))
        self._check_fail("query_service")
        return self.service

    def clear_failure_actions(self, name: str) -> None:
        self.calls.append(("clear_failure_actions", name))
        self._check_fail("clear_failure_actions")
        if self.service.exists:
            self.service = ServiceInfo(
                exists=True,
                bin_path=self.service.bin_path,
                state=self.service.state,
                pid=self.service.pid,
                start_type=self.service.start_type,
                failure_actions=(),
                failure_reset_sec=0,
                failure_flag=False,
            )

    def set_service_disabled(self, name: str) -> None:
        self.calls.append(("set_service_disabled", name))
        self._check_fail("set_service_disabled")
        if self.service.exists:
            self.service = ServiceInfo(
                exists=True,
                bin_path=self.service.bin_path,
                state=self.service.state,
                pid=self.service.pid,
                start_type="disabled",
                failure_actions=self.service.failure_actions,
                failure_reset_sec=self.service.failure_reset_sec,
                failure_flag=self.service.failure_flag,
            )

    def stop_service(self, name: str, *, timeout_sec: float = 30.0) -> None:
        self.calls.append(("stop_service", name, timeout_sec))
        self._check_fail("stop_service")
        if self.service.exists:
            self.service = ServiceInfo(
                exists=True,
                bin_path=self.service.bin_path,
                state="STOPPED",
                pid=None,
                start_type=self.service.start_type,
                failure_actions=self.service.failure_actions,
                failure_reset_sec=self.service.failure_reset_sec,
                failure_flag=self.service.failure_flag,
            )

    def stop_tray_processes(self, expected_exe: Path) -> int:
        self.calls.append(("stop_tray_processes", expected_exe))
        self._check_fail("stop_tray_processes")
        self.stopped_tray_paths.append(expected_exe)
        return 1

    def install_or_update_service(
        self,
        name: str,
        bin_path: Path,
        display_name: str,
        description: str,
    ) -> None:
        self.calls.append(("install_or_update_service", name, bin_path))
        self._check_fail("install_or_update_service")
        self.installed_display_name = display_name
        self.installed_description = description
        self.service = ServiceInfo(
            exists=True,
            bin_path=f'"{bin_path}"',
            state="STOPPED",
            pid=None,
            start_type="auto",
            failure_actions=EXPECTED_RECOVERY_ACTIONS,
            failure_reset_sec=EXPECTED_RECOVERY_RESET_SEC,
            failure_flag=True,
        )

    def start_service(self, name: str, *, timeout_sec: float = 30.0) -> None:
        self.calls.append(("start_service", name, timeout_sec))
        self._check_fail("start_service")
        self.service = ServiceInfo(
            exists=True,
            bin_path=self.service.bin_path,
            state="RUNNING",
            pid=4242,
            start_type=self.service.start_type,
            failure_actions=self.service.failure_actions,
            failure_reset_sec=self.service.failure_reset_sec,
            failure_flag=self.service.failure_flag,
        )

    def delete_service(self, name: str, *, timeout_sec: float = 30.0) -> None:
        self.calls.append(("delete_service", name, timeout_sec))
        self._check_fail("delete_service")
        self.service = ServiceInfo(exists=False)

    def read_hide_fast_user_switching(self) -> RegistryValue:
        self.calls.append(("read_hide_fast_user_switching",))
        self._check_fail("read_hide_fast_user_switching")
        return self.hide_fast_user_switching

    def write_hide_fast_user_switching(self, reg_type: int, data: int | str) -> None:
        self.calls.append(("write_hide_fast_user_switching", reg_type, data))
        self._check_fail("write_hide_fast_user_switching")
        self.hide_fast_user_switching = RegistryValue(exists=True, reg_type=reg_type, data=data)

    def delete_hide_fast_user_switching(self) -> None:
        self.calls.append(("delete_hide_fast_user_switching",))
        self._check_fail("delete_hide_fast_user_switching")
        self.hide_fast_user_switching = RegistryValue(exists=False)

    def remove_ogk_firewall_rules(self) -> int:
        self.calls.append(("remove_ogk_firewall_rules",))
        self._check_fail("remove_ogk_firewall_rules")
        return self.firewall_rules_removed

    def verify_dns_lookup(self, hostname: str) -> bool:
        self.calls.append(("verify_dns_lookup", hostname))
        self._check_fail("verify_dns_lookup")
        return self.dns_lookup_ok

    def list_user_profile_dirs(self) -> list[Path]:
        self.calls.append(("list_user_profile_dirs",))
        self._check_fail("list_user_profile_dirs")
        return list(self.profile_dirs)


def dword_value(value: int) -> RegistryValue:
    """Build a `REG_DWORD` `RegistryValue` for concise test fixtures.

    Owner: SV-Client · Task: T-060
    """
    return RegistryValue(exists=True, reg_type=REG_DWORD, data=value)
