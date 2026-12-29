"""Windows implementation of `SetupHost` using `pywin32`, `winreg` and `ctypes`.

All Windows-only modules (`win32service`, `win32net`, `win32security`, `win32api`,
`win32con`, `win32event`, `winreg`, `ntsecuritycon`, `pywintypes`) are imported
lazily inside the methods (or injected via constructor for cross-platform tests)
so this file can be imported, linted, and unit-tested on macOS and Linux.

Owner: SV-Client · Task: T-060
"""

from __future__ import annotations

import contextlib
import ctypes
import importlib
import os
import socket
import subprocess
import time
from collections.abc import Callable, Iterator, Sequence
from pathlib import Path, PureWindowsPath
from typing import Any

import psutil

from ogk_agent.platform.setup_ports import (
    EXPECTED_RECOVERY_ACTIONS,
    EXPECTED_RECOVERY_RESET_SEC,
    SID_ADMINISTRATORS,
    SID_SYSTEM,
    TRUSTED_OWNER_SIDS,
    AccountRow,
    ChildAccountStatus,
    PathSecurity,
    RegistryValue,
    ServiceInfo,
    SetupHostError,
)
from ogk_agent.platform.windows.firewall import OWNED_FIREWALL_FILTER
from ogk_agent.setup.result import normalize_bin_path

_POLICY_SYSTEM_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
_HIDE_FUS_VALUE = "HideFastUserSwitching"
_PROFILE_LIST_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"
_SYSTEM_PROFILE_SIDS = frozenset({"S-1-5-18", "S-1-5-19", "S-1-5-20"})

_INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF
_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
_WRITE_ACCESS_MASK = (
    0x00000002  # FILE_WRITE_DATA
    | 0x00000004  # FILE_APPEND_DATA
    | 0x00000010  # FILE_WRITE_EA
    | 0x00000040  # FILE_DELETE_CHILD
    | 0x00000100  # FILE_WRITE_ATTRIBUTES
    | 0x00010000  # DELETE
    | 0x00040000  # WRITE_DAC
    | 0x00080000  # WRITE_OWNER
    | 0x40000000  # GENERIC_WRITE
    | 0x10000000  # GENERIC_ALL
)

# ACE flag: the entry only applies to children of the folder (for example CREATOR OWNER), not to the folder itself.
_INHERIT_ONLY_ACE = 0x08

_ERROR_FILE_NOT_FOUND = 2
_ERROR_INVALID_PARAMETER = 87
_ERROR_PATH_NOT_FOUND = 3
_ERROR_SERVICE_ALREADY_RUNNING = 1056
_ERROR_SERVICE_DOES_NOT_EXIST = 1060
_ERROR_SERVICE_CANNOT_ACCEPT_CTRL = 1061
_ERROR_SERVICE_NOT_ACTIVE = 1062
_ERROR_SERVICE_MARKED_FOR_DELETE = 1072
_ERROR_NOT_ALL_ASSIGNED = 1300
_NERR_USER_NOT_FOUND = 2221

_ACL_PRIVILEGES = (
    "SeRestorePrivilege",
    "SeTakeOwnershipPrivilege",
    "SeBackupPrivilege",
)

# Firewall cleanup script: shared ownership filter (OGK-hard-* or legacy "OGK block ", never "OGK *").
_REMOVE_FIREWALL_PS = (
    f"$rules = @(Get-NetFirewallRule -ErrorAction Stop | Where-Object {{ {OWNED_FIREWALL_FILTER} }}); "
    "if ($rules.Count -gt 0) { $rules | Remove-NetFirewallRule -ErrorAction Stop }; "
    "Write-Output $rules.Count"
)


def _powershell_path() -> str:
    """Full path of the system PowerShell, so a planted `powershell.exe` on `PATH` is never run elevated.

    `subprocess` does not expand `%SystemRoot%`, so the folder is read from the environment (`SystemRoot`, then
    `windir`) with `C:\\Windows` as the last resort.
    """
    root = os.environ.get("SystemRoot") or os.environ.get("windir") or r"C:\Windows"
    return str(PureWindowsPath(root) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe")


def _service_state_name(state_code: int, win32service: Any) -> str:
    """Translate a Win32 `SERVICE_*` state integer into a short uppercase label."""
    mapping = {
        win32service.SERVICE_STOPPED: "STOPPED",
        win32service.SERVICE_START_PENDING: "START_PENDING",
        win32service.SERVICE_STOP_PENDING: "STOP_PENDING",
        win32service.SERVICE_RUNNING: "RUNNING",
        win32service.SERVICE_CONTINUE_PENDING: "CONTINUE_PENDING",
        win32service.SERVICE_PAUSE_PENDING: "PAUSE_PENDING",
        win32service.SERVICE_PAUSED: "PAUSED",
    }
    return mapping.get(state_code, "UNKNOWN")


def _start_type_name(start_code: int, win32service: Any) -> str:
    """Translate a Win32 `SERVICE_*_START` integer into `auto`, `manual`, or `disabled`."""
    mapping = {
        win32service.SERVICE_AUTO_START: "auto",
        win32service.SERVICE_DEMAND_START: "manual",
        win32service.SERVICE_DISABLED: "disabled",
    }
    return mapping.get(start_code, "other")


class WindowsSetupHost:
    """Real Windows `SetupHost` backed by pywin32, `winreg` (64-bit) and `ctypes`.

    Windows modules may be injected via the constructor so unit tests on macOS
    and Linux can pin exact pywin32/ctypes call shapes without running on Windows.

    Owner: SV-Client · Task: T-060
    """

    def __init__(
        self,
        *,
        win32net: Any = None,
        win32netcon: Any = None,
        win32security: Any = None,
        win32service: Any = None,
        win32api: Any = None,
        win32con: Any = None,
        win32event: Any = None,
        ntsecuritycon: Any = None,
        pywintypes: Any = None,
        winreg_mod: Any = None,
        ctypes_mod: Any = None,
        psutil_mod: Any = None,
        sleep: Callable[[float], None] = time.sleep,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self._overrides: dict[str, Any] = {
            "win32net": win32net,
            "win32netcon": win32netcon,
            "win32security": win32security,
            "win32service": win32service,
            "win32api": win32api,
            "win32con": win32con,
            "win32event": win32event,
            "ntsecuritycon": ntsecuritycon,
            "pywintypes": pywintypes,
            "winreg": winreg_mod,
        }
        self._ctypes = ctypes if ctypes_mod is None else ctypes_mod
        self._psutil = psutil if psutil_mod is None else psutil_mod
        self._sleep = sleep
        self._monotonic = monotonic

    def _mod(self, name: str) -> Any:
        """Return an injected fake module or lazily import the real Windows module."""
        override = self._overrides.get(name)
        if override is not None:
            return override
        return importlib.import_module(name)

    def _get_file_attributes(self, path: Path) -> int | None:
        """Call `GetFileAttributesW` as uint32; return None when missing (error 2/3)."""
        ct = self._ctypes
        kernel32 = ct.WinDLL("kernel32", use_last_error=True)
        get_attrs = kernel32.GetFileAttributesW
        get_attrs.restype = ct.c_uint32
        ct.set_last_error(0)
        attrs = int(get_attrs(str(path)))
        if attrs == _INVALID_FILE_ATTRIBUTES:
            err = int(ct.get_last_error())
            if err in (_ERROR_FILE_NOT_FOUND, _ERROR_PATH_NOT_FOUND):
                return None
            raise SetupHostError("path_attributes_failed")
        return attrs

    def _is_reparse_point(self, path: Path) -> bool:
        """Return True when `path` exists and has `FILE_ATTRIBUTE_REPARSE_POINT`."""
        attrs = self._get_file_attributes(path)
        return attrs is not None and bool(attrs & _FILE_ATTRIBUTE_REPARSE_POINT)

    def _walk_no_reparse(self, root: Path) -> list[Path]:
        """Collect `root` and all descendants without following junctions or symlinks."""
        if self._is_reparse_point(root):
            raise SetupHostError("reparse_point_refused")
        found: list[Path] = [root]
        if not root.is_dir():
            return found
        stack: list[Path] = [root]
        while stack:
            current = stack.pop()
            for entry in os.scandir(current):
                child = Path(entry.path)
                if self._is_reparse_point(child):
                    raise SetupHostError("reparse_point_refused")
                found.append(child)
                if entry.is_dir(follow_symlinks=False):
                    stack.append(child)
        return found

    @contextlib.contextmanager
    def _acl_privileges(self) -> Iterator[None]:
        """Temporarily enable SeRestore/SeTakeOwnership/SeBackup privileges, then restore them."""
        win32api = self._mod("win32api")
        win32security = self._mod("win32security")

        access = win32security.TOKEN_ADJUST_PRIVILEGES | win32security.TOKEN_QUERY
        token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), access)
        previous: object = None
        try:
            new_state = [
                (win32security.LookupPrivilegeValue(None, name), win32security.SE_PRIVILEGE_ENABLED)
                for name in _ACL_PRIVILEGES
            ]
            previous = win32security.AdjustTokenPrivileges(token, False, new_state)
            if int(win32api.GetLastError()) == _ERROR_NOT_ALL_ASSIGNED:
                raise SetupHostError("privilege_not_assigned")
            yield
        finally:
            if previous:
                with contextlib.suppress(Exception):
                    win32security.AdjustTokenPrivileges(token, False, previous)
            win32api.CloseHandle(token)

    def _build_protected_dacl(self, sids: Sequence[str]) -> object:
        """Build a clean DACL granting FILE_ALL_ACCESS (with inheritance) only to `sids`."""
        ntsecuritycon = self._mod("ntsecuritycon")
        win32security = self._mod("win32security")

        dacl = win32security.ACL()
        flags = win32security.OBJECT_INHERIT_ACE | win32security.CONTAINER_INHERIT_ACE
        for sid_text in sids:
            sid = win32security.ConvertStringSidToSid(sid_text)
            dacl.AddAccessAllowedAceEx(win32security.ACL_REVISION, flags, ntsecuritycon.FILE_ALL_ACCESS, sid)
        return dacl

    def _set_owner_then_dacl(self, path: Path, *, owner_sid: str, allowed_sids: Sequence[str]) -> None:
        """Set owner first, then apply a protected (non-inheriting) DACL by well-known SID."""
        win32security = self._mod("win32security")

        owner = win32security.ConvertStringSidToSid(owner_sid)
        win32security.SetNamedSecurityInfo(
            str(path),
            win32security.SE_FILE_OBJECT,
            win32security.OWNER_SECURITY_INFORMATION,
            owner,
            None,
            None,
            None,
        )
        dacl = self._build_protected_dacl(allowed_sids)
        dacl_info = win32security.DACL_SECURITY_INFORMATION | win32security.PROTECTED_DACL_SECURITY_INFORMATION
        win32security.SetNamedSecurityInfo(
            str(path),
            win32security.SE_FILE_OBJECT,
            dacl_info,
            None,
            None,
            dacl,
            None,
        )

    def _harden_tree_top_down(self, root: Path, *, owner_sid: str, allowed_sids: Sequence[str]) -> None:
        """Refuse reparse points, take ownership + set DACL on each directory BEFORE scanning it."""
        if self._is_reparse_point(root):
            raise SetupHostError("reparse_point_refused")
        self._set_owner_then_dacl(root, owner_sid=owner_sid, allowed_sids=allowed_sids)
        if not root.is_dir():
            return
        stack: list[Path] = [root]
        while stack:
            current = stack.pop()
            for entry in os.scandir(current):
                child = Path(entry.path)
                if self._is_reparse_point(child):
                    raise SetupHostError("reparse_point_refused")
                self._set_owner_then_dacl(child, owner_sid=owner_sid, allowed_sids=allowed_sids)
                if entry.is_dir(follow_symlinks=False):
                    stack.append(child)

    def _open_exit_handle(self, pid: int) -> object | None:
        """Open a SYNCHRONIZE handle on the service process while its pid is still known.

        Opening it BEFORE the stop request is sent keeps the pid from being recycled by another process
        before we wait. Error 87 ("the parameter is incorrect") means no such process: it already exited, so
        there is nothing to wait for (None). Any other failure, access denied included, says nothing about
        whether the process ended, so it is an error.
        """
        if pid <= 0:
            return None
        win32api = self._mod("win32api")
        win32con = self._mod("win32con")
        try:
            handle: object = win32api.OpenProcess(win32con.SYNCHRONIZE, False, pid)
        except Exception as exc:
            if getattr(exc, "winerror", None) == _ERROR_INVALID_PARAMETER:
                return None
            raise SetupHostError("service_pid_open_failed") from exc
        return handle

    def _wait_exit_handle(self, handle: object | None, timeout_sec: float) -> None:
        """Wait on the handle taken before the stop; raise unless the process confirmed its exit."""
        if handle is None:
            return
        win32event = self._mod("win32event")
        if win32event.WaitForSingleObject(handle, max(0, int(timeout_sec * 1000))) != win32event.WAIT_OBJECT_0:
            raise SetupHostError("service_pid_timeout")

    def is_elevated(self) -> bool:
        try:
            return bool(self._ctypes.windll.shell32.IsUserAnAdmin())
        except Exception as exc:
            raise SetupHostError("elevation_check_failed") from exc

    def child_account_status(self, account_name: str) -> ChildAccountStatus:
        pywintypes = self._mod("pywintypes")
        win32net = self._mod("win32net")
        win32netcon = self._mod("win32netcon")
        win32security = self._mod("win32security")

        try:
            # pywin32 NetUserGetLocalGroups takes 3 args: (server, user, flags).
            groups = win32net.NetUserGetLocalGroups(None, account_name, win32netcon.LG_INCLUDE_INDIRECT)
        except pywintypes.error as exc:
            if exc.winerror == _NERR_USER_NOT_FOUND:
                return "not_found"
            raise SetupHostError("account_lookup_failed") from None
        admin_sid = win32security.ConvertStringSidToSid(SID_ADMINISTRATORS)
        admin_group_name = str(win32security.LookupAccountSid(None, admin_sid)[0]).casefold()
        if any(str(g).casefold() == admin_group_name for g in groups):
            return "admin"
        return "standard"

    def list_accounts(self) -> list[AccountRow]:
        """Read all pages of local accounts using the level that includes the RID.

        Owner: SV-Client · Task: T-116
        """
        rows: list[AccountRow] = []
        resume = 0
        try:
            net = self._mod("win32net")
            constants = self._mod("win32netcon")
            while True:
                page, _, resume = net.NetUserEnum(None, 20, constants.FILTER_NORMAL_ACCOUNT, resume)
                rows.extend(
                    AccountRow(
                        name=user["name"],
                        full_name=user["full_name"] or "",
                        rid=user["user_id"],
                        disabled=bool(user["flags"] & constants.UF_ACCOUNTDISABLE),
                    )
                    for user in page
                )
                if resume == 0:
                    return rows
        except Exception:
            raise SetupHostError("accounts_failed") from None

    def machine_guid(self) -> str:
        """Use the 64-bit registry view so both builds identify the same Windows installation."""
        winreg = self._mod("winreg")
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Cryptography",
                0,
                winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
            ) as key:
                value, reg_type = winreg.QueryValueEx(key, "MachineGuid")
        except OSError:
            raise SetupHostError("machine_guid_unavailable") from None
        if reg_type != winreg.REG_SZ or not isinstance(value, str) or not value.strip():
            raise SetupHostError("machine_guid_unavailable")
        return value

    def account_sid(self, name: str) -> str:
        """Look up the account on this PC so a same-named domain account cannot be selected."""
        security = self._mod("win32security")
        try:
            computer = self._mod("win32api").GetComputerName()
            sid, _, sid_type = security.LookupAccountName(None, f"{computer}\\{name}")
            if sid_type != security.SidTypeUser:
                raise SetupHostError("account_lookup_failed")
            return str(security.ConvertSidToStringSid(sid))
        except Exception:
            raise SetupHostError("account_lookup_failed") from None

    def inspect_path(self, path: Path) -> PathSecurity:
        win32security = self._mod("win32security")

        attrs = self._get_file_attributes(path)
        if attrs is None:
            return PathSecurity(exists=False)
        is_reparse = bool(attrs & _FILE_ATTRIBUTE_REPARSE_POINT)
        owner_sid = self._read_owner_sid(path, win32security)
        non_admin_writable = self._is_non_admin_writable(path, win32security)
        return PathSecurity(
            exists=True,
            is_reparse=is_reparse,
            owner_sid=owner_sid,
            non_admin_writable=non_admin_writable,
        )

    @staticmethod
    def _read_owner_sid(path: Path, win32security: Any) -> str | None:
        try:
            sd = win32security.GetFileSecurity(str(path), win32security.OWNER_SECURITY_INFORMATION)
            owner = sd.GetSecurityDescriptorOwner()
            return None if owner is None else str(win32security.ConvertSidToStringSid(owner))
        except Exception:
            return None

    @staticmethod
    def _is_non_admin_writable(path: Path, win32security: Any) -> bool:
        try:
            sd = win32security.GetFileSecurity(str(path), win32security.DACL_SECURITY_INFORMATION)
            dacl = sd.GetSecurityDescriptorDacl()
        except Exception:
            return True  # Fail-closed when DACL cannot be read.
        if dacl is None:
            return True
        for idx in range(dacl.GetAceCount()):
            (ace_type, flags), mask, sid = dacl.GetAce(idx)
            if ace_type == win32security.ACCESS_DENIED_ACE_TYPE or int(flags) & _INHERIT_ONLY_ACE:
                continue
            if ace_type != win32security.ACCESS_ALLOWED_ACE_TYPE:
                return True
            sid_str = str(win32security.ConvertSidToStringSid(sid))
            if sid_str not in TRUSTED_OWNER_SIDS and (int(mask) & _WRITE_ACCESS_MASK):
                return True
        return False

    def harden_data_dir(self, path: Path) -> None:
        try:
            with self._acl_privileges():
                if self._get_file_attributes(path) is None:
                    path.mkdir(parents=True, exist_ok=True)
                self._harden_tree_top_down(
                    path,
                    owner_sid=SID_ADMINISTRATORS,
                    allowed_sids=(SID_SYSTEM, SID_ADMINISTRATORS),
                )
        except SetupHostError:
            raise
        except Exception as exc:
            raise SetupHostError("acl_harden_failed") from exc

    def lock_secrets_dir(self, path: Path) -> None:
        try:
            with self._acl_privileges():
                # Lock children before the parent directory so Administrators can still traverse.
                for item in reversed(self._walk_no_reparse(path)):
                    self._set_owner_then_dacl(item, owner_sid=SID_SYSTEM, allowed_sids=(SID_SYSTEM,))
        except SetupHostError:
            raise
        except Exception as exc:
            raise SetupHostError("acl_lock_secrets_failed") from exc

    def prepare_dir_for_delete(self, path: Path) -> None:
        try:
            with self._acl_privileges():
                self._harden_tree_top_down(
                    path,
                    owner_sid=SID_ADMINISTRATORS,
                    allowed_sids=(SID_SYSTEM, SID_ADMINISTRATORS),
                )
        except SetupHostError:
            raise
        except Exception as exc:
            raise SetupHostError("acl_prepare_delete_failed") from exc

    def remove_tree_safe(self, path: Path) -> None:
        try:
            items = self._walk_no_reparse(path)
            for item in reversed(items):
                if item.is_dir():
                    item.rmdir()
                else:
                    item.unlink(missing_ok=True)
        except SetupHostError:
            raise
        except Exception as exc:
            raise SetupHostError("remove_tree_failed") from exc

    def query_service(self, name: str) -> ServiceInfo:
        pywintypes = self._mod("pywintypes")
        win32service = self._mod("win32service")

        scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
        try:
            try:
                svc = win32service.OpenService(
                    scm, name, win32service.SERVICE_QUERY_CONFIG | win32service.SERVICE_QUERY_STATUS
                )
            except pywintypes.error as exc:
                if exc.winerror == _ERROR_SERVICE_DOES_NOT_EXIST:
                    return ServiceInfo(exists=False)
                if exc.winerror == _ERROR_SERVICE_MARKED_FOR_DELETE:
                    return ServiceInfo(exists=True, state="DELETE_PENDING")
                raise SetupHostError("scm_query_failed") from exc
            try:
                return self._read_service_info(svc, win32service)
            except pywintypes.error as exc:
                if exc.winerror == _ERROR_SERVICE_MARKED_FOR_DELETE:
                    return ServiceInfo(exists=True, state="DELETE_PENDING")
                raise SetupHostError("scm_query_failed") from exc
            finally:
                win32service.CloseServiceHandle(svc)
        finally:
            win32service.CloseServiceHandle(scm)

    @staticmethod
    def _read_service_info(svc: object, win32service: Any) -> ServiceInfo:
        cfg = win32service.QueryServiceConfig(svc)
        status = win32service.QueryServiceStatusEx(svc)
        failure = win32service.QueryServiceConfig2(svc, win32service.SERVICE_CONFIG_FAILURE_ACTIONS)
        flag = bool(win32service.QueryServiceConfig2(svc, win32service.SERVICE_CONFIG_FAILURE_ACTIONS_FLAG))
        actions = tuple((int(a), int(d)) for a, d in (failure.get("Actions") or ()))
        pid = int(status.get("ProcessId", 0)) or None
        return ServiceInfo(
            exists=True,
            bin_path=str(cfg[3]),
            state=_service_state_name(int(status["CurrentState"]), win32service),
            pid=pid,
            start_type=_start_type_name(int(cfg[1]), win32service),
            failure_actions=actions,
            failure_reset_sec=int(failure.get("ResetPeriod", 0)),
            failure_flag=flag,
        )

    def clear_failure_actions(self, name: str) -> None:
        win32service = self._mod("win32service")

        scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
        try:
            svc = win32service.OpenService(scm, name, win32service.SERVICE_CHANGE_CONFIG | win32service.SERVICE_START)
            try:
                # Win32 ignores an empty Actions tuple; pass an explicit SC_ACTION_NONE entry.
                win32service.ChangeServiceConfig2(
                    svc,
                    win32service.SERVICE_CONFIG_FAILURE_ACTIONS,
                    {
                        "ResetPeriod": 0,
                        "RebootMsg": None,
                        "Command": None,
                        "Actions": ((win32service.SC_ACTION_NONE, 0),),
                    },
                )
                win32service.ChangeServiceConfig2(svc, win32service.SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, False)
            finally:
                win32service.CloseServiceHandle(svc)
        except Exception as exc:
            raise SetupHostError("scm_clear_failure_failed") from exc
        finally:
            win32service.CloseServiceHandle(scm)

    def set_service_disabled(self, name: str) -> None:
        win32service = self._mod("win32service")

        scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
        try:
            svc = win32service.OpenService(scm, name, win32service.SERVICE_CHANGE_CONFIG)
            try:
                win32service.ChangeServiceConfig(
                    svc,
                    win32service.SERVICE_NO_CHANGE,
                    win32service.SERVICE_DISABLED,
                    win32service.SERVICE_NO_CHANGE,
                    None,
                    None,
                    0,
                    None,
                    None,
                    None,
                    None,
                )
            finally:
                win32service.CloseServiceHandle(svc)
        except Exception as exc:
            raise SetupHostError("scm_disable_failed") from exc
        finally:
            win32service.CloseServiceHandle(scm)

    def stop_service(self, name: str, *, timeout_sec: float = 30.0) -> None:
        pywintypes = self._mod("pywintypes")
        win32service = self._mod("win32service")

        deadline = self._monotonic() + timeout_sec
        exit_handle: object | None = None
        try:
            scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
            try:
                svc = win32service.OpenService(scm, name, win32service.SERVICE_STOP | win32service.SERVICE_QUERY_STATUS)
                try:
                    status = win32service.QueryServiceStatusEx(svc)
                    exit_handle = self._open_exit_handle(int(status.get("ProcessId", 0)))  # before STOP is sent
                    self._request_and_wait_stop(svc, int(status["CurrentState"]), win32service, pywintypes, deadline)
                finally:
                    win32service.CloseServiceHandle(svc)
            except SetupHostError:
                raise
            except Exception as exc:
                raise SetupHostError("service_stop_failed") from exc
            finally:
                win32service.CloseServiceHandle(scm)
            self._wait_exit_handle(exit_handle, max(0.0, deadline - self._monotonic()))
        finally:
            if exit_handle is not None:
                self._mod("win32api").CloseHandle(exit_handle)

    def _request_and_wait_stop(
        self, svc: object, state: int, win32service: Any, pywintypes: Any, deadline: float
    ) -> None:
        """Send STOP unless already STOP_PENDING, ignore 1061/1062, and wait for STOPPED."""
        if state == win32service.SERVICE_STOPPED:
            return
        if state != win32service.SERVICE_STOP_PENDING:
            try:
                win32service.ControlService(svc, win32service.SERVICE_CONTROL_STOP)
            except pywintypes.error as exc:
                if exc.winerror not in (_ERROR_SERVICE_CANNOT_ACCEPT_CTRL, _ERROR_SERVICE_NOT_ACTIVE):
                    raise
        while win32service.QueryServiceStatusEx(svc)["CurrentState"] != win32service.SERVICE_STOPPED:
            if self._monotonic() >= deadline:
                raise SetupHostError("service_stop_timeout")
            self._sleep(0.25)

    def stop_tray_processes(self, expected_exe: Path) -> int:
        ps = self._psutil
        target = normalize_bin_path(str(expected_exe))
        stopped = 0
        for proc in ps.process_iter(["pid", "exe"]):
            try:
                exe = proc.info.get("exe")
                if exe and normalize_bin_path(str(exe)) == target:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5.0)
                    except ps.TimeoutExpired:
                        proc.kill()
                        with contextlib.suppress(ps.TimeoutExpired):
                            proc.wait(timeout=5.0)
                    stopped += 1
            except (ps.NoSuchProcess, ps.AccessDenied):
                continue
        return stopped

    def install_or_update_service(
        self,
        name: str,
        bin_path: Path,
        display_name: str,
        description: str,
    ) -> None:
        win32service = self._mod("win32service")

        scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_ALL_ACCESS)
        try:
            svc = self._open_or_create_service(scm, name, f'"{bin_path}"', display_name)
            try:
                self._apply_service_metadata(svc, description, win32service)
            finally:
                win32service.CloseServiceHandle(svc)
        except SetupHostError:
            raise
        except Exception as exc:
            raise SetupHostError("scm_register_failed") from exc
        finally:
            win32service.CloseServiceHandle(scm)
        self._verify_service_config(name)

    def _open_or_create_service(self, scm: object, name: str, quoted_bin: str, display_name: str) -> object:
        """Update an existing service in place (avoiding DELETE_PENDING) or create a new one."""
        pywintypes = self._mod("pywintypes")
        win32service = self._mod("win32service")

        try:
            svc = win32service.OpenService(scm, name, win32service.SERVICE_ALL_ACCESS)
            win32service.ChangeServiceConfig(
                svc,
                win32service.SERVICE_WIN32_OWN_PROCESS,
                win32service.SERVICE_AUTO_START,
                win32service.SERVICE_ERROR_NORMAL,
                quoted_bin,
                None,
                0,
                None,
                None,
                None,
                display_name,
            )
            return svc
        except pywintypes.error as exc:
            if exc.winerror != _ERROR_SERVICE_DOES_NOT_EXIST:
                raise SetupHostError("scm_register_failed") from exc
        return win32service.CreateService(
            scm,
            name,
            display_name,
            win32service.SERVICE_ALL_ACCESS,
            win32service.SERVICE_WIN32_OWN_PROCESS,
            win32service.SERVICE_AUTO_START,
            win32service.SERVICE_ERROR_NORMAL,
            quoted_bin,
            None,
            0,
            None,
            None,
            None,
        )

    @staticmethod
    def _apply_service_metadata(svc: object, description: str, win32service: Any) -> None:
        win32service.ChangeServiceConfig2(svc, win32service.SERVICE_CONFIG_DESCRIPTION, description)
        win32service.ChangeServiceConfig2(
            svc,
            win32service.SERVICE_CONFIG_FAILURE_ACTIONS,
            {
                "ResetPeriod": EXPECTED_RECOVERY_RESET_SEC,
                "RebootMsg": None,
                "Command": None,
                "Actions": EXPECTED_RECOVERY_ACTIONS,
            },
        )
        win32service.ChangeServiceConfig2(svc, win32service.SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, True)

    def _verify_service_config(self, name: str) -> None:
        info = self.query_service(name)
        if (
            not info.exists
            or info.start_type != "auto"
            or info.failure_actions != EXPECTED_RECOVERY_ACTIONS
            or info.failure_reset_sec != EXPECTED_RECOVERY_RESET_SEC
            or not info.failure_flag
        ):
            raise SetupHostError("scm_readback_mismatch")

    def start_service(self, name: str, *, timeout_sec: float = 30.0) -> None:
        pywintypes = self._mod("pywintypes")
        win32service = self._mod("win32service")

        deadline = self._monotonic() + timeout_sec
        scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
        try:
            svc = win32service.OpenService(scm, name, win32service.SERVICE_START | win32service.SERVICE_QUERY_STATUS)
            try:
                try:
                    win32service.StartService(svc, None)
                except pywintypes.error as exc:
                    if exc.winerror != _ERROR_SERVICE_ALREADY_RUNNING:
                        raise SetupHostError("service_start_failed") from exc
                while win32service.QueryServiceStatusEx(svc)["CurrentState"] != win32service.SERVICE_RUNNING:
                    if self._monotonic() >= deadline:
                        raise SetupHostError("service_start_timeout")
                    self._sleep(0.25)
            finally:
                win32service.CloseServiceHandle(svc)
        except SetupHostError:
            raise
        except Exception as exc:
            raise SetupHostError("service_start_failed") from exc
        finally:
            win32service.CloseServiceHandle(scm)

    def delete_service(self, name: str, *, timeout_sec: float = 30.0) -> None:
        pywintypes = self._mod("pywintypes")
        win32con = self._mod("win32con")
        win32service = self._mod("win32service")

        deadline = self._monotonic() + timeout_sec
        scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
        try:
            self._request_delete(scm, name, win32service, win32con, pywintypes)
        except Exception as exc:
            raise SetupHostError("service_delete_failed") from exc
        finally:
            win32service.CloseServiceHandle(scm)
        while self.query_service(name).exists:
            if self._monotonic() >= deadline:
                raise SetupHostError("service_delete_timeout")
            self._sleep(0.25)

    @staticmethod
    def _request_delete(scm: object, name: str, win32service: Any, win32con: Any, pywintypes: Any) -> None:
        """Ask the SCM to delete `name`; a service already marked for deletion (1072) is fine, just wait for it."""
        try:
            svc = win32service.OpenService(scm, name, win32con.DELETE)
        except pywintypes.error as exc:
            if exc.winerror == _ERROR_SERVICE_MARKED_FOR_DELETE:
                return
            raise
        try:
            win32service.DeleteService(svc)
        except pywintypes.error as exc:
            if exc.winerror != _ERROR_SERVICE_MARKED_FOR_DELETE:
                raise
        finally:
            win32service.CloseServiceHandle(svc)

    def read_hide_fast_user_switching(self) -> RegistryValue:
        winreg = self._mod("winreg")

        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE, _POLICY_SYSTEM_KEY, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY
            ) as key:
                data, reg_type = winreg.QueryValueEx(key, _HIDE_FUS_VALUE)
                return RegistryValue(exists=True, reg_type=int(reg_type), data=data)
        except FileNotFoundError:
            return RegistryValue(exists=False)
        except OSError as exc:
            raise SetupHostError("registry_read_failed") from exc

    def write_hide_fast_user_switching(self, reg_type: int, data: int | str) -> None:
        winreg = self._mod("winreg")

        try:
            with winreg.CreateKeyEx(
                winreg.HKEY_LOCAL_MACHINE, _POLICY_SYSTEM_KEY, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY
            ) as key:
                winreg.SetValueEx(key, _HIDE_FUS_VALUE, 0, reg_type, data)
        except OSError as exc:
            raise SetupHostError("registry_write_failed") from exc

    def delete_hide_fast_user_switching(self) -> None:
        winreg = self._mod("winreg")

        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE, _POLICY_SYSTEM_KEY, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY
            ) as key:
                winreg.DeleteValue(key, _HIDE_FUS_VALUE)
        except FileNotFoundError:
            return
        except OSError as exc:
            raise SetupHostError("registry_delete_failed") from exc

    def remove_ogk_firewall_rules(self) -> int:
        try:
            proc = subprocess.run(  # noqa: S603
                [_powershell_path(), "-NoProfile", "-NonInteractive", "-Command", _REMOVE_FIREWALL_PS],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        except Exception as exc:
            raise SetupHostError("firewall_remove_failed") from exc
        if proc.returncode != 0:
            raise SetupHostError("firewall_remove_failed")
        output = proc.stdout.strip()
        return int(output) if output.isdigit() else 0

    def verify_dns_lookup(self, hostname: str) -> bool:
        try:
            socket.getaddrinfo(hostname, None)
            return True
        except OSError:
            return False

    def list_user_profile_dirs(self) -> list[Path]:
        winreg = self._mod("winreg")

        profiles: list[Path] = []
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE, _PROFILE_LIST_KEY, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY
            ) as root:
                index = 0
                while True:
                    try:
                        sid = winreg.EnumKey(root, index)
                    except OSError:
                        break
                    index += 1
                    if sid in _SYSTEM_PROFILE_SIDS:
                        continue
                    with winreg.OpenKey(root, sid, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as sub:
                        try:
                            raw_path, _ = winreg.QueryValueEx(sub, "ProfileImagePath")
                        except FileNotFoundError:
                            continue
                        if isinstance(raw_path, str) and raw_path.strip():
                            profiles.append(Path(os.path.expandvars(raw_path)))
        except OSError as exc:
            raise SetupHostError("profile_list_failed") from exc
        return profiles
