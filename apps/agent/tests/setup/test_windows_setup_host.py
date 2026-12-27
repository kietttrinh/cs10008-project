"""Unit tests for `WindowsSetupHost` using fake pywin32/ctypes/psutil modules (T-060).

These tests run on macOS/Linux without pywin32 by injecting lightweight fake modules
into `WindowsSetupHost`, pinning exact Win32/pywin32 call shapes and error handling.

Owner: SV-Client · Task: T-060
"""

from __future__ import annotations

import ctypes
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import psutil
import pytest
from ogk_agent.platform.setup_ports import (
    SID_ADMINISTRATORS,
    SID_SYSTEM,
    SetupHostError,
)
from ogk_agent.platform.windows.setup_host import WindowsSetupHost


class _FakeWinError(Exception):
    """Mimics `pywintypes.error` with a `.winerror` attribute."""

    def __init__(self, winerror: int, func: str = "", msg: str = "") -> None:
        self.winerror = winerror
        super().__init__(winerror, func, msg)


def _fake_pywintypes() -> SimpleNamespace:
    return SimpleNamespace(error=_FakeWinError)


def _fake_ctypes(
    attrs_by_path: dict[str, tuple[int, int]],
) -> tuple[SimpleNamespace, dict[str, Any]]:
    """Build a fake `ctypes` module recording `restype` and returning configured attributes.

    `attrs_by_path` maps a path string to `(raw_uint32_return, last_error_code)`.
    """
    state: dict[str, Any] = {"restype": None, "last_error": 0}

    class _FakeGetFileAttributesW:
        @property
        def restype(self) -> Any:
            return state["restype"]

        @restype.setter
        def restype(self, value: Any) -> None:
            state["restype"] = value

        def __call__(self, path_str: str) -> int:
            raw, err = attrs_by_path.get(path_str, (0xFFFFFFFF, 2))
            state["last_error"] = err
            # Mimic ctypes default c_int (signed 32-bit) when restype was not set to c_uint32.
            if state["restype"] is not ctypes.c_uint32 and raw >= 0x80000000:
                return raw - 0x100000000
            return raw

    kernel32 = SimpleNamespace(GetFileAttributesW=_FakeGetFileAttributesW())

    def _win_dll(name: str, *, use_last_error: bool = False) -> SimpleNamespace:
        assert name.lower() == "kernel32"
        assert use_last_error is True
        return kernel32

    mod = SimpleNamespace(
        c_uint32=ctypes.c_uint32,
        c_wchar_p=ctypes.c_wchar_p,
        WinDLL=_win_dll,
        windll=SimpleNamespace(kernel32=kernel32),
        get_last_error=lambda: state["last_error"],
        set_last_error=lambda code: state.__setitem__("last_error", code),
    )
    return mod, state


# ---------------------------------------------------------------- Item 1: NetUserGetLocalGroups


def test_t060_child_account_status_pins_3_arg_netusergetlocalgroups() -> None:
    """`NetUserGetLocalGroups` must be called with 3 args: (None, account, LG_INCLUDE_INDIRECT)."""
    lg_include_indirect = 1
    calls: list[tuple[object, ...]] = []
    membership = {
        "kid": ["Users"],
        "parent": ["Users", "Administrators"],
        "nested_admin": ["PowerUsers", "Administrators"],
    }

    def fake_get_local_groups(server: object, user: str, flags: int) -> list[str]:
        calls.append((server, user, flags))
        assert server is None
        assert flags == lg_include_indirect
        if user not in membership:
            raise _FakeWinError(2221, "NetUserGetLocalGroups", "User not found")
        return list(membership[user])

    win32net = SimpleNamespace(NetUserGetLocalGroups=fake_get_local_groups)
    win32netcon = SimpleNamespace(LG_INCLUDE_INDIRECT=lg_include_indirect)
    win32security = SimpleNamespace(
        ConvertStringSidToSid=lambda s: f"SID({s})",
        LookupAccountSid=lambda _srv, sid: ("Administrators", "BUILTIN", 4),
    )

    host = WindowsSetupHost(
        win32net=win32net,
        win32netcon=win32netcon,
        win32security=win32security,
        pywintypes=_fake_pywintypes(),
    )
    assert host.child_account_status("kid") == "standard"
    assert host.child_account_status("parent") == "admin"
    assert host.child_account_status("nested_admin") == "admin"
    assert host.child_account_status("ghost") == "not_found"
    assert len(calls) == 4


# ---------------------------------------------------------------- Item 2: GetFileAttributesW


def test_t060_get_file_attributes_missing_and_error_handling(tmp_path: Path) -> None:
    """Missing paths (error 2/3) map to exists=False; other errors raise SetupHostError."""
    missing_2 = tmp_path / "missing2"
    missing_3 = tmp_path / "missing3" / "child"
    denied = tmp_path / "denied"

    fake_ct, ct_state = _fake_ctypes(
        {
            str(missing_2): (0xFFFFFFFF, 2),
            str(missing_3): (0xFFFFFFFF, 3),
            str(denied): (0xFFFFFFFF, 5),
        }
    )
    win32security = SimpleNamespace()
    host = WindowsSetupHost(ctypes_mod=fake_ct, win32security=win32security)

    sec_2 = host.inspect_path(missing_2)
    assert ct_state["restype"] is ctypes.c_uint32
    assert sec_2.exists is False
    assert sec_2.is_reparse is False

    sec_3 = host.inspect_path(missing_3)
    assert sec_3.exists is False
    assert sec_3.is_reparse is False

    with pytest.raises(SetupHostError):
        host.inspect_path(denied)


# ---------------------------------------------------------------- Item 4: Privileges & top-down ACLs


class _FakeAcl:
    def __init__(self) -> None:
        self.aces: list[tuple[int, int, str]] = []

    def AddAccessAllowedAceEx(self, rev: int, flags: int, mask: int, sid: str) -> None:
        self.aces.append((flags, mask, sid))


def _make_acl_fakes(
    *,
    last_error_on_adjust: int = 0,
) -> dict[str, Any]:
    """Create fake `win32security`, `win32api`, `ntsecuritycon`, and state tracker for ACL tests."""
    state: dict[str, Any] = {
        "enabled_privs": set(),
        "priv_ops": [],
        "owners": {},
        "dacls": {},
        "sec_ops": [],
        "last_error": 0,
        "closed_handles": [],
    }
    luid_map = {
        "SeRestorePrivilege": 101,
        "SeTakeOwnershipPrivilege": 102,
        "SeBackupPrivilege": 103,
    }
    luid_to_name = {v: k for k, v in luid_map.items()}

    def open_process_token(proc: object, access: int) -> str:
        state["priv_ops"].append(("open_token", access))
        return "TOKEN_HANDLE"

    def lookup_privilege_value(system: object, name: str) -> int:
        assert system is None
        return luid_map[name]

    def adjust_token_privileges(
        token: object, disable_all: bool, new_state: list[tuple[int, int]]
    ) -> list[tuple[int, int]]:
        assert token == "TOKEN_HANDLE"
        assert disable_all is False
        previous: list[tuple[int, int]] = []
        for luid, attrs in new_state:
            name = luid_to_name[luid]
            was_enabled = 2 if name in state["enabled_privs"] else 0
            previous.append((luid, was_enabled))
            if attrs == 2:
                state["enabled_privs"].add(name)
            else:
                state["enabled_privs"].discard(name)
        state["priv_ops"].append(("adjust", list(new_state)))
        state["last_error"] = last_error_on_adjust if any(a == 2 for _, a in new_state) else 0
        return previous

    def set_named_security_info(
        path_str: str,
        obj_type: int,
        info: int,
        owner: str | None,
        group: object,
        dacl: _FakeAcl | None,
        sacl: object,
    ) -> None:
        assert obj_type == 1
        state["sec_ops"].append((path_str, info, owner, None if dacl is None else [a[2] for a in dacl.aces]))
        if owner is not None:
            if owner == SID_SYSTEM and "SeRestorePrivilege" not in state["enabled_privs"]:
                raise PermissionError("SeRestorePrivilege required to set owner to SYSTEM")
            if owner == SID_ADMINISTRATORS and "SeTakeOwnershipPrivilege" not in state["enabled_privs"]:
                raise PermissionError("SeTakeOwnershipPrivilege required to take ownership")
            state["owners"][path_str] = owner
        if dacl is not None:
            state["dacls"][path_str] = tuple(a[2] for a in dacl.aces)

    win32security = SimpleNamespace(
        ACL=_FakeAcl,
        ACL_REVISION=2,
        OBJECT_INHERIT_ACE=1,
        CONTAINER_INHERIT_ACE=2,
        SE_FILE_OBJECT=1,
        OWNER_SECURITY_INFORMATION=1,
        DACL_SECURITY_INFORMATION=4,
        PROTECTED_DACL_SECURITY_INFORMATION=0x80000000,
        TOKEN_ADJUST_PRIVILEGES=0x20,
        TOKEN_QUERY=0x08,
        SE_PRIVILEGE_ENABLED=2,
        ConvertStringSidToSid=lambda s: s,
        OpenProcessToken=open_process_token,
        LookupPrivilegeValue=lookup_privilege_value,
        AdjustTokenPrivileges=adjust_token_privileges,
        SetNamedSecurityInfo=set_named_security_info,
    )
    win32api = SimpleNamespace(
        GetCurrentProcess=lambda: "CURRENT_PROC",
        GetLastError=lambda: state["last_error"],
        CloseHandle=lambda h: state["closed_handles"].append(h),
    )
    ntsecuritycon = SimpleNamespace(FILE_ALL_ACCESS=0x1F01FF)
    return {
        "state": state,
        "win32security": win32security,
        "win32api": win32api,
        "ntsecuritycon": ntsecuritycon,
    }


def test_t060_acl_privileges_error_1300_raises_and_restores(tmp_path: Path) -> None:
    """Error 1300 (ERROR_NOT_ALL_ASSIGNED) from AdjustTokenPrivileges raises SetupHostError."""
    fakes = _make_acl_fakes(last_error_on_adjust=1300)
    fake_ct, _ = _fake_ctypes({str(tmp_path): (0x10, 0)})
    host = WindowsSetupHost(
        win32security=fakes["win32security"],
        win32api=fakes["win32api"],
        ntsecuritycon=fakes["ntsecuritycon"],
        ctypes_mod=fake_ct,
    )
    with pytest.raises(SetupHostError, match="privilege"):
        host.harden_data_dir(tmp_path)
    assert fakes["state"]["enabled_privs"] == set()
    assert "TOKEN_HANDLE" in fakes["state"]["closed_handles"]


def test_t060_top_down_harden_and_delete_succeed_on_system_only_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Walking a SYSTEM-only `secrets` dir raises PermissionError unless ownership+DACL are set first."""
    data_dir = tmp_path / "OGK"
    secrets_dir = data_dir / "secrets"
    secrets_dir.mkdir(parents=True)
    token_file = secrets_dir / "refresh_token.dpapi"
    token_file.write_bytes(b"sealed")

    fakes = _make_acl_fakes()
    state = fakes["state"]
    # Simulate a previous install that left `secrets` owned by SYSTEM with SYSTEM-only DACL.
    state["owners"][str(secrets_dir)] = SID_SYSTEM
    state["dacls"][str(secrets_dir)] = (SID_SYSTEM,)

    attrs = {
        str(data_dir): (0x10, 0),
        str(secrets_dir): (0x10, 0),
        str(token_file): (0x20, 0),
    }
    fake_ct, _ = _fake_ctypes(attrs)

    real_scandir = __import__("os").scandir

    def guarded_scandir(path: object) -> Any:
        p = str(path)
        if state["dacls"].get(p) == (SID_SYSTEM,):
            raise PermissionError("Access is denied on SYSTEM-only secrets dir")
        return real_scandir(path)

    monkeypatch.setattr("ogk_agent.platform.windows.setup_host.os.scandir", guarded_scandir)

    host = WindowsSetupHost(
        win32security=fakes["win32security"],
        win32api=fakes["win32api"],
        ntsecuritycon=fakes["ntsecuritycon"],
        ctypes_mod=fake_ct,
    )

    # Re-run apply: harden_data_dir must take ownership + open `secrets` BEFORE scandir.
    host.harden_data_dir(data_dir)
    assert state["owners"][str(secrets_dir)] == SID_ADMINISTRATORS
    assert state["dacls"][str(secrets_dir)] == (SID_SYSTEM, SID_ADMINISTRATORS)
    assert state["enabled_privs"] == set()

    # Re-lock `secrets` to SYSTEM-only (requires SeRestorePrivilege).
    host.lock_secrets_dir(secrets_dir)
    assert state["owners"][str(secrets_dir)] == SID_SYSTEM
    assert state["dacls"][str(secrets_dir)] == (SID_SYSTEM,)
    assert state["owners"][str(token_file)] == SID_SYSTEM
    assert state["enabled_privs"] == set()

    # Remove: prepare_dir_for_delete must take ownership + open `secrets` BEFORE scandir.
    host.prepare_dir_for_delete(data_dir)
    assert state["owners"][str(secrets_dir)] == SID_ADMINISTRATORS
    assert state["dacls"][str(secrets_dir)] == (SID_SYSTEM, SID_ADMINISTRATORS)
    assert state["enabled_privs"] == set()


# ---------------------------------------------------------------- Item 5: win32con.DELETE & 1072


def test_t060_delete_service_uses_win32con_delete_and_waits_out_1072() -> None:
    """`delete_service` uses `win32con.DELETE` and `query_service` maps error 1072 to DELETE_PENDING."""
    open_calls: list[int] = []
    query_responses: list[int] = [1072, 1072, 1060]

    def open_service(scm: object, name: str, access: int) -> str:
        open_calls.append(access)
        if access == 0x00010000:
            return "SVC_DEL"
        # query_service calls OpenService with QUERY_CONFIG | QUERY_STATUS
        err = query_responses.pop(0)
        raise _FakeWinError(err, "OpenService", "service state")

    # Deliberately omit `DELETE` from win32service to prove win32con.DELETE is used.
    win32service = SimpleNamespace(
        SC_MANAGER_CONNECT=1,
        SERVICE_QUERY_CONFIG=1,
        SERVICE_QUERY_STATUS=4,
        OpenSCManager=lambda _m, _d, _a: "SCM",
        OpenService=open_service,
        DeleteService=lambda _svc: None,
        CloseServiceHandle=lambda _h: None,
    )
    win32con = SimpleNamespace(DELETE=0x00010000)

    host = WindowsSetupHost(
        win32service=win32service,
        win32con=win32con,
        pywintypes=_fake_pywintypes(),
        sleep=lambda _s: None,
    )

    # First verify query_service directly maps 1072 -> ServiceInfo(exists=True, state="DELETE_PENDING").
    info = host.query_service("OGKService")
    assert info.exists is True
    assert info.state == "DELETE_PENDING"

    # Now delete_service uses win32con.DELETE and polls through 1072 until 1060.
    host.delete_service("OGKService", timeout_sec=5.0)
    assert 0x00010000 in open_calls
    assert query_responses == []


# ---------------------------------------------------------------- Item 8: clear_failure_actions


def test_t060_clear_failure_actions_passes_sc_action_none() -> None:
    """`clear_failure_actions` must pass `((SC_ACTION_NONE, 0),)`, not empty `()`."""
    recorded: list[tuple[int, object]] = []
    win32service = SimpleNamespace(
        SC_MANAGER_CONNECT=1,
        SERVICE_CHANGE_CONFIG=2,
        SERVICE_START=16,
        SERVICE_CONFIG_FAILURE_ACTIONS=2,
        SERVICE_CONFIG_FAILURE_ACTIONS_FLAG=4,
        SC_ACTION_NONE=0,
        OpenSCManager=lambda _m, _d, _a: "SCM",
        OpenService=lambda _scm, _name, _acc: "SVC",
        ChangeServiceConfig2=lambda _svc, level, value: recorded.append((level, value)),
        CloseServiceHandle=lambda _h: None,
    )
    host = WindowsSetupHost(win32service=win32service)
    host.clear_failure_actions("OGKService")

    failure_cfg = next(val for lvl, val in recorded if lvl == 2)
    assert isinstance(failure_cfg, dict)
    assert failure_cfg["Actions"] == ((0, 0),)


# ---------------------------------------------------------------- Item 9: stop_service STOP_PENDING / 1061 / 1062


@pytest.mark.parametrize("case", ["already_stop_pending", "err_1061", "err_1062"])
def test_t060_stop_service_handles_stop_pending_and_1061_1062(case: str) -> None:
    """Do not send STOP when already STOP_PENDING; ignore 1061/1062 and wait for STOPPED."""
    control_calls: list[int] = []
    if case == "already_stop_pending":
        states = [3, 3, 1]  # STOP_PENDING -> STOP_PENDING -> STOPPED
    else:
        states = [4, 3, 1]  # RUNNING -> STOP_PENDING -> STOPPED

    def query_status(_svc: object) -> dict[str, int]:
        st = states.pop(0) if len(states) > 1 else states[0]
        return {"CurrentState": st, "ProcessId": 0}

    def control_service(_svc: object, ctrl: int) -> None:
        control_calls.append(ctrl)
        if case == "err_1061":
            raise _FakeWinError(1061, "ControlService", "cannot accept control")
        if case == "err_1062":
            raise _FakeWinError(1062, "ControlService", "not active")

    win32service = SimpleNamespace(
        SC_MANAGER_CONNECT=1,
        SERVICE_STOP=32,
        SERVICE_QUERY_STATUS=4,
        SERVICE_STOPPED=1,
        SERVICE_STOP_PENDING=3,
        SERVICE_RUNNING=4,
        SERVICE_CONTROL_STOP=1,
        OpenSCManager=lambda _m, _d, _a: "SCM",
        OpenService=lambda _scm, _name, _acc: "SVC",
        QueryServiceStatusEx=query_status,
        ControlService=control_service,
        CloseServiceHandle=lambda _h: None,
    )
    host = WindowsSetupHost(
        win32service=win32service,
        pywintypes=_fake_pywintypes(),
        sleep=lambda _s: None,
    )
    host.stop_service("OGKService", timeout_sec=5.0)
    if case == "already_stop_pending":
        assert control_calls == []
    else:
        assert control_calls == [1]


# ---------------------------------------------------------------- Item 10: stop_tray_processes


def test_t060_stop_tray_processes_kills_on_timeout(tmp_path: Path) -> None:
    """When `proc.wait()` times out after `terminate()`, call `proc.kill()` and wait again."""
    tray_exe = tmp_path / "ogk-tray.exe"
    events: list[str] = []

    class _StubbornProc:
        def __init__(self) -> None:
            self.info = {"pid": 777, "exe": str(tray_exe)}

        def terminate(self) -> None:
            events.append("terminate")

        def kill(self) -> None:
            events.append("kill")

        def wait(self, timeout: float = 0) -> None:
            events.append("wait")
            if events.count("wait") == 1:
                raise psutil.TimeoutExpired(timeout, pid=777)

    fake_psutil = SimpleNamespace(
        TimeoutExpired=psutil.TimeoutExpired,
        NoSuchProcess=psutil.NoSuchProcess,
        AccessDenied=psutil.AccessDenied,
        process_iter=lambda _attrs: [_StubbornProc()],
    )
    host = WindowsSetupHost(psutil_mod=fake_psutil)
    assert host.stop_tray_processes(tray_exe) == 1
    assert events == ["terminate", "wait", "kill", "wait"]


# ---------------------------------------------------------------- Review round 2


def test_t060_firewall_cleanup_calls_powershell_by_full_system32_path(monkeypatch: pytest.MonkeyPatch) -> None:
    """Item 6: a `PATH` lookup could run a planted powershell.exe as Administrator; use the fixed path."""
    seen: list[list[str]] = []

    def fake_run(args: list[str], **_kwargs: Any) -> SimpleNamespace:
        seen.append(list(args))
        return SimpleNamespace(returncode=0, stdout="3\n")

    monkeypatch.setenv("SystemRoot", r"C:\Windows")
    monkeypatch.setattr("ogk_agent.platform.windows.setup_host.subprocess.run", fake_run)

    assert WindowsSetupHost().remove_ogk_firewall_rules() == 3
    assert seen[0][0] == r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"


def _dacl_security(aces: list[tuple[tuple[int, int], int, str]]) -> SimpleNamespace:
    """Fake `win32security` whose file DACL holds `aces` as `((type, flags), mask, sid)` tuples."""
    dacl = SimpleNamespace(GetAceCount=lambda: len(aces), GetAce=lambda index: aces[index])
    descriptor = SimpleNamespace(GetSecurityDescriptorDacl=lambda: dacl)
    return SimpleNamespace(
        DACL_SECURITY_INFORMATION=4,
        ACCESS_ALLOWED_ACE_TYPE=0,
        ACCESS_DENIED_ACE_TYPE=1,
        GetFileSecurity=lambda _path, _info: descriptor,
        ConvertSidToStringSid=lambda sid: sid,
    )


_GENERIC_ALL = 0x10000000
_CREATOR_OWNER = "S-1-3-0"


def test_t060_inherit_only_creator_owner_ace_is_not_a_writer(tmp_path: Path) -> None:
    """Item 2: an inherit-only ACE grants nothing on the folder itself, only on files created inside it."""
    inherit_only = 0x08
    security = _dacl_security(
        [
            ((0, 0), 0x1F01FF, SID_SYSTEM),
            ((0, 0), 0x1F01FF, SID_ADMINISTRATORS),
            ((0, 0x03 | inherit_only), _GENERIC_ALL, _CREATOR_OWNER),
        ]
    )
    assert WindowsSetupHost._is_non_admin_writable(tmp_path, security) is False


def test_t060_creator_owner_ace_without_inherit_only_flag_is_a_writer(tmp_path: Path) -> None:
    """The counter case: the same ACE applied to the folder itself does let a non-admin write."""
    security = _dacl_security([((0, 0x03), _GENERIC_ALL, _CREATOR_OWNER)])
    assert WindowsSetupHost._is_non_admin_writable(tmp_path, security) is True


def _stop_fakes(
    *,
    open_process: Any,
    wait_result: int = 0,
    events: list[str] | None = None,
) -> dict[str, Any]:
    """Fake pywin32 modules for `stop_service` of a RUNNING service with pid 4242; `events` records the call order."""
    log = events if events is not None else []
    states = [4, 3, 1]  # RUNNING (first query for the pid), then STOP_PENDING, then STOPPED

    def query_status(_svc: object) -> dict[str, int]:
        return {"CurrentState": states.pop(0) if len(states) > 1 else states[0], "ProcessId": 4242}

    def control_service(_svc: object, _ctrl: int) -> None:
        log.append("ControlService")

    def wait_for_single_object(handle: object, _ms: int) -> int:
        log.append(f"Wait({handle})")
        return wait_result

    win32service = SimpleNamespace(
        SC_MANAGER_CONNECT=1,
        SERVICE_STOP=32,
        SERVICE_QUERY_STATUS=4,
        SERVICE_STOPPED=1,
        SERVICE_STOP_PENDING=3,
        SERVICE_RUNNING=4,
        SERVICE_CONTROL_STOP=1,
        OpenSCManager=lambda _m, _d, _a: "SCM",
        OpenService=lambda _scm, _name, _acc: "SVC",
        QueryServiceStatusEx=query_status,
        ControlService=control_service,
        CloseServiceHandle=lambda _h: None,
    )
    win32api = SimpleNamespace(OpenProcess=open_process, CloseHandle=lambda h: log.append(f"Close({h})"))
    win32con = SimpleNamespace(SYNCHRONIZE=0x00100000)
    win32event = SimpleNamespace(WAIT_OBJECT_0=0, WaitForSingleObject=wait_for_single_object)
    return {
        "win32service": win32service,
        "win32api": win32api,
        "win32con": win32con,
        "win32event": win32event,
        "pywintypes": _fake_pywintypes(),
        "sleep": lambda _s: None,
    }


def test_t060_stop_service_opens_the_process_handle_before_sending_stop_and_waits_on_it() -> None:
    """Item 11: the handle is taken while the pid is known, so a recycled pid can never be waited on."""
    events: list[str] = []

    def open_process(access: int, inherit: bool, pid: int) -> str:
        assert (access, inherit, pid) == (0x00100000, False, 4242)
        events.append("OpenProcess")
        return "H4242"

    WindowsSetupHost(**_stop_fakes(open_process=open_process, events=events)).stop_service("OGKService")

    assert events == ["OpenProcess", "ControlService", "Wait(H4242)", "Close(H4242)"]


def test_t060_stop_service_treats_error_87_as_already_exited() -> None:
    """Error 87 (no such process) means the process is gone: that counts as exited, nothing to wait for."""

    def open_process(_access: int, _inherit: bool, _pid: int) -> str:
        raise _FakeWinError(87, "OpenProcess", "The parameter is incorrect.")

    events: list[str] = []
    WindowsSetupHost(**_stop_fakes(open_process=open_process, events=events)).stop_service("OGKService")
    assert not any(event.startswith("Wait") for event in events)


def test_t060_stop_service_access_denied_on_the_process_is_an_error_not_an_exit() -> None:
    """Access denied says nothing about whether the process ended, so it must not be read as exited."""

    def open_process(_access: int, _inherit: bool, _pid: int) -> str:
        raise _FakeWinError(5, "OpenProcess", "Access is denied.")

    events: list[str] = []
    host = WindowsSetupHost(**_stop_fakes(open_process=open_process, events=events))
    with pytest.raises(SetupHostError, match="service_pid_open_failed"):
        host.stop_service("OGKService")
    assert "ControlService" not in events  # refused before anything was changed


def test_t060_stop_service_wait_timeout_is_an_error_and_the_handle_is_closed() -> None:
    events: list[str] = []
    host = WindowsSetupHost(**_stop_fakes(open_process=lambda *_a: "H4242", wait_result=0x102, events=events))
    with pytest.raises(SetupHostError, match="service_pid_timeout"):
        host.stop_service("OGKService")
    assert events[-1] == "Close(H4242)"


def test_t060_delete_service_goes_on_to_wait_when_the_service_is_already_marked_for_delete() -> None:
    """Item 8: opening a DELETE_PENDING service for DELETE fails with 1072; that is not a failure, just wait."""
    open_results = {0x00010000: 1072}  # OpenService(DELETE) -> 1072 ("marked for deletion")
    query_errors = [1072, 1060]

    def open_service(_scm: object, _name: str, access: int) -> str:
        err = open_results.get(access)
        if err is None:
            err = query_errors.pop(0)
        raise _FakeWinError(err, "OpenService", "service state")

    win32service = SimpleNamespace(
        SC_MANAGER_CONNECT=1,
        SERVICE_QUERY_CONFIG=1,
        SERVICE_QUERY_STATUS=4,
        OpenSCManager=lambda _m, _d, _a: "SCM",
        OpenService=open_service,
        CloseServiceHandle=lambda _h: None,
    )
    host = WindowsSetupHost(
        win32service=win32service,
        win32con=SimpleNamespace(DELETE=0x00010000),
        pywintypes=_fake_pywintypes(),
        sleep=lambda _s: None,
    )

    host.delete_service("OGKService", timeout_sec=5.0)  # must not raise
    assert query_errors == []


def test_t109_machine_guid_reads_the_native_registry_view() -> None:
    """A 32-bit installer must read the same Windows identifier as a 64-bit installer."""
    from contextlib import nullcontext

    def open_key(hive: int, key: str, reserved: int, access: int) -> Any:
        assert (hive, key, reserved, access) == (1, r"SOFTWARE\Microsoft\Cryptography", 0, 0x20119)
        return nullcontext("fixture-key")

    def query(key: str, value: str) -> tuple[str, int]:
        assert (key, value) == ("fixture-key", "MachineGuid")
        return "fixture-machine", 1

    registry = SimpleNamespace(
        OpenKey=open_key,
        QueryValueEx=query,
        KEY_READ=0x20019,
        KEY_WOW64_64KEY=0x0100,
        HKEY_LOCAL_MACHINE=1,
        REG_SZ=1,
    )
    assert WindowsSetupHost(winreg_mod=registry).machine_guid() == "fixture-machine"


def test_t109_account_sid_prefers_the_local_account() -> None:
    """The domain cannot supply the SID used to bind a checked Windows account."""

    def lookup(server: object, name: str) -> tuple[object, str, int]:
        assert server is None and name == "PC\\student"
        return object(), "PC", 1

    security = SimpleNamespace(
        LookupAccountName=lookup,
        ConvertSidToStringSid=lambda _: "S-1-5-21-1-2-3-1001",
        SidTypeUser=1,
    )
    host = WindowsSetupHost(win32security=security, win32api=SimpleNamespace(GetComputerName=lambda: "PC"))
    assert host.account_sid("student") == "S-1-5-21-1-2-3-1001"


def test_t116_list_accounts_reads_all_level_20_pages() -> None:
    """Read the RID and disabled flag without asking for a SID.

    Owner: SV-Client · Task: T-116
    """
    calls: list[tuple[object, ...]] = []

    def enum_accounts(
        server: str | None, level: int, account_filter: int, resume: int
    ) -> tuple[list[dict[str, str | int]], int, int]:
        """Return a page and its resume token like the Windows API.

        Owner: SV-Client · Task: T-116
        """
        calls.append((server, level, account_filter, resume))
        if resume == 0:
            return [{"name": "kid", "full_name": "A Child", "flags": 512, "user_id": 1002}], 2, 42
        return [{"name": "guest", "full_name": "", "flags": 514, "user_id": 501}], 2, 0

    host = WindowsSetupHost(
        win32net=SimpleNamespace(NetUserEnum=enum_accounts),
        win32netcon=SimpleNamespace(FILTER_NORMAL_ACCOUNT=2, UF_ACCOUNTDISABLE=2),
        pywintypes=_fake_pywintypes(),
    )

    rows = host.list_accounts()

    assert calls == [(None, 20, 2, 0), (None, 20, 2, 42)]
    assert [(row.name, row.full_name, row.rid, row.disabled) for row in rows] == [
        ("kid", "A Child", 1002, False),
        ("guest", "", 501, True),
    ]
