"""Exercise the Windows launch contract with scripted handles.

Owner: SV-Client · Task: T-101
"""

from __future__ import annotations

import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import PureWindowsPath
from typing import Any

import pytest
from ogk_agent.platform.ports import LaunchResult
from ogk_agent.platform.windows.tray_launcher import TokenIdentity, WtsTrayLauncher
from ogk_agent.service.paths import tray_exe_path

EXE = PureWindowsPath(r"C:\Program Files\OGK\ogk-tray\ogk-tray.exe")


class Win32Fake:
    def __init__(self) -> None:
        self.handles: set[object] = set()
        self.events: list[tuple[Any, ...]] = []
        self.thread: int | None = None
        self.failure: tuple[str, int] | None = None
        self.identity = TokenIdentity(7, 0, 8192)
        self.processes: dict[int, tuple[int, str, bool]] = {}
        self.creation_times: dict[int, int] = {}
        self.launch_args: tuple[Any, ...] = ()
        self.environment: dict[str, str] = {
            "USERPROFILE": r"C:\Users\Bé",
            "LANG": "vi",
            "qt_plugin_path": "foreign",
            "QT_QPA_PLATFORM_PLUGIN_PATH": "foreign",
        }
        self.pinned = False

    def step(self, name: str, *args: object) -> None:
        self.events.append((name, *args))
        if self.failure and self.failure[0] == name:
            raise OSError(self.failure[1], "private OS error")

    @contextmanager
    def pin(self, path: PureWindowsPath) -> Iterator[None]:
        self.step("pin", path)
        self.pinned = True
        try:
            yield
        finally:
            self.pinned = False

    def active_console_session(self) -> int:
        return 7

    def service_token(self) -> object:
        self.step("service_token")
        self.handles.add("service")
        return "service"

    def enable_privileges(self, token: object, privileges: tuple[str, ...]) -> tuple[int, str]:
        self.step("enable", token, privileges)
        return (1300 if self.failure == ("not_assigned", 1300) else 0), "previous_state"

    def restore_privileges(self, token: object, previous: object) -> None:
        assert token in self.handles
        self.step("restore", token, previous)

    def process_token(self, handle: object) -> object:
        assert handle in self.handles
        self.handles.add("candidate")
        return "candidate"

    def creation_time(self, handle: int) -> int:
        assert handle in self.handles
        return self.creation_times.get(handle, 10)

    def system_root(self) -> str:
        return r"C:\Windows"

    def user_token(self, session: int) -> object:
        self.step("user_token", session)
        self.handles.add("user")
        return "user"

    def token_identity(self, token: object) -> TokenIdentity:
        self.step("identity", token)
        return self.identity

    def environment_block(self, token: object, inherit: bool) -> dict[str, str]:
        self.step("environment", token, inherit)
        return self.environment.copy()

    def create_process(self, *args: object) -> tuple[object, object, int]:
        self.step("create")
        self.thread = threading.get_ident()
        assert self.pinned
        self.launch_args = args
        self.handles.update(("process", "thread"))
        return "process", "thread", 42

    def close(self, handle: object) -> None:
        assert handle in self.handles
        self.handles.remove(handle)

    def pids(self) -> list[int]:
        return list(self.processes)

    def session_of_pid(self, pid: int) -> int | None:
        return self.processes[pid][0]

    def open_process(self, pid: int, access: int) -> object:
        self.step("open_process", pid, access)
        self.handles.add(pid)
        return pid

    def image(self, handle: int) -> str:
        assert handle in self.handles
        return self.processes[handle][1]

    def alive(self, handle: int) -> bool:
        return self.processes[handle][2]

    def terminate(self, handle: int) -> None:
        assert handle in self.handles
        self.step("terminate", handle)


async def test_t101_wrapper_call_contract_and_worker_thread() -> None:
    api = Win32Fake()
    result = await WtsTrayLauncher(EXE, api=api, pin=api.pin).launch_in_session(7)
    assert result == LaunchResult("launched", "ok", 42, 10)
    assert api.thread != threading.get_ident()
    privileges = ("SeTcbPrivilege", "SeAssignPrimaryTokenPrivilege", "SeIncreaseQuotaPrivilege")
    assert ("enable", "service", privileges) in api.events
    assert ("user_token", 7) in api.events
    assert ("environment", "user", False) in api.events
    token, application, command, inherit, flags, env, cwd, desktop = api.launch_args
    assert (token, application, command, inherit) == ("user", str(EXE), f'"{EXE}"', False)
    assert (flags, cwd, desktop) == (0x400, str(EXE.parent), r"winsta0\default")
    assert env == {
        "USERPROFILE": r"C:\Users\Bé",
        "LANG": "vi",
        "SystemRoot": r"C:\Windows",
        "PATH": rf"C:\Windows\System32;C:\Windows;{EXE.parent}",
        "QT_QPA_PLATFORM": "windows",
        "QT_PLUGIN_PATH": str(EXE.parent / "_internal" / "PySide6" / "plugins"),
    }
    assert not api.handles and not api.pinned


@pytest.mark.parametrize(
    ("identity", "reason"),
    [
        (TokenIdentity(6, 0, 8192), "token_session"),
        (TokenIdentity(7, 1, 8192), "token_elevated"),
        (TokenIdentity(7, 0, 12288), "token_integrity"),
    ],
)
async def test_t101_refuses_wrong_session_elevated_or_high_integrity_token(
    identity: TokenIdentity, reason: str
) -> None:
    api = Win32Fake()
    api.identity = identity
    assert await WtsTrayLauncher(EXE, api=api, pin=api.pin).launch_in_session(7) == LaunchResult("fault", reason)
    assert not api.handles and not api.launch_args


async def test_t101_accepts_limited_token_independent_of_group_membership() -> None:
    api = Win32Fake()
    # A limited administrator has the same session, elevation and integrity values as a standard user.
    api.admin_group = "deny-only"
    assert (await WtsTrayLauncher(EXE, api=api, pin=api.pin).launch_in_session(7)).status == "launched"


@pytest.mark.parametrize(
    ("step", "number", "status"),
    [
        ("pin", 2, "fault"),
        ("pin", 3, "fault"),
        ("service_token", 5, "fault"),
        ("enable", 1314, "fault"),
        ("not_assigned", 1300, "fault"),
        ("identity", 5, "fault"),
        ("user_token", 1008, "not_ready"),
        ("user_token", 1245, "not_ready"),
        ("environment", 1, "not_ready"),
        ("environment", 5, "fault"),
        ("create", 740, "fault"),
    ],
)
async def test_t101_closes_handles_and_classifies_each_failure_step(step: str, number: int, status: str) -> None:
    api = Win32Fake()
    api.failure = (step, number)
    assert (await WtsTrayLauncher(EXE, api=api, pin=api.pin).launch_in_session(7)).status == status
    assert not api.handles and not api.pinned and not api.launch_args
    if step == "not_assigned":
        assert not any(event[0] == "user_token" for event in api.events)


async def test_t101_lookalike_does_not_count_and_termination_rechecks_image() -> None:
    api = Win32Fake()
    api.processes = {10: (7, r"C:\Elsewhere\ogk-tray.exe", True), 11: (8, str(EXE), True)}
    launcher = WtsTrayLauncher(EXE, api=api, pin=api.pin)
    assert (await launcher.launch_in_session(7)).status == "launched"
    api.processes[12] = (7, str(EXE).lower(), True)
    assert await launcher.launch_in_session(7) == LaunchResult("already_running", "running", 12, 10)
    assert ("open_process", 12, 0x1000) in api.events
    await launcher.terminate(10)
    await launcher.terminate(12)
    assert [event for event in api.events if event[0] == "terminate"] == [("terminate", 12)]
    assert not api.handles


def test_t101_tray_exe_path_uses_programw6432() -> None:
    environ = {"ProgramW6432": r"C:\Program Files", "ProgramFiles": r"D:\Program Files (x86)"}
    assert tray_exe_path(environ=environ) == EXE
    assert tray_exe_path(environ={"ProgramFiles": r"C:\Program Files"}) == EXE
    assert tray_exe_path(environ={}) is None


async def test_t101_worker_rechecks_console_before_creating_process() -> None:
    class LeavingConsole(Win32Fake):
        def __init__(self) -> None:
            super().__init__()
            self.console = 7

        def active_console_session(self) -> int:
            return self.console

        def environment_block(self, token: object, inherit: bool) -> dict[str, str]:
            self.console = 8
            return super().environment_block(token, inherit)

    api = LeavingConsole()
    result = await WtsTrayLauncher(EXE, api=api, pin=api.pin).launch_in_session(7)
    assert result == LaunchResult("fault", "console_changed")
    assert not api.launch_args and not api.handles and not api.pinned


async def test_t101_scrubs_user_environment_before_launch() -> None:
    api = Win32Fake()
    api.environment.update(
        {
            "QT_QPA_PLATFORM": "offscreen",
            "pYtHoNpAtH": "foreign",
            "_PyI_APPLICATION_HOME_DIR": "foreign",
            "_MeIpAsS2": "foreign",
            "Path": "foreign",
            "SystemRoot": r"D:\Windows",
        }
    )
    assert (await WtsTrayLauncher(EXE, api=api, pin=api.pin).launch_in_session(7)).status == "launched"
    env = api.launch_args[5]
    assert env["QT_QPA_PLATFORM"] == "windows"
    assert env["SystemRoot"] == r"C:\Windows"
    assert env["PATH"] == rf"C:\Windows\System32;C:\Windows;{EXE.parent}"
    assert not {"pYtHoNpAtH", "_PyI_APPLICATION_HOME_DIR", "_MeIpAsS2", "Path"} & env.keys()


async def test_t101_adoption_requires_pinned_bundle() -> None:
    api = Win32Fake()
    api.processes[12] = (7, str(EXE), True)
    api.failure = ("pin", 5)
    assert (await WtsTrayLauncher(EXE, api=api, pin=api.pin).launch_in_session(7)).status == "fault"


@pytest.mark.parametrize(
    ("identity", "code"),
    [
        (TokenIdentity(7, 1, 8192), "token_elevated"),
        (TokenIdentity(8, 0, 8192), "token_session"),
        (TokenIdentity(7, 0, 12288), "token_integrity"),
    ],
)
async def test_t101_adoption_checks_process_token(identity: TokenIdentity, code: str) -> None:
    api = Win32Fake()
    api.processes[12] = (7, str(EXE), True)
    api.identity = identity
    assert await WtsTrayLauncher(EXE, api=api, pin=api.pin).launch_in_session(7) == LaunchResult("fault", code)
    assert not api.handles and not api.launch_args


@pytest.mark.parametrize("changed", ["creation_time", "session"])
async def test_t101_reused_pid_cannot_be_watched_or_terminated(changed: str) -> None:
    api = Win32Fake()
    api.processes[12] = (7, str(EXE), True)
    launcher = WtsTrayLauncher(EXE, api=api, pin=api.pin)
    assert (await launcher.launch_in_session(7)).status == "already_running"
    if changed == "creation_time":
        api.creation_times[12] = 100
    else:
        api.processes[12] = (8, str(EXE), True)
    assert not await launcher.is_running(12)
    await launcher.terminate(12)
    assert not any(event[0] == "terminate" for event in api.events)


@pytest.mark.parametrize("failure", [None, ("not_assigned", 1300), ("create", 740)])
async def test_t101_restores_privileges_after_every_adjustment(failure: tuple[str, int] | None) -> None:
    api = Win32Fake()
    api.failure = failure
    await WtsTrayLauncher(EXE, api=api, pin=api.pin).launch_in_session(7)
    assert ("restore", "service", "previous_state") in api.events
    if failure != ("not_assigned", 1300):
        assert api.events[-1] == ("restore", "service", "previous_state")
    assert not api.handles


@pytest.mark.parametrize("invalid", ["sid", "invalid_sid", "count_pointer", "zero_count", "rid"])
def test_t101_integrity_rid_refuses_invalid_sid_parts(invalid: str, monkeypatch: pytest.MonkeyPatch) -> None:
    import ctypes
    from unittest.mock import Mock

    from ogk_agent.platform.windows.tray_launcher import Win32TrayApi

    security = Mock()
    security.IsValidSid.return_value = invalid != "invalid_sid"
    count = ctypes.pointer(ctypes.c_ubyte(0 if invalid == "zero_count" else 1))
    security.GetSidSubAuthorityCount.return_value = None if invalid == "count_pointer" else count
    security.GetSidSubAuthority.return_value = None if invalid == "rid" else ctypes.pointer(ctypes.c_ulong(8192))
    monkeypatch.setattr(ctypes, "get_last_error", lambda: 0, raising=False)
    monkeypatch.setattr(ctypes, "WinError", OSError, raising=False)
    sid = ctypes.c_void_p(None if invalid == "sid" else 1)
    with pytest.raises(OSError, match="87"):
        Win32TrayApi._integrity_rid(security, sid)


async def test_t101_cancelled_attempt_skips_native_create() -> None:
    cancelled = threading.Event()

    class CancelDuringSetup(Win32Fake):
        def environment_block(self, token: object, inherit: bool) -> dict[str, str]:
            cancelled.set()
            return super().environment_block(token, inherit)

    api = CancelDuringSetup()
    launcher = WtsTrayLauncher(EXE, api=api, pin=api.pin)
    result = await launcher.launch_in_session(7, cancelled=cancelled)
    assert result.status == "fault"
    assert not api.launch_args and not api.handles


async def test_t101_native_launch_worker_can_be_abandoned_at_shutdown() -> None:
    class InspectThread(Win32Fake):
        def create_process(self, *args: object) -> tuple[object, object, int]:
            self.worker_is_daemon = threading.current_thread().daemon
            return super().create_process(*args)

    api = InspectThread()
    await WtsTrayLauncher(EXE, api=api, pin=api.pin).launch_in_session(7)
    assert api.worker_is_daemon


async def test_t101_adoption_rechecks_console_after_reading_candidate_token() -> None:
    class MovingConsole(Win32Fake):
        def __init__(self) -> None:
            super().__init__()
            self.console = 7

        def active_console_session(self) -> int:
            return self.console

        def token_identity(self, token: object) -> TokenIdentity:
            self.console = 8
            return super().token_identity(token)

    api = MovingConsole()
    api.processes[12] = (7, str(EXE), True)
    result = await WtsTrayLauncher(EXE, api=api, pin=api.pin).launch_in_session(7)
    assert result == LaunchResult("fault", "console_changed")
    assert not api.handles
