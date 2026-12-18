"""Start only the protected tray image with the console user's limited token.

Owner: SV-Client · Task: T-101
"""

from __future__ import annotations

import asyncio
import ctypes
from collections.abc import Callable, Iterator
from concurrent.futures import Future
from contextlib import AbstractContextManager, ExitStack, contextmanager
from ctypes import wintypes
from dataclasses import dataclass
from pathlib import PureWindowsPath
from threading import Event, Thread
from typing import Any, Literal, Protocol

import structlog

from ogk_agent.platform.ports import LaunchResult
from ogk_agent.platform.windows.file_owner import ImageRefused, Win32FileSecurity, pin_tray_image
from ogk_agent.platform.windows.process_image import (
    PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_TERMINATE,
    Win32ProcessImage,
)

log = structlog.get_logger()
_PRIVILEGES = ("SeTcbPrivilege", "SeAssignPrimaryTokenPrivilege", "SeIncreaseQuotaPrivilege")
_CREATE_UNICODE_ENVIRONMENT = 0x00000400
_MEDIUM_INTEGRITY = 8192


@dataclass(frozen=True, slots=True)
class TokenIdentity:
    """The three independent checks required for a user-session token.

    Owner: SV-Client · Task: T-101
    """

    session: int
    elevated: int
    integrity: int


class TrayWin32Api(Protocol):
    """Injectable calls for checking tokens and managing tray processes.

    Owner: SV-Client · Task: T-101
    """

    def active_console_session(self) -> int | None: ...

    def service_token(self) -> Any: ...

    def enable_privileges(self, token: Any, privileges: tuple[str, ...]) -> tuple[int, Any]: ...

    def restore_privileges(self, token: Any, previous: Any) -> None: ...

    def process_token(self, handle: Any) -> Any: ...

    def system_root(self) -> str: ...

    def creation_time(self, handle: Any) -> int: ...

    def user_token(self, session: int) -> Any: ...

    def token_identity(self, token: Any) -> TokenIdentity: ...

    def environment_block(self, token: Any, inherit: bool) -> dict[str, str]: ...

    def create_process(
        self,
        token: Any,
        application: str,
        command: str,
        inherit: bool,
        flags: int,
        env: dict[str, str],
        cwd: str,
        desktop: str,
    ) -> tuple[Any, Any, int]: ...

    def close(self, handle: Any) -> None: ...

    def pids(self) -> list[int]: ...

    def session_of_pid(self, pid: int) -> int | None: ...

    def open_process(self, pid: int, access: int) -> Any: ...

    def image(self, handle: Any) -> str: ...

    def alive(self, handle: Any) -> bool: ...

    def terminate(self, handle: Any) -> None: ...


class _Win32Failure(Exception):
    def __init__(self, api: str, number: int) -> None:
        self.api = api
        self.number = number


@contextmanager
def _step(api: str) -> Iterator[None]:
    """Keep the failing call and Win32 number while dropping private OS error text."""
    try:
        yield
    except Exception as error:
        number = getattr(error, "winerror", None)
        if number is None and isinstance(error, OSError):
            number = error.errno or 0
        if number is None:
            raise
        raise _Win32Failure(api, int(number)) from None


def _pin(path: PureWindowsPath) -> AbstractContextManager[None]:
    return pin_tray_image(path, Win32FileSecurity())


class WtsTrayLauncher:
    """Check the installer image and launch or find it in a specific session.

    Owner: SV-Client · Task: T-101
    """

    def __init__(
        self,
        exe: PureWindowsPath,
        *,
        api: TrayWin32Api | None = None,
        pin: Callable[[PureWindowsPath], AbstractContextManager[None]] = _pin,
    ) -> None:
        self._exe = exe
        self._api = api if api is not None else Win32TrayApi()
        self._pin = pin
        self._owned: tuple[int, int, int] | None = None  # PID, session, creation time

    async def launch_in_session(self, session_id: int, *, cancelled: Event | None = None) -> LaunchResult:
        result: Future[LaunchResult] = Future()
        # A native call can hang. The service loop must be able to exit without joining this thread.
        worker = Thread(
            target=self._run_attempt, args=(session_id, cancelled, result), name="ogk-tray-launch", daemon=True
        )
        worker.start()
        return await asyncio.wrap_future(result)

    def _run_attempt(self, session: int, cancelled: Event | None, output: Future[LaunchResult]) -> None:
        if not output.set_running_or_notify_cancel():
            return
        try:
            result = self._launch(session, cancelled)
            if cancelled is not None and cancelled.is_set() and result.status == "launched" and result.pid is not None:
                # The event loop may already be closing. End the exact process from this worker.
                self._check_process(result.pid, PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE)
                result = LaunchResult("fault", "launch_cancelled")
        except Exception as error:
            output.set_exception(error)
        else:
            output.set_result(result)

    async def is_running(self, pid: int) -> bool:
        return await asyncio.to_thread(self._check_process, pid, PROCESS_QUERY_LIMITED_INFORMATION)

    async def terminate(self, pid: int) -> None:
        await asyncio.to_thread(self._check_process, pid, PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE)

    def _launch(self, session: int, cancelled: Event | None) -> LaunchResult:
        result = None
        try:
            if self._api.active_console_session() != session:
                return LaunchResult("fault", "console_changed")
            with ExitStack() as cleanup:
                with _step("tray_image_check"):
                    cleanup.enter_context(self._pin(self._exe))
                running = self._find_running(session)
                if running is not None:
                    return running
                self._enable_privileges(cleanup)
                with _step("WTSQueryUserToken"):
                    token = self._api.user_token(session)
                cleanup.callback(self._api.close, token)
                with _step("GetTokenInformation"):
                    refusal = _token_refusal(self._api.token_identity(token), session)
                if refusal is not None:
                    return self._refuse(refusal)
                result = self._create(token, cleanup, session, cancelled)
            return result
        except ImageRefused as error:
            return self._refuse(str(error))
        except _Win32Failure as error:
            if result is not None and result.pid is not None:
                self._check_process(result.pid, PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE)
            return self._launch_error(error)

    def _enable_privileges(self, cleanup: ExitStack) -> None:
        with _step("OpenProcessToken"):
            token = self._api.service_token()
        cleanup.callback(self._api.close, token)
        with _step("AdjustTokenPrivileges"):
            number, previous = self._api.enable_privileges(token, _PRIVILEGES)
        if previous is not None:
            cleanup.callback(self._restore_privileges, token, previous)
        # Windows can enable some privileges while reporting ERROR_NOT_ALL_ASSIGNED.
        if number != 0:
            raise _Win32Failure("AdjustTokenPrivileges", number)

    def _restore_privileges(self, token: Any, previous: Any) -> None:
        with _step("AdjustTokenPrivileges"):
            self._api.restore_privileges(token, previous)

    def _environment(self, token: Any) -> dict[str, str]:
        with _step("CreateEnvironmentBlock"):
            env = self._api.environment_block(token, False)
        with _step("GetSystemWindowsDirectoryW"):
            root = PureWindowsPath(self._api.system_root())
        environment = {
            key: value
            for key, value in env.items()
            if key.casefold() not in ("path", "systemroot")
            and not key.casefold().startswith(("qt_", "python", "_pyi", "_meipass"))
        }
        environment["SystemRoot"] = str(root)
        environment["PATH"] = f"{root / 'System32'};{root};{self._exe.parent}"
        environment["QT_QPA_PLATFORM"] = "windows"
        environment["QT_PLUGIN_PATH"] = str(self._exe.parent / "_internal" / "PySide6" / "plugins")
        return environment

    def _create(self, token: Any, cleanup: ExitStack, session: int, cancelled: Event | None) -> LaunchResult:
        environment = self._environment(token)
        if self._api.active_console_session() != session:
            return LaunchResult("fault", "console_changed")
        with _step("CreateProcessAsUserW"):
            if cancelled is not None and cancelled.is_set():
                return LaunchResult("fault", "launch_cancelled")
            process, thread, pid = self._api.create_process(
                token,
                str(self._exe),
                f'"{self._exe}"',
                False,
                _CREATE_UNICODE_ENVIRONMENT,
                environment,
                str(self._exe.parent),
                r"winsta0\default",
            )
        cleanup.callback(self._api.close, process)
        cleanup.callback(self._api.close, thread)
        try:
            return self._record_process(process, pid, session, "launched", "ok")
        except _Win32Failure:
            # The original handle still identifies the exact process we just created.
            with _step("TerminateProcess"):
                self._api.terminate(process)
            raise

    def _find_running(self, session: int) -> LaunchResult | None:
        with _step("EnumProcesses"):
            pids = self._api.pids()
        for pid in pids:
            if self._api.session_of_pid(pid) == session:
                result = self._inspect_candidate(pid, session)
                if result is not None:
                    return result
        return None

    def _inspect_candidate(self, pid: int, session: int) -> LaunchResult | None:
        try:
            with _step("OpenProcess"):
                handle = self._api.open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION)
        except _Win32Failure:
            return None
        try:
            try:
                if self._api.session_of_pid(pid) != session or not self._matches_image(handle):
                    return None
            except _Win32Failure:
                return None
            with _step("OpenProcessToken"):
                token = self._api.process_token(handle)
            try:
                with _step("GetTokenInformation"):
                    refusal = _token_refusal(self._api.token_identity(token), session)
                if refusal is not None:
                    return self._refuse(refusal)
                if self._api.active_console_session() != session:
                    return LaunchResult("fault", "console_changed")
                return self._record_process(handle, pid, session, "already_running", "running")
            finally:
                self._api.close(token)
        finally:
            self._api.close(handle)

    def _record_process(
        self, handle: Any, pid: int, session: int, status: Literal["launched", "already_running"], code: str
    ) -> LaunchResult:
        with _step("GetProcessTimes"):
            created = self._api.creation_time(handle)
        self._owned = (pid, session, created)
        return LaunchResult(status, code, pid, created)

    def _matches_image(self, handle: Any) -> bool:
        with _step("QueryFullProcessImageNameW"):
            if self._api.image(handle).casefold() != str(self._exe).casefold():
                return False
        with _step("GetExitCodeProcess"):
            return self._api.alive(handle)

    def _check_process(self, pid: int, access: int) -> bool:
        owned = self._owned
        if owned is None or owned[0] != pid:
            return False
        try:
            with _step("OpenProcess"):
                handle = self._api.open_process(pid, access)
            try:
                with _step("GetProcessTimes"):
                    created = self._api.creation_time(handle)
                if (pid, self._api.session_of_pid(pid), created) != owned or not self._matches_image(handle):
                    return False
                if access & PROCESS_TERMINATE:
                    with _step("TerminateProcess"):
                        self._api.terminate(handle)
                return True
            finally:
                self._api.close(handle)
        except _Win32Failure as error:
            if access & PROCESS_TERMINATE and error.api != "OpenProcess":
                log.warning("tray_terminate_failed", kind=error.api, code=error.number)
            return False

    @staticmethod
    def _refuse(reason: str) -> LaunchResult:
        log.warning("tray_launch_refused", reason_code=reason)
        return LaunchResult("fault", reason)

    @staticmethod
    def _launch_error(error: _Win32Failure) -> LaunchResult:
        faults = {
            2: "image_missing",
            3: "image_missing",
            5: "access_denied",
            740: "elevation_required",
            1300: "privilege_not_assigned",
            1314: "privilege_not_held",
        }
        if error.number in (1008, 1245):
            return LaunchResult("not_ready", "no_user_token")
        if error.api == "CreateEnvironmentBlock" and error.number not in faults:
            return LaunchResult("not_ready", "environment_not_ready")
        reason = faults.get(error.number, "win32_failure")
        log.warning("tray_launch_failed", kind=error.api, code=error.number, reason_code=reason)
        return LaunchResult("fault", reason)


def _token_refusal(identity: TokenIdentity, session: int) -> str | None:
    if identity.session != session:
        return "token_session"
    if identity.elevated != 0:
        return "token_elevated"
    if identity.integrity > _MEDIUM_INTEGRITY:
        return "token_integrity"
    return None


class _Luid(ctypes.Structure):
    _fields_ = [("low", wintypes.DWORD), ("high", wintypes.LONG)]


class _Privilege(ctypes.Structure):
    _fields_ = [("luid", _Luid), ("attributes", wintypes.DWORD)]


class _TokenPrivileges(ctypes.Structure):
    _fields_ = [("count", wintypes.DWORD), ("entries", _Privilege * len(_PRIVILEGES))]


class Win32TrayApi(Win32ProcessImage):
    """Bind to Win32 only on the worker running the Windows adapter.

    Owner: SV-Client · Task: T-101
    """

    def active_console_session(self) -> int | None:
        from ogk_agent.platform.windows.session import WtsSessionInfo

        return WtsSessionInfo().active_console_session()

    def service_token(self) -> Any:
        import win32api
        import win32con
        import win32security

        return win32security.OpenProcessToken(
            win32api.GetCurrentProcess(), win32con.TOKEN_ADJUST_PRIVILEGES | win32con.TOKEN_QUERY
        )

    def enable_privileges(self, token: Any, privileges: tuple[str, ...]) -> tuple[int, _TokenPrivileges | None]:
        security = ctypes.WinDLL("advapi32", use_last_error=True)
        lookup = security.LookupPrivilegeValueW
        lookup.argtypes = (wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.POINTER(_Luid))
        lookup.restype = wintypes.BOOL
        state = _TokenPrivileges(count=len(privileges))
        for index, name in enumerate(privileges):
            entry = state.entries[index]
            if not lookup(None, name, ctypes.byref(entry.luid)):
                return ctypes.get_last_error() or 1314, None
            entry.attributes = 2  # SE_PRIVILEGE_ENABLED
        previous = _TokenPrivileges()
        size = wintypes.DWORD()
        number = self._adjust_privileges(security, token, state, ctypes.sizeof(previous), previous, size)
        return number, previous if previous.count else None

    def restore_privileges(self, token: Any, previous: _TokenPrivileges) -> None:
        security = ctypes.WinDLL("advapi32", use_last_error=True)
        number = self._adjust_privileges(security, token, previous, 0, None, None)
        if number:
            raise ctypes.WinError(number)

    @staticmethod
    def _adjust_privileges(
        security: Any,
        token: Any,
        state: _TokenPrivileges,
        capacity: int,
        previous: _TokenPrivileges | None,
        size: wintypes.DWORD | None,
    ) -> int:
        adjust = security.AdjustTokenPrivileges
        adjust.argtypes = (
            wintypes.HANDLE,
            wintypes.BOOL,
            ctypes.POINTER(_TokenPrivileges),
            wintypes.DWORD,
            ctypes.POINTER(_TokenPrivileges),
            ctypes.POINTER(wintypes.DWORD),
        )
        adjust.restype = wintypes.BOOL
        previous_state = None if previous is None else ctypes.byref(previous)
        returned_size = None if size is None else ctypes.byref(size)
        ctypes.set_last_error(0)
        success = adjust(int(token), False, ctypes.byref(state), capacity, previous_state, returned_size)
        # Read last error immediately, including on TRUE (ERROR_NOT_ALL_ASSIGNED).
        number = ctypes.get_last_error()
        return number if success else number or 1314

    def process_token(self, handle: Any) -> Any:
        import win32con
        import win32security

        return win32security.OpenProcessToken(handle, win32con.TOKEN_QUERY)

    def system_root(self) -> str:
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        query = kernel.GetSystemWindowsDirectoryW
        query.argtypes = (wintypes.LPWSTR, wintypes.UINT)
        query.restype = wintypes.UINT
        path = ctypes.create_unicode_buffer(32768)
        size = query(path, len(path))
        if not 0 < size < len(path):
            raise ctypes.WinError(ctypes.get_last_error() or 122)
        return path.value

    def user_token(self, session: int) -> Any:
        import win32ts

        return win32ts.WTSQueryUserToken(session)

    def token_identity(self, token: Any) -> TokenIdentity:
        security = ctypes.WinDLL("advapi32", use_last_error=True)
        session = wintypes.DWORD()
        self._token_information(security, int(token), 12, ctypes.byref(session), ctypes.sizeof(session))
        elevation = wintypes.DWORD()
        self._token_information(security, int(token), 20, ctypes.byref(elevation), ctypes.sizeof(elevation))
        size = wintypes.DWORD()
        self._token_information(security, int(token), 25, None, 0, size)
        label = ctypes.create_string_buffer(size.value)
        self._token_information(security, int(token), 25, label, len(label))
        sid = ctypes.cast(label, ctypes.POINTER(ctypes.c_void_p)).contents
        return TokenIdentity(session.value, elevation.value, self._integrity_rid(security, sid))

    @staticmethod
    def _token_information(
        security: Any,
        token: int,
        kind: int,
        buffer: Any,
        capacity: int,
        required: Any = None,
    ) -> None:
        query = security.GetTokenInformation
        query.argtypes = (
            wintypes.HANDLE,
            ctypes.c_int,
            wintypes.LPVOID,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        )
        query.restype = wintypes.BOOL
        size = wintypes.DWORD() if required is None else required
        if not query(token, kind, buffer, capacity, ctypes.byref(size)):
            error = ctypes.get_last_error()
            if required is None or error != 122:  # a size probe expects ERROR_INSUFFICIENT_BUFFER
                raise ctypes.WinError(error)

    @staticmethod
    def _integrity_rid(security: Any, sid: ctypes.c_void_p) -> int:
        # A mandatory integrity SID (S-1-16-RID) stores its level in its last subauthority.
        valid = security.IsValidSid
        valid.argtypes = (wintypes.LPVOID,)
        valid.restype = wintypes.BOOL
        if not sid or not valid(sid):
            raise ctypes.WinError(ctypes.get_last_error() or 87)
        count = security.GetSidSubAuthorityCount
        count.argtypes = (wintypes.LPVOID,)
        count.restype = ctypes.POINTER(ctypes.c_ubyte)
        subauthorities = count(sid)
        if not subauthorities or not subauthorities.contents.value:
            raise ctypes.WinError(ctypes.get_last_error() or 87)
        value = security.GetSidSubAuthority
        value.argtypes = (wintypes.LPVOID, wintypes.DWORD)
        value.restype = ctypes.POINTER(wintypes.DWORD)
        rid = value(sid, subauthorities.contents.value - 1)
        if not rid:
            raise ctypes.WinError(ctypes.get_last_error() or 87)
        return rid.contents.value

    def environment_block(self, token: Any, inherit: bool) -> dict[str, str]:
        import win32profile

        return dict(win32profile.CreateEnvironmentBlock(token, inherit))

    def create_process(
        self,
        token: Any,
        application: str,
        command: str,
        inherit: bool,
        flags: int,
        env: dict[str, str],
        cwd: str,
        desktop: str,
    ) -> tuple[Any, Any, int]:
        import win32process

        startup = win32process.STARTUPINFO()
        startup.lpDesktop = desktop
        process, thread, pid, _ = win32process.CreateProcessAsUser(
            token,
            application,
            command,
            None,
            None,
            inherit,
            flags,
            env,
            cwd,
            startup,
        )
        return process, thread, int(pid)

    def pids(self) -> list[int]:
        import win32process

        return list(win32process.EnumProcesses())

    def alive(self, handle: Any) -> bool:
        import win32process

        return win32process.GetExitCodeProcess(handle) == 259  # STILL_ACTIVE

    def terminate(self, handle: Any) -> None:
        import win32api

        win32api.TerminateProcess(handle, 1)
