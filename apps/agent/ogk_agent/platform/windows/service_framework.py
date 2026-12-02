"""pywin32 adapter: the `OGKService` Windows service and its entry point.

This file is deliberately thin. Everything that can be tested without Windows lives in
`service/host.py` (`ServiceHost`), `service/agent.py` and `service/identity.py`; this
file only translates between them and pywin32. The fakes for its two ports are
`platform/fake/service_control.py` and `platform/fake/service_entry.py`.

Who calls what (three threads):
- The SCM starts the process; pywin32's C framework calls `SvcRun` on the service
  thread. `SvcDoRun` runs `ServiceHost.start()`, sleeps in `ServiceHost.wait()`, then
  does the slow `ServiceHost.stop()` (stop the agent, join its thread).
- The SCM calls `SvcStop` on a separate control-handler thread. It must return at
  once, so it only calls `ServiceHost.request_stop()` (which reports STOP_PENDING in
  the right order with the other reports) and never joins.
- The agent itself runs on the host's own event-loop thread.

How a failure reaches the SCM recovery actions: see `SvcRun`.

Session and power events (T-021): `GetAcceptedControls` asks the SCM for them and
`SvcOtherEx` receives them on the control-handler thread. All the decisions (which
number means what, how to read the session id) are in `platform/session_signals.py`.
The service is registered as `python.exe -m ogk_agent.service` by
`apps/agent/installer/dev/Install-OgkService.ps1` (LocalSystem account); pywin32's own
`install` (pythonservice.exe) fails with error 1053 inside a uv virtual environment.

Owner: SV-Client · Task: T-013 (session and power controls: T-021)
"""

from __future__ import annotations

from collections.abc import Sequence

import servicemanager
import win32service
import win32serviceutil

from ogk_agent.platform.session_signals import event_from_control
from ogk_agent.service.agent import Agent, build_production_agent
from ogk_agent.service.host import ServiceHost, ServiceState
from ogk_agent.service.identity import SERVICE_NAME, safe_service_texts

# Minimum wait for a clean stop; the agent's own shutdown budget wins if larger.
_STOP_TIMEOUT_S = 8.0
# SvcDoRun wakes this often even without news, so it never blocks forever in one call.
_WAIT_SLICE_S = 1.0

_SCM_STATE = {
    ServiceState.START_PENDING: win32service.SERVICE_START_PENDING,
    ServiceState.RUNNING: win32service.SERVICE_RUNNING,
    ServiceState.STOP_PENDING: win32service.SERVICE_STOP_PENDING,
}


class AgentFailedError(RuntimeError):
    """Raised from `SvcRun` so that pywin32 reports STOPPED with an error code.

    Owner: SV-Client · Task: T-013
    """


def _build_production_agent() -> Agent:
    """%ProgramData%\\OGK (service/paths.py). NT1: no enforcing module yet.

    Owner: SV-Client · Task: T-013
    """
    return build_production_agent()


class WindowsServiceControl:
    """`ServiceControl` port backed by pywin32 (`ReportServiceStatus`, Event Log).

    Owner: SV-Client · Task: T-013
    """

    def __init__(self, service: win32serviceutil.ServiceFramework) -> None:
        self._service = service

    def report(self, state: ServiceState, checkpoint: int = 0, wait_hint_ms: int = 0, exit_code: int = 0) -> None:
        if state is ServiceState.STOPPED:
            # Not sent from here on purpose. pywin32's C framework reports the final
            # STOPPED itself when SvcRun returns; a second STOPPED could overwrite our
            # exit code, and Windows may end the process as soon as STOPPED is set.
            # The exit code travels through SvcRun instead (see there).
            return
        # pywin32 keeps its own increasing checkpoint counter for pending states and
        # announces "no controls accepted" while START_PENDING, so `checkpoint` is
        # not passed on: the SCM only needs it to grow, and it does.
        self._service.ReportServiceStatus(_SCM_STATE[state], waitHint=wait_hint_ms)

    def log_info(self, code: str) -> None:
        servicemanager.LogInfoMsg(f"OGK {code}")

    def log_error(self, code: str) -> None:
        servicemanager.LogErrorMsg(f"OGK {code}")


class OGKService(win32serviceutil.ServiceFramework):
    """The Windows service. Visible by name and description in services.msc (NT1).

    Owner: SV-Client · Task: T-013
    """

    _svc_name_ = SERVICE_NAME
    # Read from the catalog once, at import. `safe_` because this runs BEFORE the
    # service can talk to the SCM: a frozen build missing the locale data must
    # still start (with plain English names) instead of dying here.
    _svc_display_name_, _svc_description_ = safe_service_texts()

    def __init__(self, args: Sequence[str]) -> None:
        super().__init__(args)
        # Built here, before SvcRun, so SvcStop always finds a host to signal.
        self._host = ServiceHost(_build_production_agent, WindowsServiceControl(self))

    def SvcRun(self) -> None:
        """Entry called by pywin32's C framework (replaces the base version).

        The base `SvcRun` reports RUNNING before `SvcDoRun` even starts; ours lets
        the host report START_PENDING until the agent has really launched.

        Failure exit code: pywin32 documents (comment in `ServiceFramework.SvcRun`)
        that when `SvcRun` raises, the C framework reports SERVICE_STOPPED with a
        non-zero error code. With `sc failureflag OGKService 1`, a STOPPED with a
        non-zero code triggers the recovery actions of `sc failure`. Raising AFTER
        the clean stop is the only way to set that final status without racing the
        framework's own STOPPED report. The message is a fixed code, no data.
        """
        self.SvcDoRun()
        if self._host.exit_code != 0:
            raise AgentFailedError("agent_failed")

    def SvcDoRun(self) -> None:
        """Start the agent, sleep until a stop request OR an agent failure, then stop."""
        self._host.start()
        while not self._host.wait(_WAIT_SLICE_S):
            pass
        # The Supervisor stops the modules one after the other: wait for all of them.
        self._host.stop(self._host.stop_budget(_STOP_TIMEOUT_S))

    def GetAcceptedControls(self) -> int:
        """Tell the SCM which controls we want. Without the two extra flags Windows
        never sends lock/unlock/sleep to a service; the base class only knows STOP."""
        return (
            super().GetAcceptedControls()
            | win32service.SERVICE_ACCEPT_SESSIONCHANGE
            | win32service.SERVICE_ACCEPT_POWEREVENT
        )

    def SvcOtherEx(self, control: int, event_type: int, data: object) -> None:
        """Control-handler thread: map the signal, hand it to the host, return at once.

        Always returns None (NO_ERROR); for power events a truthy return could mean
        "deny". The base `SvcOtherEx` is not called: it only prints. An exception would
        make pywin32 report a failed control to Windows, so a bug here becomes a fixed
        log code instead.
        """
        try:
            event = event_from_control(control, event_type, data)
            if event is not None:
                self._host.publish(event)
        except Exception:  # top of a foreign thread: record a fixed code, never raise
            servicemanager.LogErrorMsg("OGK control_failed")

    def SvcStop(self) -> None:
        """Control-handler thread: signal and return at once. The host reports
        STOP_PENDING; the join happens in SvcDoRun."""
        self._host.request_stop()


class WindowsServiceEntry:
    """`ServiceEntry` port backed by pywin32, used by `service/__main__.py`.

    Owner: SV-Client · Task: T-013
    """

    def run_under_scm(self) -> None:
        # The SCM started this process (`python.exe -m ogk_agent.service`, or later
        # the packaged ogk-service.exe, T-060): connect to it and host OGKService.
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(OGKService)
        servicemanager.StartServiceCtrlDispatcher()

    def handle_command_line(self, argv: Sequence[str]) -> int:
        # Only start/stop/restart and friends come here (`__main__` refuses install
        # and remove). Frozen builds are registered by the installer (T-060).
        result = win32serviceutil.HandleCommandLine(OGKService, argv=list(argv))
        return int(result or 0)
