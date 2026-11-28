"""Owner: SV-Client — F4.6 on Windows (pywin32 OGKService adapter, T-013).

These run only on Windows (the `windows-latest` CI runner and the test machine) and need
no administrator rights: nothing is installed. The object is created with `__new__`
so `ServiceFramework.__init__`, which registers a control handler with the SCM, never
runs outside a real service process. The full life cycle (install, start, kill,
recovery, stop, remove) is the manual checklist in docs/guides/WINDOWS_TESTING.md.
"""

from __future__ import annotations

import os
import sys

import pytest

if sys.platform != "win32":  # before the imports below: pywin32 exists only on Windows
    pytest.skip("needs pywin32 (Windows only)", allow_module_level=True)

from ogk_agent.platform.windows import service_framework
from ogk_agent.platform.windows.service_framework import (
    AgentFailedError,
    OGKService,
    WindowsServiceControl,
)
from ogk_agent.service.host import ServiceState
from ogk_agent.service.identity import service_texts

pytestmark = pytest.mark.windows

# pywin32 is imported only inside platform/windows/; the tests reach its constants
# through the adapter module instead of importing it themselves.
win32service = service_framework.win32service


class StubHost:
    """Records what the service asks of the host."""

    def __init__(self, exit_code: int = 0) -> None:
        self.calls: list[str] = []
        self.exit_code = exit_code

    def start(self) -> bool:
        self.calls.append("start")
        return True

    def wait(self, timeout: float | None = None) -> bool:
        self.calls.append("wait")
        return True

    def stop(self, timeout: float = 10.0) -> bool:
        self.calls.append("stop")
        return True

    def request_stop(self) -> None:
        self.calls.append("request_stop")


def bare_service(host: StubHost) -> tuple[OGKService, list[int]]:
    service = OGKService.__new__(OGKService)
    service._host = host  # type: ignore[assignment]
    reported: list[int] = []
    service.ReportServiceStatus = lambda status, *args, **kwargs: reported.append(status)  # type: ignore[method-assign]
    return service, reported


def test_f4_6_windows_service_names_come_from_the_catalog() -> None:
    assert OGKService._svc_name_ == "OGKService"
    name, description = service_texts(os.environ)
    assert isinstance(OGKService._svc_display_name_, str) and OGKService._svc_display_name_
    assert isinstance(OGKService._svc_description_, str) and OGKService._svc_description_
    assert (OGKService._svc_display_name_, OGKService._svc_description_) == (name, description)


def test_f4_6_windows_service_accepts_only_stop_for_now() -> None:
    # Session and power events belong to T-021; until then only STOP is accepted.
    service, _ = bare_service(StubHost())
    assert service.GetAcceptedControls() == win32service.SERVICE_ACCEPT_STOP


def test_f4_6_windows_svcstop_only_signals() -> None:
    host = StubHost()
    service, reported = bare_service(host)
    service.SvcStop()
    assert reported == [win32service.SERVICE_STOP_PENDING]
    assert host.calls == ["request_stop"]  # no stop(), no join in the control handler


def test_f4_6_windows_svcrun_starts_waits_stops_and_raises_on_failure() -> None:
    ok_host = StubHost(exit_code=0)
    bare_service(ok_host)[0].SvcRun()
    assert ok_host.calls == ["start", "wait", "stop"]
    failed_host = StubHost(exit_code=1)
    with pytest.raises(AgentFailedError):
        bare_service(failed_host)[0].SvcRun()
    assert failed_host.calls == ["start", "wait", "stop"]  # cleaned up BEFORE raising


def test_f4_6_windows_control_maps_states_and_leaves_stopped_to_pywin32() -> None:
    service, reported = bare_service(StubHost())
    control = WindowsServiceControl(service)
    control.report(ServiceState.START_PENDING, checkpoint=1, wait_hint_ms=5000)
    control.report(ServiceState.RUNNING)
    control.report(ServiceState.STOP_PENDING, checkpoint=1, wait_hint_ms=10000)
    control.report(ServiceState.STOPPED, exit_code=1)
    assert reported == [
        win32service.SERVICE_START_PENDING,
        win32service.SERVICE_RUNNING,
        win32service.SERVICE_STOP_PENDING,
    ]
