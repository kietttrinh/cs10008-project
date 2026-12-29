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
from pathlib import Path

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

    def __init__(self, exit_code: int = 0, budget: float = 0.0) -> None:
        self.calls: list[str] = []
        self.exit_code = exit_code
        self.budget = budget
        self.stop_timeouts: list[float] = []

    def start(self) -> bool:
        self.calls.append("start")
        return True

    def wait(self, timeout: float | None = None) -> bool:
        self.calls.append("wait")
        return True

    def stop(self, timeout: float = 10.0) -> bool:
        self.calls.append("stop")
        self.stop_timeouts.append(timeout)
        return True

    def stop_budget(self, default: float) -> float:
        return max(default, self.budget)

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


def test_f4_6_windows_svcstop_only_signals() -> None:
    host = StubHost()
    service, reported = bare_service(host)
    service.SvcStop()
    # STOP_PENDING is reported by host.request_stop() itself, in the right order
    # with the other reports; SvcStop adds nothing and never joins.
    assert reported == []
    assert host.calls == ["request_stop"]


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


def test_f4_6_windows_svcdorun_waits_for_the_agent_shutdown_budget() -> None:
    host = StubHost(budget=20.0)  # e.g. six modules with a 3 s stop each
    bare_service(host)[0].SvcDoRun()
    assert host.stop_timeouts == [20.0]
    small = StubHost(budget=1.0)
    bare_service(small)[0].SvcDoRun()
    assert small.stop_timeouts == [8.0]  # never below the service's own minimum


def test_f4_6_windows_production_agent_starts_runtime_without_dev_tray(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The SCM uses the runtime builder without the interactive test option.
    monkeypatch.setenv("PROGRAMDATA", str(tmp_path))
    agent = service_framework._build_production_agent()
    assert [module.name for module in agent.modules] == [
        "connected_resources",  # outbox and recorder start first, T-014/T-053
        "child_requests",  # local requests are answered even on a PC that was never paired, T-100
        "screen_time",
        "app_guard",
        "rule_changes",
        "policy_engine",
        "dns_guard",
        "dns_config",
        "tray_bridge",
        "tray_supervisor",
        "lock_coordinator",
    ]
    assert agent.ctx.data_dir == tmp_path / "OGK"
    assert agent.ctx.data_dir.is_dir()


def test_f4_6_windows_svcotherex_acknowledges_power_when_host_is_stopping() -> None:
    from ogk_agent.platform.session_signals import PBT_APMSUSPEND
    from ogk_agent.service.bus_messages import PowerEvent

    events: list[object] = []

    class StoppingHost(StubHost):
        def publish(self, event: object) -> bool:
            events.append(event)
            return False

    service, _ = bare_service(StoppingHost())
    assert service.SvcOtherEx(win32service.SERVICE_CONTROL_POWEREVENT, PBT_APMSUSPEND, None) is None
    assert events == [PowerEvent("suspend")]
