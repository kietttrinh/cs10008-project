"""The handle-based way to end a process: identity is checked on the handle that is then used.

Owner: SV-Client · Task: T-030 (review item S7)
"""

from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta, timezone
from unittest.mock import Mock

import psutil
import pytest
from ogk_agent.platform.fake.process_handles import FakeProcessHandleApi
from ogk_agent.platform.windows import process_monitor as wmi_monitor
from ogk_agent.platform.windows.process_handles import filetime_to_epoch, terminate_by_handle

CREATED = 1_700_000_000.0


def test_a_matching_creation_time_ends_the_process_and_closes_the_handle() -> None:
    api = FakeProcessHandleApi({100: CREATED})
    assert terminate_by_handle(api, 100, CREATED + 0.0005)  # within the 1 ms tolerance
    assert api.terminated == [100]
    assert api.open_handles == 0


def test_a_different_creation_time_is_refused_and_the_handle_is_still_closed() -> None:
    api = FakeProcessHandleApi({100: CREATED})
    assert not terminate_by_handle(api, 100, CREATED + 0.002)  # a PID reused by another program
    assert api.terminated == []
    assert api.open_handles == 0


def test_a_process_that_cannot_be_opened_is_not_ended() -> None:
    gone = FakeProcessHandleApi({})
    assert not terminate_by_handle(gone, 100, CREATED)
    denied = FakeProcessHandleApi({100: CREATED}, deny_open=True)
    assert not terminate_by_handle(denied, 100, CREATED)
    assert denied.terminated == []


@pytest.mark.parametrize("failing", ["creation_time", "terminate"])
def test_a_failure_after_opening_is_reported_as_not_ended_and_closes_the_handle(failing: str) -> None:
    api = FakeProcessHandleApi({100: CREATED}, fail_at=failing)
    assert not terminate_by_handle(api, 100, CREATED)
    assert api.terminated == []
    assert api.open_handles == 0


def test_the_handle_pins_the_process_even_if_the_pid_is_reused_afterwards() -> None:
    """The point of S7: after the check there is no second lookup by PID that could hit a newcomer."""
    api = FakeProcessHandleApi({100: CREATED})

    def reuse_pid_after_open() -> None:
        api.processes[100] = CREATED + 50.0  # a new, innocent process takes the PID number

    api.after_open = reuse_pid_after_open
    assert terminate_by_handle(api, 100, CREATED)
    assert api.terminated_creation_times == [CREATED]  # the ORIGINAL process was ended, not the newcomer
    assert api.processes[100] == CREATED + 50.0


def test_filetime_values_become_epoch_seconds() -> None:
    assert filetime_to_epoch(116_444_736_000_000_000) == 0.0  # 1970-01-01 in 100 ns steps since 1601
    assert filetime_to_epoch(116_444_736_000_000_000 + 15_000_000) == 1.5
    assert filetime_to_epoch(datetime(1970, 1, 1, 0, 0, 2, tzinfo=UTC)) == 2.0
    assert filetime_to_epoch(datetime(1970, 1, 1, 0, 0, 2)) == 2.0  # naive means UTC, as pywin32 returns it
    plus_two = timezone(timedelta(hours=2))
    assert filetime_to_epoch(datetime(1970, 1, 1, 2, 0, 0, tzinfo=plus_two)) == 0.0


@pytest.mark.parametrize("bad", [None, "now", 1.5, True])
def test_unsupported_filetime_types_are_rejected(bad: object) -> None:
    with pytest.raises(TypeError):
        filetime_to_epoch(bad)


def _no_psutil(monkeypatch: pytest.MonkeyPatch) -> Mock:
    process = Mock(side_effect=AssertionError("the PID must not be looked up through psutil"))
    monkeypatch.setattr(psutil, "Process", process)
    return process


def test_the_wmi_monitor_ends_through_the_handle_api(monkeypatch: pytest.MonkeyPatch) -> None:
    _no_psutil(monkeypatch)
    api = FakeProcessHandleApi({100: CREATED})
    assert wmi_monitor.WmiProcessMonitor(handle_api=api).terminate(100, CREATED)
    assert api.terminated == [100]


def test_a_refused_handle_is_a_failure_and_never_falls_back_to_psutil(monkeypatch: pytest.MonkeyPatch) -> None:
    process = _no_psutil(monkeypatch)
    api = FakeProcessHandleApi({100: CREATED}, deny_open=True)
    assert not wmi_monitor.WmiProcessMonitor(handle_api=api).terminate(100, CREATED)
    process.assert_not_called()


@pytest.mark.parametrize("pid", [0, 4, os.getpid()])
def test_protected_pids_are_refused_before_a_handle_is_opened(pid: int) -> None:
    api = FakeProcessHandleApi({pid: CREATED})
    assert not wmi_monitor.WmiProcessMonitor(handle_api=api).terminate(pid, CREATED)
    assert api.opened == []


def test_without_a_handle_api_the_psutil_path_is_used(monkeypatch: pytest.MonkeyPatch) -> None:
    process = Mock(**{"create_time.return_value": 10.0})
    monkeypatch.setattr(psutil, "Process", Mock(return_value=process))
    assert wmi_monitor.WmiProcessMonitor(handle_api=None).terminate(101, 10.0)
    process.terminate.assert_called_once()


def test_off_windows_the_automatic_choice_is_the_psutil_path() -> None:
    """On macOS and Linux there is no handle API, so `handle_api` stays None by itself."""
    if os.name == "nt":
        pytest.skip("on Windows the real handle API is chosen")
    assert wmi_monitor.WmiProcessMonitor()._handles is None
