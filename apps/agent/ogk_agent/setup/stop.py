"""`setup stop`: stop the running service and pinned tray before an upgrade copy (spec §0b, §2.2 step 6).

Clears SCM failure actions first so Windows cannot automatically restart the
service while Inno Setup replaces the executables, then stops `OGKService` and
waits for its process ID to exit (30 s), then terminates `ogk-tray.exe` processes
matching the pinned install path.

Owner: SV-Client · Task: T-060
"""

from __future__ import annotations

from pathlib import Path

import structlog

from ogk_agent.platform.setup_ports import SetupHost, SetupHostError
from ogk_agent.service.identity import SERVICE_NAME
from ogk_agent.setup.result import TRAY_SUBPATH, StepResult
from ogk_agent.setup.service_guard import service_conflict

log = structlog.get_logger()
STOP_TIMEOUT_SEC = 30.0


def run_stop(*, host: SetupHost, install_dir: Path, timeout_sec: float = STOP_TIMEOUT_SEC) -> StepResult:
    """Clear recovery actions, stop `OGKService`, wait for PID exit, and stop pinned tray processes.

    Owner: SV-Client · Task: T-060
    """
    try:
        if not host.is_elevated():
            log.warning("setup_stop_failed", code="not_elevated")
            return StepResult(1, "not_elevated", "installer.not_elevated")
        if (conflict := service_conflict(host, install_dir, event="setup_stop_failed")) is not None:
            return conflict
        service = host.query_service(SERVICE_NAME)
        if service.exists:
            host.clear_failure_actions(SERVICE_NAME)
            host.stop_service(SERVICE_NAME, timeout_sec=timeout_sec)
        stopped = host.stop_tray_processes(install_dir / TRAY_SUBPATH)
    except SetupHostError as exc:
        log.warning("setup_stop_failed", code=exc.code)
        return StepResult(1, "stop_failed", "installer.stop_failed")
    except Exception as exc:
        log.warning("setup_stop_failed", code="stop_failed", error_type=type(exc).__name__)
        return StepResult(1, "stop_failed", "installer.stop_failed")
    log.info("setup_stop_ok", code="ok", count=stopped)
    return StepResult(0, "ok", "installer.stop_ok")
