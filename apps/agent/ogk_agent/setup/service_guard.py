"""One check shared by `apply`, `stop` and `remove`: is `OGKService` really ours?

Owner: SV-Client · Task: T-060
"""

from __future__ import annotations

from pathlib import Path

import structlog

from ogk_agent.platform.setup_ports import SetupHost
from ogk_agent.service.identity import SERVICE_NAME
from ogk_agent.setup.result import SERVICE_SUBPATH, StepResult, normalize_bin_path

log = structlog.get_logger()
DELETE_PENDING = "DELETE_PENDING"


def service_conflict(host: SetupHost, install_dir: Path, *, event: str) -> StepResult | None:
    """Refuse to touch an `OGKService` whose image path is not the pinned OGK path (another program, or a swap).

    A service already marked for deletion (`DELETE_PENDING`) reports no image path and accepts no change, so there
    is nothing to protect there. `event` names the log line of the caller; only the fixed code is logged.
    """
    service = host.query_service(SERVICE_NAME)
    if not service.exists or service.state == DELETE_PENDING:
        return None
    if normalize_bin_path(service.bin_path) == normalize_bin_path(str(install_dir / SERVICE_SUBPATH)):
        return None
    log.warning(event, code="service_conflict")
    return StepResult(1, "service_conflict", "installer.conflict", {"reason": "service_conflict"})
