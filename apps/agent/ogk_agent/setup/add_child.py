"""`setup add-child`: ask the running service to add a second child to a paired PC.

Setup does not call the server. The refresh token belongs to the running service, and a
second user of it would look like theft (S7). Setup checks what it can check locally,
leaves a request in the data folder and waits for the answer (spec T-109 §3.1 Q3).

Owner: SV-Client · Task: T-109
"""

from __future__ import annotations

import secrets
import time
from collections.abc import Callable
from pathlib import Path

from ogk_agent.platform.setup_ports import SetupHost, SetupHostError
from ogk_agent.platform.windows.writer_lock import FileWriterLock
from ogk_agent.service.config import ConfigError, load_config_lenient
from ogk_agent.service.identity import SERVICE_NAME
from ogk_agent.service.profile_requests import Outcome, read_result, remove_request_files, write_request
from ogk_agent.setup.apply import _check_apply_preconditions
from ogk_agent.setup.bundle import provisioning_pending
from ogk_agent.setup.enroll import EnrollmentError
from ogk_agent.setup.pair import _read_code_file
from ogk_agent.setup.result import StepResult
from ogk_agent.setup.service_guard import service_conflict
from ogk_agent.store.profiles import ProfileStore, ProfileStoreCorrupt

WAIT_SEC = 45.0
_POLL_SEC = 0.25


def _refused(code: str) -> StepResult:
    """A refusal that has no sentence of its own names its code."""
    return StepResult(1, code, "installer.apply_failed", {"code": code})


def _check_paired(host: SetupHost, data_dir: Path) -> StepResult | None:
    """A PC paired by code has a device ID and an account map; a developer bundle has no map."""
    config_path = data_dir / "config.toml"
    if not config_path.is_file() or provisioning_pending(data_dir):
        return _refused("pair_first")
    config, _dot_error = load_config_lenient(config_path)
    if config.device_id is None or not (data_dir / "profiles.json").is_file():
        return _refused("pair_first")
    if host.query_service(SERVICE_NAME).state != "RUNNING":
        return _refused("service_not_running")
    return None


def _to_result(outcome: Outcome) -> StepResult:
    if outcome.code == "ok":
        return StepResult(0, "ok", "installer.done")
    if outcome.code == "pair_first":
        return _refused(outcome.code)
    params: dict[str, object] = {}
    if outcome.code == "too_many_tries":
        params = {"seconds": 60 if outcome.seconds is None else outcome.seconds}
    return StepResult(1, outcome.code, f"installer.pair.{outcome.code}", params)


def _ask_service(
    data_dir: Path,
    sid: str,
    code: str,
    monotonic: Callable[[], float],
    sleep: Callable[[float], None],
) -> Outcome:
    """Leave one request and wait; both files are removed on every way out."""
    request_id = secrets.token_hex(16)
    remove_request_files(data_dir)
    try:
        write_request(data_dir, request_id, sid, code)
        deadline = monotonic() + WAIT_SEC
        while monotonic() < deadline:
            sleep(_POLL_SEC)
            if (outcome := read_result(data_dir, request_id)) is not None:
                return outcome
    finally:
        remove_request_files(data_dir)
    # The account was not bound when we asked, so a binding now is the answer that came late.
    bound = ProfileStore(data_dir / "profiles.json").child_of(sid) is not None
    return Outcome("ok" if bound else "outcome_unknown")


def run_add_child(
    *,
    host: SetupHost,
    child_account: str,
    install_dir: Path,
    data_dir: Path,
    code_file: Path,
    monotonic: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> StepResult:
    """Add one Standard account as another child, consuming the code file on every exit path.

    The data folder is not hardened again here: that would reset the SYSTEM-only rights of
    `secrets`, and the installer has just run `setup apply`, which set both.

    Owner: SV-Client · Task: T-109
    """
    try:
        code = _read_code_file(code_file)
        if (result := _check_apply_preconditions(host, child_account, data_dir)) is not None:
            return result
        if (result := service_conflict(host, install_dir, event="setup_add_child_refused")) is not None:
            return result
        if (result := _check_paired(host, data_dir)) is not None:
            return result
        with FileWriterLock(data_dir, filename="pair.lock").acquire():
            sid = host.account_sid(child_account)
            # Only the server knows which child a code is for, so any bound account is refused.
            if ProfileStore(data_dir / "profiles.json").child_of(sid) is not None:
                return _to_result(Outcome("account_mapped"))
            return _to_result(_ask_service(data_dir, sid, code, monotonic, sleep))
    except EnrollmentError as exc:
        return _to_result(Outcome(exc.code))
    except (ConfigError, SetupHostError) as exc:
        return _refused(exc.code)
    except ProfileStoreCorrupt:
        return _refused("profiles_corrupt")
    except Exception:
        return _refused("apply_error")
