"""`setup apply`: Phase B installation and upgrade configuration (spec §0b, §2.2 steps 8-12).

Order of operations:
1. Check elevation, child account, and `data_dir` safety; harden `ProgramData\\OGK`
   with a clean protected SYSTEM + Administrators DACL BEFORE writing any secret.
2. On a fresh install (no `config.toml` yet) or with `--reprovision`: validate
   and apply the provisioning bundle, sealing the refresh token with DPAPI, then
   lock `ProgramData\\OGK\\secrets` to SYSTEM-only LAST.
3. Register or update `OGKService` in place (auto start, catalog display name
   and description, recovery 5/5/30 s, reset 86400, failure flag 1, read-back).
4. Save `HideFastUserSwitching` in `install_state.json` ONLY if not yet saved,
   then set it to 1 (`REG_DWORD`, 64-bit view).
5. Start `OGKService` and wait for RUNNING plus a readable `status.json`.
   Never runs `doh-apply` (owner decision Q3 = b).

Owner: SV-Client · Task: T-060
"""

from __future__ import annotations

import time
from collections.abc import Callable
from pathlib import Path

import structlog

from ogk_agent.platform.ports import SecretStore, SecretStoreError
from ogk_agent.platform.setup_ports import REG_DWORD, SetupHost, SetupHostError
from ogk_agent.service.identity import SERVICE_NAME, service_texts
from ogk_agent.service.status import StatusUnavailable, read_status
from ogk_agent.setup.bundle import BundleError, apply_bundle, provisioning_pending, validate_bundle
from ogk_agent.setup.install_state import (
    INSTALL_STATE_FILENAME,
    InstallStateError,
    SavedRegValue,
    save_install_state_if_absent,
)
from ogk_agent.setup.result import SERVICE_SUBPATH, StepResult, path_is_safe
from ogk_agent.setup.service_guard import service_conflict

log = structlog.get_logger()
DEFAULT_HEALTH_TIMEOUT_SEC = 30.0
_HEALTH_POLL_SEC = 0.5


def _provision_if_needed(
    host: SetupHost,
    *,
    data_dir: Path,
    bundle_dir: Path | None,
    reprovision: bool,
    secret_store: SecretStore,
) -> None:
    """Provision on a fresh install, an interrupted provisioning or `--reprovision`; else keep the enrollment.

    Freshness is read from the files on disk (no `config.toml`, or a `provision.pending` marker left by an
    interrupted run). Without a bundle the secret store is never opened. With a bundle, a missing sealed token
    also counts as fresh, so the bundle can repair it. An interrupted provisioning with no bundle to finish it
    stops with a code instead of starting a half-provisioned service.
    """
    needs_provisioning = reprovision or not (data_dir / "config.toml").is_file() or provisioning_pending(data_dir)
    if bundle_dir is not None and not needs_provisioning:
        try:
            needs_provisioning = secret_store.load("refresh_token") is None
        except SecretStoreError:
            needs_provisioning = True  # a sealed token that cannot be read is as good as missing: the bundle repairs it
    if bundle_dir is not None and needs_provisioning:
        validated = validate_bundle(bundle_dir, data_dir=data_dir)
        apply_bundle(validated, data_dir=data_dir, secret_store=secret_store)
        host.lock_secrets_dir(data_dir / "secrets")
        return
    if bundle_dir is None and provisioning_pending(data_dir):
        raise BundleError("provision_incomplete")
    if (data_dir / "secrets").is_dir():
        # Ensure `secrets` is locked even when upgrading without reprovisioning.
        host.lock_secrets_dir(data_dir / "secrets")


def _read_hide_fast_user_switching(host: SetupHost) -> SavedRegValue:
    """Read the pre-install value; a type OGK cannot restore raises here, before the service is registered."""
    return SavedRegValue.from_registry(host.read_hide_fast_user_switching())


def _configure_hide_fast_user_switching(host: SetupHost, data_dir: Path, saved: SavedRegValue) -> None:
    """Save the pre-install value once, then enable `HideFastUserSwitching = 1`."""
    save_install_state_if_absent(data_dir / INSTALL_STATE_FILENAME, saved)
    host.write_hide_fast_user_switching(REG_DWORD, 1)


def _wait_for_healthy_status(
    status_path: Path,
    *,
    timeout_sec: float,
    monotonic: Callable[[], float],
    sleep: Callable[[float], None],
) -> bool:
    """Poll `status.json` until the running service publishes a valid snapshot."""
    deadline = monotonic() + timeout_sec
    while True:
        try:
            read_status(status_path)
            return True
        except StatusUnavailable:
            if monotonic() >= deadline:
                return False
            sleep(_HEALTH_POLL_SEC)


def _check_apply_preconditions(host: SetupHost, child_account: str, data_dir: Path) -> StepResult | None:
    """Re-verify elevation, child account and `data_dir` safety before writing anything."""
    if not host.is_elevated():
        return StepResult(1, "not_elevated", "installer.not_elevated")
    account_state = host.child_account_status(child_account)
    if account_state == "not_found":
        return StepResult(1, "child_not_found", "installer.child_not_found")
    if account_state == "admin":
        return StepResult(1, "child_is_admin", "installer.child_is_admin")
    if not path_is_safe(host.inspect_path(data_dir)):
        return StepResult(1, "unsafe_path", "installer.unsafe_path", {"path": str(data_dir)})
    return None


def _execute_apply_steps(
    host: SetupHost,
    *,
    install_dir: Path,
    data_dir: Path,
    secret_store: SecretStore,
    bundle_dir: Path | None,
    reprovision: bool,
    health_timeout_sec: float,
    monotonic: Callable[[], float],
    sleep: Callable[[float], None],
) -> StepResult:
    """Run Phase B mutations, start `OGKService`, and wait for a fresh `status.json`."""
    host.harden_data_dir(data_dir)
    _provision_if_needed(
        host, data_dir=data_dir, bundle_dir=bundle_dir, reprovision=reprovision, secret_store=secret_store
    )
    return start_applied_service(
        host,
        install_dir=install_dir,
        data_dir=data_dir,
        health_timeout_sec=health_timeout_sec,
        monotonic=monotonic,
        sleep=sleep,
    )


def start_applied_service(
    host: SetupHost,
    *,
    install_dir: Path,
    data_dir: Path,
    health_timeout_sec: float = DEFAULT_HEALTH_TIMEOUT_SEC,
    monotonic: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> StepResult:
    """Start the installed service and require it to publish a fresh health snapshot."""
    saved_registry = _read_hide_fast_user_switching(host)  # before the service exists: a bad type stops here
    display_name, description = service_texts()
    host.install_or_update_service(SERVICE_NAME, install_dir / SERVICE_SUBPATH, display_name, description)
    _configure_hide_fast_user_switching(host, data_dir, saved_registry)
    status_path = data_dir / "status.json"
    # Remove any stale snapshot from an earlier run so health check requires a fresh publication.
    status_path.unlink(missing_ok=True)
    host.start_service(SERVICE_NAME, timeout_sec=health_timeout_sec)
    if not _wait_for_healthy_status(status_path, timeout_sec=health_timeout_sec, monotonic=monotonic, sleep=sleep):
        log.warning("setup_apply_failed", code="service_unhealthy")
        return StepResult(1, "service_unhealthy", "installer.service_unhealthy")
    log.info("setup_apply_ok", code="ok")
    return StepResult(0, "ok", "installer.done")


def run_apply(
    *,
    host: SetupHost,
    child_account: str,
    install_dir: Path,
    data_dir: Path,
    secret_store: SecretStore,
    bundle_dir: Path | None = None,
    reprovision: bool = False,
    health_timeout_sec: float = DEFAULT_HEALTH_TIMEOUT_SEC,
    monotonic: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> StepResult:
    """Execute Phase B installation steps and wait for a healthy service.

    Owner: SV-Client · Task: T-060
    """
    try:
        if reprovision and bundle_dir is None:
            # Silently keeping the old enrollment would report success for something that was asked and not done.
            log.warning("setup_apply_refused", code="bundle_required")
            return StepResult(1, "bundle_required", "installer.apply_failed", {"code": "bundle_required"})
        if (err := _check_apply_preconditions(host, child_account, data_dir)) is not None:
            log.warning("setup_apply_refused", code=err.result_code)
            return err
        if (conflict := service_conflict(host, install_dir, event="setup_apply_refused")) is not None:
            return conflict
        return _execute_apply_steps(
            host,
            install_dir=install_dir,
            data_dir=data_dir,
            secret_store=secret_store,
            bundle_dir=bundle_dir,
            reprovision=reprovision,
            health_timeout_sec=health_timeout_sec,
            monotonic=monotonic,
            sleep=sleep,
        )
    except (SetupHostError, BundleError, InstallStateError) as exc:
        log.warning("setup_apply_failed", code=exc.code)
        return StepResult(1, exc.code, "installer.apply_failed", {"code": exc.code})
    except Exception as exc:
        log.warning("setup_apply_failed", code="apply_error", error_type=type(exc).__name__)
        return StepResult(1, "apply_error", "installer.apply_failed", {"code": "apply_error"})
