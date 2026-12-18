"""`setup remove`: strict-order uninstall that restores every setting before deleting (spec §0b, §2.4).

Strict order (any failure in steps 1-4 aborts with exit 1 BEFORE anything is deleted):
0. If `OGKService` exists with an image path other than the pinned OGK path, stop with `service_conflict` and touch
   nothing (checked again right before step 5). A service already `DELETE_PENDING` skips disable and stop.
1. Disable `OGKService`, clear failure actions, stop service (wait for PID exit), stop pinned tray.
2. Restore DNS via `dns_restore`, restore DoH/browser policies via `doh_restore`, and sweep any
   remaining OGK firewall rules (`OGK-hard-*` group or `OGK block ` prefix only).
3. Restore `HideFastUserSwitching` from `install_state.json` ONLY if the current value is still
   OGK's `1` (`REG_DWORD`). Missing state is a no-op; corrupt state or a changed value is reported
   and left untouched.
4. Verify BEFORE deleting (deletion gate — any failure exits 1 with nothing deleted):
   - no adapter (including disconnected and renamed ones) is left on loopback DNS;
   - no DNS backup entry that OGK pointed at loopback (`pointed`) is unmatched, DHCP or static (if any is,
     report it so the backup survives);
   - an ordinary OS DNS lookup succeeds.
5. Delete `OGKService` (wait out `DELETE_PENDING`), take ownership of `ProgramData\\OGK` (including
   `secrets`) and delete `ProgramData\\OGK`.
6. Enumerate user profiles from `ProfileList`; refuse reparse points at every level (`AppData`,
   `Roaming`, `OGK`, `prefs.json`); delete only the regular file `prefs.json` and remove `OGK`
   if empty. This step runs after everything is gone, so it never aborts: a failure is reported as
   `prefs_cleanup_skipped` and the next profile is tried.

Owner: SV-Client · Task: T-060
"""

from __future__ import annotations

import time
from collections.abc import Callable
from pathlib import Path

import structlog

from ogk_agent.modules.dns_config import DnsBackup, DnsBackupError, RestoreReport
from ogk_agent.platform.ports import DohBackupError, DohBlocker, DohBusyError, SystemDnsConfigurator
from ogk_agent.platform.setup_ports import REG_DWORD, SetupHost, SetupHostError
from ogk_agent.service.dns_tools import dns_restore_report, doh_restore
from ogk_agent.service.identity import SERVICE_NAME
from ogk_agent.setup.install_state import INSTALL_STATE_FILENAME, InstallStateError, load_install_state
from ogk_agent.setup.result import (
    SERVICE_SUBPATH,
    TRAY_SUBPATH,
    StepResult,
    has_loopback_adapter,
    normalize_bin_path,
)

log = structlog.get_logger()
DEFAULT_VERIFY_HOST = "example.com"
DNS_VERIFY_ATTEMPTS = 5
DNS_VERIFY_PAUSE_SEC = 2.0
_DELETE_PENDING = "DELETE_PENDING"


def _service_conflict(host: SetupHost, install_dir: Path) -> StepResult | None:
    """Refuse to touch an `OGKService` whose image path is not the pinned OGK path (another program, or a swap).

    A service already marked for deletion (`DELETE_PENDING`) reports no image path and accepts no change, so there
    is nothing to protect there. Checked before the first SCM change and again right before the delete.
    """
    service = host.query_service(SERVICE_NAME)
    if not service.exists or service.state == _DELETE_PENDING:
        return None
    if normalize_bin_path(service.bin_path) == normalize_bin_path(str(install_dir / SERVICE_SUBPATH)):
        return None
    log.warning("setup_remove_aborted", code="service_conflict")
    return StepResult(1, "service_conflict", "installer.conflict", {"reason": "service_conflict"})


def _stop_enforcement(host: SetupHost, install_dir: Path) -> None:
    """Step 1: disable, clear recovery, stop service and wait for PID exit, stop pinned tray.

    A service that is already `DELETE_PENDING` (error 1072) cannot be disabled or stopped: skip those two and go on.
    """
    service = host.query_service(SERVICE_NAME)
    if service.exists and service.state != _DELETE_PENDING:
        host.set_service_disabled(SERVICE_NAME)
        host.clear_failure_actions(SERVICE_NAME)
        host.stop_service(SERVICE_NAME, timeout_sec=30.0)
    host.stop_tray_processes(install_dir / TRAY_SUBPATH)


def _restore_hide_fast_user_switching(host: SetupHost, data_dir: Path, reported: list[str]) -> None:
    """Step 3: restore `HideFastUserSwitching` only if unchanged from OGK's `1`."""
    try:
        state = load_install_state(data_dir / INSTALL_STATE_FILENAME)
    except InstallStateError as exc:
        log.warning("setup_remove_state_corrupt", code=exc.code)
        reported.append(exc.code)
        return
    if state is None:
        return
    current = host.read_hide_fast_user_switching()
    saved = state.hide_fast_user_switching.to_registry()
    # Already equals the saved original (e.g. re-run after an earlier gate abort): done, report nothing.
    if current == saved:
        return
    # Only touch the registry value if it is still the exact DWORD 1 that OGK wrote.
    if not (current.exists and current.reg_type == REG_DWORD and current.data == 1):
        reported.append("hide_fast_user_switching_changed")
        return
    if not saved.exists:
        host.delete_hide_fast_user_switching()
    elif saved.reg_type is not None and saved.data is not None:
        host.write_hide_fast_user_switching(saved.reg_type, saved.data)


def _cleanup_one_profile(host: SetupHost, profile_root: Path) -> None:
    """Delete `prefs.json` of one profile unless any level on the way is a reparse point."""
    app_data = profile_root / "AppData"
    roaming = app_data / "Roaming"
    ogk_dir = roaming / "OGK"
    prefs = ogk_dir / "prefs.json"
    # Check every level, including the profile root itself, for a junction/symlink.
    if any(host.inspect_path(level).is_reparse for level in (profile_root, app_data, roaming, ogk_dir, prefs)):
        log.warning("setup_remove_reparse_skipped", code="reparse_point_skipped")
        return
    if prefs.is_file() and not prefs.is_symlink():
        prefs.unlink(missing_ok=True)
    if ogk_dir.is_dir() and not any(ogk_dir.iterdir()):
        ogk_dir.rmdir()


def _cleanup_user_prefs(host: SetupHost, reported: list[str]) -> None:
    """Step 6: delete only regular `prefs.json` files across user profiles, refusing reparse points.

    This runs after the service and the data are already gone, so it must never abort: any failure (the profile
    list, an inspection, a file in use) is reported as `prefs_cleanup_skipped` and the next profile is tried.
    The profile path is never logged (NT2).
    """
    try:
        profiles = host.list_user_profile_dirs()
    except Exception:
        profiles = []
        _report_prefs_skipped(reported)
    for profile_root in profiles:
        try:
            _cleanup_one_profile(host, profile_root)
        except Exception:
            _report_prefs_skipped(reported)


def _report_prefs_skipped(reported: list[str]) -> None:
    log.warning("setup_remove_prefs_skipped", code="prefs_cleanup_skipped")
    if "prefs_cleanup_skipped" not in reported:
        reported.append("prefs_cleanup_skipped")


def _delete_service_and_data(host: SetupHost, data_dir: Path) -> None:
    """Step 5: delete `OGKService` and `ProgramData\\OGK` after verification has passed."""
    if host.query_service(SERVICE_NAME).exists:
        host.delete_service(SERVICE_NAME, timeout_sec=30.0)
    if data_dir.exists():
        host.prepare_dir_for_delete(data_dir)
        host.remove_tree_safe(data_dir)


def _verify_dns_with_retries(
    host: SetupHost,
    verify_host: str,
    *,
    attempts: int = DNS_VERIFY_ATTEMPTS,
    pause_sec: float = DNS_VERIFY_PAUSE_SEC,
    sleep: Callable[[float], None] = time.sleep,
) -> bool:
    """Retry the OS DNS lookup check so transient post-restore resolver delays do not abort uninstall."""
    for attempt in range(attempts):
        if host.verify_dns_lookup(verify_host):
            return True
        if attempt + 1 < attempts:
            sleep(pause_sec)
    return False


def _verify_before_delete(
    host: SetupHost,
    dns_configurator: SystemDnsConfigurator,
    restore_report: RestoreReport,
    verify_host: str,
    *,
    sleep: Callable[[float], None] = time.sleep,
) -> StepResult | None:
    """Step 4 deletion gate: check loopback, unmatched backups, and OS DNS lookup.

    Returns a failing `StepResult` (exit 1) if any condition fails so nothing is
    deleted and all backups remain on disk for inspection or retry.
    """
    if has_loopback_adapter(dns_configurator.adapters()):
        log.warning("setup_remove_aborted", code="loopback_remains")
        return StepResult(1, "loopback_remains", "installer.uninstall.loopback_remains")
    if restore_report.unmatched > 0:
        log.warning("setup_remove_aborted", code="dns_backup_unmatched", count=restore_report.unmatched)
        return StepResult(
            1,
            "dns_backup_unmatched",
            "installer.uninstall.backup_unmatched",
            {"count": restore_report.unmatched},
        )
    if not _verify_dns_with_retries(host, verify_host, sleep=sleep):
        log.warning("setup_remove_aborted", code="dns_verify_failed")
        return StepResult(1, "dns_verify_failed", "installer.uninstall.dns_verify_failed")
    return None


def _restore_and_verify(
    host: SetupHost,
    *,
    dns_configurator: SystemDnsConfigurator,
    dns_backup: DnsBackup,
    doh_blocker: DohBlocker,
    install_dir: Path,
    data_dir: Path,
    verify_host: str,
    sleep: Callable[[float], None],
    reported: list[str],
) -> StepResult | None:
    """Steps 1 to 4: stop, restore everything, then the deletion gate. A non-None result means: delete nothing."""
    if (conflict := _service_conflict(host, install_dir)) is not None:
        return conflict
    _stop_enforcement(host, install_dir)
    restore_report = dns_restore_report(dns_configurator, dns_backup)
    doh_restore(doh_blocker, clear_backup=False)
    reported.extend(doh_blocker.unrestored_policies)
    host.remove_ogk_firewall_rules()
    _restore_hide_fast_user_switching(host, data_dir, reported)
    gate_error = _verify_before_delete(host, dns_configurator, restore_report, verify_host, sleep=sleep)
    if gate_error is not None:
        return gate_error
    return _service_conflict(host, install_dir)  # again, right before the delete


def _remove_success(reported: list[str]) -> StepResult:
    """The success result: plain `ok`, or `ok_reported` listing what was left alone (changed by someone else)."""
    if reported:
        detail = ", ".join(reported)
        log.info("setup_remove_ok", code="ok_reported", count=len(reported))
        return StepResult(0, "ok_reported", "installer.uninstall.reported", {"detail": detail})
    log.info("setup_remove_ok", code="ok")
    return StepResult(0, "ok", "installer.uninstall.done")


def _remove_failure(exc: Exception) -> StepResult:
    """Map a failure to exit 1: a known error keeps its fixed code, anything else is a plain `remove_failed`."""
    if isinstance(exc, SetupHostError | DnsBackupError | DohBackupError | DohBusyError):
        code = getattr(exc, "code", str(exc)) or "remove_failed"
        log.warning("setup_remove_failed", code=code)
    else:
        code = "remove_failed"
        log.warning("setup_remove_failed", code=code, error_type=type(exc).__name__)
    return StepResult(1, code, "installer.uninstall.failed", {"code": code})


def run_remove(
    *,
    host: SetupHost,
    dns_configurator: SystemDnsConfigurator,
    dns_backup: DnsBackup,
    doh_blocker: DohBlocker,
    install_dir: Path,
    data_dir: Path,
    verify_host: str = DEFAULT_VERIFY_HOST,
    sleep: Callable[[float], None] = time.sleep,
) -> StepResult:
    """Run uninstall steps 1-6 in strict order, aborting before delete on any earlier failure.

    Owner: SV-Client · Task: T-060
    """
    reported: list[str] = []
    try:
        if not host.is_elevated():
            return StepResult(1, "not_elevated", "installer.not_elevated")
        refusal = _restore_and_verify(
            host,
            dns_configurator=dns_configurator,
            dns_backup=dns_backup,
            doh_blocker=doh_blocker,
            install_dir=install_dir,
            data_dir=data_dir,
            verify_host=verify_host,
            sleep=sleep,
            reported=reported,
        )
        if refusal is not None:
            return refusal
        _delete_service_and_data(host, data_dir)
        _cleanup_user_prefs(host, reported)
    except Exception as exc:
        return _remove_failure(exc)
    return _remove_success(reported)
