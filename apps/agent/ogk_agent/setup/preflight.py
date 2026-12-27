"""`setup preflight`: read-only Phase A checks before any machine change (spec §0b, §2.2).

Checks elevation, child account group membership (including nested groups),
existing `OGKService` image path, install/data folder security, pre-existing
loopback resolvers, and the optional provisioning bundle or connection folder.
Changes nothing on the machine.

Owner: SV-Client · Task: T-060
"""

from __future__ import annotations

from pathlib import Path

import structlog

from ogk_agent.modules.dns_config import (
    BACKUP_FILENAME,
    DnsBackup,
    adapter_guids_of,
    backup_matches_adapter,
    is_ogk_loopback,
)
from ogk_agent.platform.ports import SystemDnsConfigurator
from ogk_agent.platform.setup_ports import AccountRow, SetupHost, SetupHostError
from ogk_agent.service.identity import SERVICE_NAME
from ogk_agent.setup.accounts import FIRST_REGULAR_ACCOUNT_RID
from ogk_agent.setup.bundle import BundleError, validate_bundle
from ogk_agent.setup.connection import validate_connection_folder
from ogk_agent.setup.result import (
    SERVICE_SUBPATH,
    StepResult,
    is_loopback_address,
    normalize_bin_path,
    path_is_safe,
)

log = structlog.get_logger()


def _find_account_row(host: SetupHost, name: str) -> AccountRow | None:
    """Read extra account details when Windows enumeration is available.

    Owner: SV-Client · Task: T-116
    """
    try:
        rows = host.list_accounts()
    except SetupHostError:
        return None
    folded = name.casefold()
    return next((row for row in rows if row.name.casefold() == folded), None)


def _child_refusal_code(host: SetupHost, name: str) -> str | None:
    """Use the account flags and RID alongside the existing membership check.

    Owner: SV-Client · Task: T-116
    """
    row = _find_account_row(host, name)
    status = host.child_account_status(name)
    if status == "not_found":
        return "child_not_found"
    if status == "admin":
        return "child_is_admin"
    if row is not None and row.rid < FIRST_REGULAR_ACCOUNT_RID:
        return "child_builtin"
    # Last: built-in accounts are usually off as well, and turning one on would not make it usable.
    if row is not None and row.disabled:
        return "child_disabled"
    return None


def _check_child_account(host: SetupHost, child_account: str) -> StepResult | None:
    """Refuse accounts that cannot be used as a child account.

    Owner: SV-Client · Task: T-116
    """
    if not child_account.strip():
        return StepResult(2, "usage", "installer.usage")
    if (code := _child_refusal_code(host, child_account)) is not None:
        log.warning("setup_preflight_failed", code=code)
        return StepResult(1, code, f"installer.{code}")
    return None


def _check_service_and_paths(
    host: SetupHost,
    *,
    install_dir: Path,
    data_dir: Path,
) -> tuple[bool, StepResult | None]:
    """Check existing service ownership and folder security; return (is_ogk_upgrade, error)."""
    service = host.query_service(SERVICE_NAME)
    expected_bin = normalize_bin_path(str(install_dir / SERVICE_SUBPATH))
    is_ogk_upgrade = False
    if service.exists:
        if normalize_bin_path(service.bin_path) != expected_bin:
            log.warning("setup_preflight_failed", code="service_conflict")
            return False, StepResult(1, "service_conflict", "installer.conflict", {"reason": "service_conflict"})
        is_ogk_upgrade = True

    for target in (install_dir, data_dir):
        if not path_is_safe(host.inspect_path(target)):
            log.warning("setup_preflight_failed", code="unsafe_path")
            return is_ogk_upgrade, StepResult(1, "unsafe_path", "installer.unsafe_path", {"path": str(target)})
    return is_ogk_upgrade, None


def _check_folder(bundle_dir: Path | None, connection_dir: Path | None, data_dir: Path) -> StepResult | None:
    """Validate the chosen folder with the check that `apply` or `pair` makes later, when it is too late to say no."""
    try:
        if bundle_dir is not None:
            validate_bundle(bundle_dir, data_dir=data_dir)
        if connection_dir is not None:
            validate_connection_folder(connection_dir)
    except BundleError as exc:
        log.warning("setup_preflight_failed", code=exc.code)
        return StepResult(1, "bundle_invalid", "installer.bundle_invalid")
    return None


def _check_loopback(
    dns_configurator: SystemDnsConfigurator,
    *,
    data_dir: Path,
    is_ogk_upgrade: bool,
) -> StepResult | None:
    """Refuse any loopback resolver OGK did not write, per adapter."""
    adapters = dns_configurator.adapters()
    guids = adapter_guids_of(dns_configurator)
    saved = (DnsBackup(data_dir / BACKUP_FILENAME).load() or []) if is_ogk_upgrade else []
    for adapter in adapters:
        if not any(is_loopback_address(server) for server in adapter.servers):
            continue
        # OGK's own only when the adapter is in the backup AND its servers are exactly what OGK writes.
        if not (backup_matches_adapter(saved, adapter, guids.get(adapter.index)) and is_ogk_loopback(adapter)):
            log.warning("setup_preflight_failed", code="loopback_conflict")
            return StepResult(1, "loopback_conflict", "installer.conflict", {"reason": "loopback_conflict"})
    return None


def run_preflight(
    *,
    host: SetupHost,
    dns_configurator: SystemDnsConfigurator,
    child_account: str,
    install_dir: Path,
    data_dir: Path,
    bundle_dir: Path | None = None,
    connection_dir: Path | None = None,
) -> StepResult:
    """Run all Phase A preflight checks without modifying the machine.

    Owner: SV-Client · Task: T-060
    """
    try:
        if not host.is_elevated():
            log.warning("setup_preflight_failed", code="not_elevated")
            return StepResult(1, "not_elevated", "installer.not_elevated")
        if (err := _check_child_account(host, child_account)) is not None:
            return err
        is_ogk_upgrade, err = _check_service_and_paths(host, install_dir=install_dir, data_dir=data_dir)
        if err is not None:
            return err
        if (err := _check_loopback(dns_configurator, data_dir=data_dir, is_ogk_upgrade=is_ogk_upgrade)) is not None:
            return err
        if (err := _check_folder(bundle_dir, connection_dir, data_dir)) is not None:
            return err
    except SetupHostError as exc:
        log.warning("setup_preflight_failed", code=exc.code)
        return StepResult(1, exc.code, "installer.apply_failed", {"code": exc.code})
    except Exception as exc:
        log.warning("setup_preflight_failed", code="preflight_error", error_type=type(exc).__name__)
        return StepResult(1, "preflight_error", "installer.apply_failed", {"code": "preflight_error"})
    log.info("setup_preflight_ok", code="ok")
    return StepResult(0, "ok", "installer.preflight_ok")
