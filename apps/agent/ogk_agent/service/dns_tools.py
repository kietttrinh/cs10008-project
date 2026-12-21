"""Run DNS maintenance through the same ports used by the agent and its fakes.

Owner: SV-Client · Tasks: T-031, T-052, T-083
"""

import time
from collections.abc import Callable, Sequence
from pathlib import Path

from ogk_agent.modules.dns_config import (
    DnsBackup,
    DnsBackupError,
    RestoreReport,
    restore_adapters_report,
)
from ogk_agent.platform.ports import DohBlocker, DohEndpoint, DohStatus, PortOwnerProbe, SystemDnsConfigurator
from ogk_agent.platform.windows.address_ranges import validate_exempt_address
from ogk_agent.service.config import ConfigError, load_config_lenient

RESTORE_ATTEMPTS = 4
RESTORE_PAUSE_SEC = 2.0


def dns_restore_report(
    configurator: SystemDnsConfigurator,
    backup: DnsBackup,
    *,
    attempts: int = RESTORE_ATTEMPTS,
    pause_sec: float = RESTORE_PAUSE_SEC,
    sleep: Callable[[float], None] | None = None,
) -> RestoreReport:
    """Restore saved adapter settings with retries and report both restored and unmatched counts.

    Windows sometimes answers a CIM query with "Call cancelled" for a few seconds (seen on the
    test machine right after a process was stopped). Restoring is safe to repeat (it only sets
    the saved values again), so a failed attempt is retried a few times before giving up. A
    damaged backup file is NOT retried: that needs a person.

    Owner: SV-Client · Task: T-060
    """
    for attempt in range(attempts):
        try:
            return restore_adapters_report(configurator, backup)
        except DnsBackupError:
            raise
        except Exception:
            if attempt == attempts - 1:
                raise
            (sleep or time.sleep)(pause_sec)  # looked up late so tests can replace it
    return RestoreReport(0, 0)  # unreachable: the loop returns or raises


def dns_restore(
    configurator: SystemDnsConfigurator,
    backup: DnsBackup,
    *,
    attempts: int = RESTORE_ATTEMPTS,
    pause_sec: float = RESTORE_PAUSE_SEC,
    sleep: Callable[[float], None] | None = None,
) -> int:
    """Return the number of adapter families restored from the saved settings."""
    return dns_restore_report(configurator, backup, attempts=attempts, pause_sec=pause_sec, sleep=sleep).restored


def doh_apply(
    blocker: DohBlocker,
    endpoints: Sequence[DohEndpoint],
    *,
    allow_proxy: bool = False,
    dot_server: str | None = None,
) -> DohStatus | None:
    """Set the firewall rules and browser policies, then report what the blocker now owns.

    A failed apply raises. A failing status query after a finished apply gives None, so the caller
    can report it separately instead of calling the finished apply a failure.

    Owner: SV-Client · Tasks: T-081, T-082, T-083
    """
    if dot_server is None:
        blocker.apply(endpoints, allow_proxy=allow_proxy)
    else:
        blocker.apply(endpoints, allow_proxy=allow_proxy, dot_server=dot_server)
    try:
        return blocker.status()
    except Exception:
        return None


def doh_restore(blocker: DohBlocker, *, clear_backup: bool = True) -> int | None:
    """Restore firewall rules and browser policies; return the removed rule count, or None if counting failed.

    Counting is best effort: if `status()` fails before or after (for example a transient
    PowerShell error), `restore()` still runs so the clean-up is never skipped.
    """
    try:
        before: int | None = blocker.status().firewall_rules
    except Exception:
        before = None
    if clear_backup:
        blocker.restore()
    else:
        blocker.restore(clear_backup=False)
    if before is None:
        return None
    try:
        return before - blocker.status().firewall_rules
    except Exception:
        return None


def diagnose(probe: PortOwnerProbe) -> list[str]:
    """Explain who owns port 53 so an administrator can decide what to do."""
    return [
        f"{owner.protocol} pid={owner.pid if owner.pid is not None else 'none'} "
        f"process={owner.process or 'none'} service={owner.service or 'none'}"
        for owner in probe.owners_of(53)
    ] or ["port 53 is free"]


def diagnose_protections(blocker: DohBlocker) -> list[str]:
    """Print administrative diagnostics with policy names and rule counts only.

    Owner: SV-Client · Task: T-081
    """
    status = blocker.status()
    return [
        f"rules={status.firewall_rules} doh={status.doh_rules} dot={status.dot_rules} dns={status.dns_rules}",
        f"policies={','.join(status.browser_policies)}",
    ]


def _without_exemption(blocker: DohBlocker, label: str) -> str:
    """Report `label` (`not_strict` or `refused`) unless the firewall still holds an exemption.

    The settings say "no exemption", so the plan is the full block. If a hole from an earlier strict
    apply is still there, the label alone would hide it, so the readback turns it into `mismatch`.
    No enabled rule at all means nothing is exempt, so the label stays.

    Owner: SV-Client · Task: T-082
    """
    status = blocker.dot_exemption_status(None)
    return f"dot_exemption={'mismatch' if status == 'mismatch' else label}"


def diagnose_dot_exemption(blocker: DohBlocker, config_path: Path) -> str:
    """Report whether the firewall's 853 rules match what the current settings would install.

    Owner: SV-Client · Task: T-082
    """
    try:
        config, dot_error = load_config_lenient(config_path)
    except ConfigError:
        return _without_exemption(blocker, "refused")
    if dot_error is not None:
        return _without_exemption(blocker, "refused")
    if config.dot_mode != "strict":
        return _without_exemption(blocker, "not_strict")
    target = None if config.dot_server is None else validate_exempt_address(config.dot_server)
    if target is None or isinstance(target, str):
        return _without_exemption(blocker, "refused")
    return f"dot_exemption={blocker.dot_exemption_status(str(target))}"
