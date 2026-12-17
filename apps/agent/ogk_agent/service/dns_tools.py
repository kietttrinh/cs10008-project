"""Run DNS maintenance through the same ports used by the agent and its fakes.

Owner: SV-Client · Tasks: T-031, T-052, T-083
"""

import time
from collections.abc import Callable, Sequence

from ogk_agent.modules.dns_config import DnsBackup, DnsBackupError, restore_adapters
from ogk_agent.platform.ports import DohBlocker, DohEndpoint, DohStatus, PortOwnerProbe, SystemDnsConfigurator

RESTORE_ATTEMPTS = 4
RESTORE_PAUSE_SEC = 2.0


def dns_restore(
    configurator: SystemDnsConfigurator,
    backup: DnsBackup,
    *,
    attempts: int = RESTORE_ATTEMPTS,
    pause_sec: float = RESTORE_PAUSE_SEC,
    sleep: Callable[[float], None] | None = None,
) -> int:
    """Return the number of adapter families restored from the saved settings.

    Windows sometimes answers a CIM query with "Call cancelled" for a few seconds (seen on the
    test machine right after a process was stopped). Restoring is safe to repeat (it only sets
    the saved values again), so a failed attempt is retried a few times before giving up. A
    damaged backup file is NOT retried: that needs a person.
    """
    for attempt in range(attempts):
        try:
            return restore_adapters(configurator, backup)
        except DnsBackupError:
            raise
        except Exception:
            if attempt == attempts - 1:
                raise
            (sleep or time.sleep)(pause_sec)  # looked up late so tests can replace it
    return 0  # unreachable: the loop returns or raises


def doh_apply(blocker: DohBlocker, endpoints: Sequence[DohEndpoint], *, allow_proxy: bool = False) -> DohStatus | None:
    """Set the firewall rules and browser policies, then report what the blocker now owns.

    A failed apply raises. A failing status query after a finished apply gives None, so the caller
    can report it separately instead of calling the finished apply a failure.

    Owner: SV-Client · Tasks: T-081, T-083
    """
    blocker.apply(endpoints, allow_proxy=allow_proxy)
    try:
        return blocker.status()
    except Exception:
        return None


def doh_restore(blocker: DohBlocker) -> int | None:
    """Restore firewall rules and browser policies; return the removed rule count, or None if counting failed.

    Counting is best effort: if `status()` fails before or after (for example a transient
    PowerShell error), `restore()` still runs so the clean-up is never skipped.
    """
    try:
        before: int | None = blocker.status().firewall_rules
    except Exception:
        before = None
    blocker.restore()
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
