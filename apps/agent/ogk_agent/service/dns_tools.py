"""Run DNS maintenance through the same ports used by the agent and its fakes.

Owner: SV-Client · Tasks: T-031, T-052
"""

import time
from collections.abc import Callable

from ogk_agent.modules.dns_config import DnsBackup, DnsBackupError, restore_adapters
from ogk_agent.platform.ports import DohBlocker, PortOwnerProbe, SystemDnsConfigurator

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


def doh_restore(blocker: DohBlocker) -> int:
    """Count removed firewall rules using the blocker's own ownership information."""
    before = blocker.status().firewall_rules
    blocker.restore()
    return before - blocker.status().firewall_rules


def diagnose(probe: PortOwnerProbe) -> list[str]:
    """Explain who owns port 53 so an administrator can decide what to do."""
    return [
        f"{owner.protocol} pid={owner.pid if owner.pid is not None else 'none'} "
        f"process={owner.process or 'none'} service={owner.service or 'none'}"
        for owner in probe.owners_of(53)
    ] or ["port 53 is free"]
