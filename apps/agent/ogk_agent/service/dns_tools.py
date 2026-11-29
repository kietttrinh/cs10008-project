"""Run DNS maintenance through the same ports used by the agent and its fakes.

Owner: SV-Client · Tasks: T-031, T-052
"""

from ogk_agent.modules.dns_config import DnsBackup, restore_adapters
from ogk_agent.platform.ports import DohBlocker, PortOwnerProbe, SystemDnsConfigurator


def dns_restore(configurator: SystemDnsConfigurator, backup: DnsBackup) -> int:
    """Return the number of adapter families restored from the saved settings."""
    return restore_adapters(configurator, backup)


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
