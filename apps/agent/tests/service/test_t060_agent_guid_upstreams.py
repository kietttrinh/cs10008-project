"""Item 24: `service/agent.py` passes `adapter_guids_of(configurator)` to `static_upstreams` (T-060).

Owner: SV-Client · Task: T-060
"""

from __future__ import annotations

from pathlib import Path

from ogk_agent.modules.dns_config import BACKUP_FILENAME, DnsBackup
from ogk_agent.platform.fake.dns_config import FakeDnsConfigurator
from ogk_agent.platform.ports import AdapterDns
from ogk_agent.service.agent import _build_dns_modules, _Startup
from ogk_agent.service.config import AgentConfig
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.gate import EnforcementGate

from apps.agent.tests.service.test_dns_guard_module import make_ctx


def test_t060_agent_passes_adapter_guids_to_static_upstreams(tmp_path: Path) -> None:
    """A renamed/renumbered adapter with a matching GUID still recovers its backed-up static upstream."""
    guid = "11111111-1111-1111-1111-111111111111"
    backup = DnsBackup(tmp_path / BACKUP_FILENAME)
    backup.save_if_absent(
        [AdapterDns(index=1, alias="Ethernet", family="ipv4", up=True, dhcp=False, servers=("9.9.9.9",))],
        guids={1: guid},
    )
    # Adapter was renamed & renumbered, now pointing at loopback (as on service restart).
    renamed = AdapterDns(index=7, alias="Ethernet 2", family="ipv4", up=True, dhcp=False, servers=("127.0.0.1",))
    configurator = FakeDnsConfigurator([renamed], guids={7: guid})

    guard, dns_config = _build_dns_modules(
        EventBus(),
        make_ctx(tmp_path),
        EnforcementGate(),
        exempt_domains=(),
        configurator=configurator,
        startup=_Startup(
            config=None,
            strategy=None,
            dot_config=AgentConfig(),
            dot_error=None,
            server_host=None,
        ),
    )
    dns_config.upstream_setter(dns_config.read_upstreams())  # what the first adapter pass does
    assert ("9.9.9.9", 53) in guard._upstream.servers
