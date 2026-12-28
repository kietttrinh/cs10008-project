"""T-060: the Windows DNS reader reports disconnected adapters and their GUIDs, without extra PowerShell calls."""

from concurrent.futures import ThreadPoolExecutor

from ogk_agent.platform.ports import AdapterDns
from ogk_agent.platform.windows.dns_config import WindowsDnsConfigurator

from apps.agent.tests.platform.test_windows_dns_config import FakeRunner

TWO_ADAPTERS = (
    '[{"InterfaceIndex":7,"Name":"Wi-Fi","Status":"Up","InterfaceGuid":"{AAAAAAAA-0000-0000-0000-000000000001}"},'
    '{"InterfaceIndex":9,"Name":"Ethernet","Status":"Disconnected","InterfaceGuid":"{BBBBBBBB-0000-0000-0000-000000000002}"}]'
)
IPV4 = '[{"InterfaceIndex":7,"ServerAddresses":["192.0.2.1"]},{"InterfaceIndex":9,"ServerAddresses":["198.51.100.7"]}]'
IPV4_DHCP = '[{"InterfaceIndex":7,"Dhcp":true},{"InterfaceIndex":9,"Dhcp":false}]'


def _configurator() -> WindowsDnsConfigurator:
    runner = FakeRunner(TWO_ADAPTERS, IPV4, IPV4_DHCP, "[]", "[]")
    return WindowsDnsConfigurator(runner, read_registry=lambda _path, _name: "198.51.100.7")


def test_t060_windows_adapters_include_a_disconnected_one() -> None:
    adapters = _configurator().adapters()

    assert adapters == [
        AdapterDns(7, "Wi-Fi", "ipv4", True, False, ("192.0.2.1",)),
        AdapterDns(9, "Ethernet", "ipv4", False, False, ("198.51.100.7",)),
    ]


def test_t060_windows_adapter_guids_are_lower_case_without_braces() -> None:
    config = _configurator()
    assert config.adapter_guids() == {}  # nothing read yet
    config.adapters()
    assert config.adapter_guids() == {
        7: "aaaaaaaa-0000-0000-0000-000000000001",
        9: "bbbbbbbb-0000-0000-0000-000000000002",
    }


def test_t060_windows_dns_ignores_null_or_empty_guid() -> None:
    """Item 17: never record 'none' when InterfaceGuid is null or empty."""
    adapters_json = (
        '[{"InterfaceIndex":7,"Name":"Wi-Fi","Status":"Up","InterfaceGuid":null},'
        '{"InterfaceIndex":8,"Name":"VPN","Status":"Up","InterfaceGuid":""}]'
    )
    ipv4 = (
        '[{"InterfaceIndex":7,"ServerAddresses":["192.0.2.1"]},{"InterfaceIndex":8,"ServerAddresses":["198.51.100.1"]}]'
    )
    dhcp = '[{"InterfaceIndex":7,"Dhcp":true},{"InterfaceIndex":8,"Dhcp":false}]'
    runner = FakeRunner(adapters_json, ipv4, dhcp, "[]", "[]")
    config = WindowsDnsConfigurator(runner, read_registry=lambda _path, _name: None)

    result = config.adapters()
    assert len(result) == 2
    assert config.adapter_guids() == {}
    assert "none" not in config.adapter_guids().values()


def test_t060_windows_adapters_include_hidden_and_keep_dns_without_ip_interface() -> None:
    """Item 18: include hidden adapters and keep DNS rows whose IP-interface row is absent."""
    adapters_json = (
        '[{"InterfaceIndex":7,"Name":"Wi-Fi","Status":"Up","InterfaceGuid":"{AAAAAAAA-0000-0000-0000-000000000001}"},'
        '{"InterfaceIndex":12,"Name":"Hidden Loopback","Status":"Not Present",'
        '"InterfaceGuid":"{CCCCCCCC-0000-0000-0000-000000000003}"}]'
    )
    ipv4 = (
        '[{"InterfaceIndex":7,"ServerAddresses":["192.0.2.1"]},{"InterfaceIndex":12,"ServerAddresses":["127.0.0.1"]}]'
    )
    # Hidden adapter 12 is absent from Get-NetIPInterface!
    dhcp = '[{"InterfaceIndex":7,"Dhcp":true}]'
    runner = FakeRunner(adapters_json, ipv4, dhcp, "[]", "[]")
    config = WindowsDnsConfigurator(runner, read_registry=lambda _path, _name: None)

    result = config.adapters()
    assert "-IncludeHidden" in " ".join(runner.calls[0])
    by_idx = {a.index: a for a in result}
    assert 7 in by_idx and by_idx[7].servers == ("192.0.2.1",)
    assert 12 in by_idx and by_idx[12].servers == ("127.0.0.1",)
    assert by_idx[12].up is False
    assert by_idx[12].dhcp is False


def test_t116_a_read_in_another_thread_does_not_replace_the_guids_of_this_one() -> None:
    """A restore must match adapters with the GUIDs of its own list while the background pass also reads."""
    runner = FakeRunner(TWO_ADAPTERS, IPV4, IPV4_DHCP, "[]", "[]", "[]")
    config = WindowsDnsConfigurator(runner, read_registry=lambda _path, _name: None)
    config.adapters()
    mine = config.adapter_guids()
    with ThreadPoolExecutor(1) as pool:
        assert pool.submit(config.adapters).result() == []
    assert mine
    assert config.adapter_guids() == mine
