"""Exercise real resource files in provisioned and checkout layouts."""

from pathlib import Path

import pytest
from ogk_agent.platform.ports import DohEndpoint
from structlog.testing import capture_logs

DOH_CSV = """host,ip,note
# a comment line, with a comma
b.resolver.test,192.0.2.1,first
a.resolver.test,2001:db8::1,second

B.Resolver.test,192.0.2.2,third
"""


def test_nt6_allowlist_prefers_provisioned_file_then_searches_checkout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ogk_agent.service import resources

    provisioned = tmp_path / "provisioned"
    checkout = tmp_path / "checkout"
    packaged_file = checkout / "apps" / "agent" / "ogk_agent" / "service" / "resources.py"
    monkeypatch.setattr(resources, "__file__", str(packaged_file))
    (checkout / "data").mkdir(parents=True)
    provisioned.mkdir()
    (checkout / "data" / "nt6_allowlist.json").write_text('{"domains":["checkout.test"]}', encoding="utf-8")
    override = provisioned / "nt6_allowlist.json"
    override.write_text('{"domains":["override.test","override.test"]}', encoding="utf-8")

    assert resources.find_nt6_allowlist(provisioned) == frozenset({"override.test"})
    override.unlink()
    assert resources.find_nt6_allowlist(provisioned) == frozenset({"checkout.test"})
    (checkout / "data" / "nt6_allowlist.json").unlink()
    monkeypatch.setattr(resources, "_checkout_allowlists", lambda: iter(()))
    assert resources.find_nt6_allowlist(provisioned) == frozenset()


def test_nt6_allowlist_uses_service_data_dir_by_default(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from ogk_agent.service import resources

    (tmp_path / "nt6_allowlist.json").write_text('{"domains":["override.test"]}', encoding="utf-8")
    monkeypatch.setattr(resources, "service_data_dir", lambda: tmp_path, raising=False)
    assert resources.find_nt6_allowlist() == frozenset({"override.test"})


def _fake_checkout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    """Point the checkout search at a temporary tree; return (provisioned folder, checkout CSV path)."""
    from ogk_agent.service import resources

    checkout = tmp_path / "checkout"
    packaged_file = checkout / "apps" / "agent" / "ogk_agent" / "service" / "resources.py"
    monkeypatch.setattr(resources, "__file__", str(packaged_file))
    (checkout / "data").mkdir(parents=True)
    provisioned = tmp_path / "provisioned"
    provisioned.mkdir()
    return provisioned, checkout / "data" / "doh_endpoints.csv"


def test_f2_6_doh_endpoints_prefer_provisioned_file_then_search_checkout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ogk_agent.service import resources

    provisioned, checkout_csv = _fake_checkout(tmp_path, monkeypatch)
    checkout_csv.write_text("host,ip,note\ncheckout.test,192.0.2.9,n\n", encoding="utf-8")
    override = provisioned / "doh_endpoints.csv"
    override.write_text(DOH_CSV, encoding="utf-8")

    assert resources.find_doh_endpoints(provisioned) == (  # grouped by host, in file order
        DohEndpoint("b.resolver.test", ("192.0.2.1", "192.0.2.2")),
        DohEndpoint("a.resolver.test", ("2001:db8::1",)),
    )
    override.unlink()
    assert resources.find_doh_endpoints(provisioned) == (DohEndpoint("checkout.test", ("192.0.2.9",)),)
    checkout_csv.unlink()
    with capture_logs() as logs:
        assert resources.find_doh_endpoints(provisioned) == ()
    assert logs == [{"event": "doh_list_missing", "code": "doh_list_missing", "log_level": "warning"}]


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"host,ip,note\n# header only\n",
        b"name,address,note\nx.test,192.0.2.1,n\n",
        b"host,ip,note\nx.test,192.0.2.1\n",
        b"host,ip,note\nx.test,not-an-address,n\n",
        b"host,ip,note\nok.test,192.0.2.1,n\nbad host.test,192.0.2.2,n\n",
        b"host,ip,note\ncom,192.0.2.1,n\n",
        b"host,ip,note\nx.test.,192.0.2.1,n\n",
        b"host,ip,note\n*.x.test,192.0.2.1,n\n",
        b"host,ip,note\n-x.test,192.0.2.1,n\n",
        b"host,ip,note\n" + b"a" * 64 + b".test,192.0.2.1,n\n",
        b"host,ip,note\n" + b"abcdefghi." * 26 + b"test,192.0.2.1,n\n",
        b'host,ip,note\nx.test,"192.0.2.1"x,n\n',
        b"host,ip,note\nx.test,192.0.2.1,\xff\n",
        b"host,ip,note\nx.test,fe80::1%3,n\n",  # IPv6 scope IDs are refused by the firewall later
        b"host,ip,note\nx.test,192.0.2.1," + b"n" * 65536 + b"\n",  # larger than the 64 KiB cap
        None,  # a folder in place of the file cannot be read
    ],
)
def test_f2_6_invalid_doh_list_is_reported_and_the_next_candidate_is_used(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, content: bytes | None
) -> None:
    from ogk_agent.service import resources

    provisioned, checkout_csv = _fake_checkout(tmp_path, monkeypatch)
    checkout_csv.write_text("host,ip,note\ncheckout.test,192.0.2.9,n\n", encoding="utf-8")
    override = provisioned / "doh_endpoints.csv"
    if content is None:
        override.mkdir()
    else:
        override.write_bytes(content)

    with capture_logs() as logs:
        found = resources.find_doh_endpoints(provisioned)

    assert found == (DohEndpoint("checkout.test", ("192.0.2.9",)),)
    # The warning carries only a code: never a line of the file.
    assert logs == [{"event": "doh_list_invalid", "code": "doh_list_invalid", "log_level": "warning"}]


def test_f2_6_doh_list_saved_with_a_byte_order_mark_is_accepted(tmp_path: Path) -> None:
    """Windows PowerShell 5 writes UTF-8 files with a byte order mark."""
    from ogk_agent.service import resources

    (tmp_path / "doh_endpoints.csv").write_text("host,ip,note\nbom.test,192.0.2.1,n\n", encoding="utf-8-sig")
    assert resources.find_doh_endpoints(tmp_path) == (DohEndpoint("bom.test", ("192.0.2.1",)),)


def test_f2_6_doh_list_uses_service_data_dir_then_ships_five_hosts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ogk_agent.service import resources

    monkeypatch.setattr(resources, "service_data_dir", lambda: tmp_path)
    assert [endpoint.host for endpoint in resources.find_doh_endpoints()] == [  # the checkout's real list
        "dns.google",
        "cloudflare-dns.com",
        "dns.quad9.net",
        "doh.opendns.com",
        "dns.adguard-dns.com",
    ]
    (tmp_path / "doh_endpoints.csv").write_text("host,ip,note\noverride.test,192.0.2.1,n\n", encoding="utf-8")
    assert resources.find_doh_endpoints() == (DohEndpoint("override.test", ("192.0.2.1",)),)


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://Ogk-Server.example:8443/api/v1?x=1#frag", "ogk-server.example"),
        ("https://user:secret@ogk-server.example/path", "ogk-server.example"),  # pragma: allowlist secret
        ("https://ogk-server.example.", "ogk-server.example"),  # ONE trailing dot is stripped
        ("https://ogk-server.example..", None),  # a doubled trailing dot is not a name
        ("https://a..example", None),  # an empty label
        ("https://.example", None),
        ("https://bücher.example/x", "xn--bcher-kva.example"),  # international names become ASCII (IDNA)
        ("https://BÜCHER.Example", "xn--bcher-kva.example"),
        ("https://192.0.2.7/api", None),
        ("https://[2001:db8::7]:8443/", None),
        ("https://localhost:8000", None),  # one label: not a name the NT6 list may hold
        ("https://-bad-.example", None),
        ("https://1.2.3.999", None),  # not a real IP, but the last label is all digits: not a DNS name
        ("https://" + "a" * 64 + ".example", None),  # a label longer than 63 bytes
        ("https://" + ".".join(["abcdefghi"] * 30) + ".example", None),  # longer than 253 bytes
        ("not a url", None),
        ("https://", None),
        ("", None),
        (None, None),
        (42, None),
    ],
)
def test_t064_server_url_host_returns_only_a_valid_dns_host_name(url: object, expected: str | None) -> None:
    from ogk_agent.service import resources

    assert resources.server_url_host(url) == expected
