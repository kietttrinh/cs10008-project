"""Exercise real resource files in provisioned and checkout layouts."""

import sys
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


# ---------------------------------------------------------------- T-060: frozen (installed) layout


def _fake_frozen_install(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path, Path]:
    """Pretend to run from a PyInstaller onedir build; return (provisioned, bundle data, exe-side data).

    The module's own `__file__` is moved to an empty tree so the real checkout's `data/` folder (which the
    tests do run inside) cannot answer. Without that, these tests would pass even with no frozen lookup.
    """
    from ogk_agent.service import resources

    nowhere = tmp_path / "nowhere" / "ogk_agent" / "service" / "resources.py"
    monkeypatch.setattr(resources, "__file__", str(nowhere))
    install = tmp_path / "Program Files" / "OGK" / "ogk-service"
    bundle = install / "_internal"
    (bundle / "data").mkdir(parents=True)
    (install / "data").mkdir()
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(bundle), raising=False)
    monkeypatch.setattr(sys, "executable", str(install / "ogk-service.exe"))
    provisioned = tmp_path / "provisioned"
    provisioned.mkdir()
    return provisioned, bundle / "data", install / "data"


def test_t060_frozen_resources_found(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from ogk_agent.service import resources

    provisioned, bundle_data, _ = _fake_frozen_install(tmp_path, monkeypatch)
    (bundle_data / "nt6_allowlist.json").write_text('{"domains":["frozen.test"]}', encoding="utf-8")
    (bundle_data / "doh_endpoints.csv").write_text("host,ip,note\nfrozen.resolver.test,192.0.2.9,x\n", encoding="utf-8")

    assert resources.find_nt6_allowlist(provisioned) == frozenset({"frozen.test"})
    assert resources.find_doh_endpoints(provisioned) == (DohEndpoint("frozen.resolver.test", ("192.0.2.9",)),)


def test_t060_frozen_resources_next_to_the_exe(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from ogk_agent.service import resources

    provisioned, _, exe_data = _fake_frozen_install(tmp_path, monkeypatch)
    (exe_data / "nt6_allowlist.json").write_text('{"domains":["beside-exe.test"]}', encoding="utf-8")
    (exe_data / "doh_endpoints.csv").write_text("host,ip,note\nbeside.resolver.test,192.0.2.8,x\n", encoding="utf-8")

    assert resources.find_nt6_allowlist(provisioned) == frozenset({"beside-exe.test"})
    assert resources.find_doh_endpoints(provisioned) == (DohEndpoint("beside.resolver.test", ("192.0.2.8",)),)


def test_t060_frozen_lookup_order_is_provisioned_then_bundle_then_exe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ogk_agent.service import resources

    provisioned, bundle_data, exe_data = _fake_frozen_install(tmp_path, monkeypatch)
    (exe_data / "nt6_allowlist.json").write_text('{"domains":["exe.test"]}', encoding="utf-8")
    (bundle_data / "nt6_allowlist.json").write_text('{"domains":["bundle.test"]}', encoding="utf-8")
    (provisioned / "nt6_allowlist.json").write_text('{"domains":["provisioned.test"]}', encoding="utf-8")

    assert resources.find_nt6_allowlist(provisioned) == frozenset({"provisioned.test"})
    (provisioned / "nt6_allowlist.json").unlink()
    assert resources.find_nt6_allowlist(provisioned) == frozenset({"bundle.test"})
    (bundle_data / "nt6_allowlist.json").unlink()
    assert resources.find_nt6_allowlist(provisioned) == frozenset({"exe.test"})


def test_t103_frozen_public_suffix_snapshot_is_found_in_the_same_order_as_the_other_data_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The installed build has no checkout above it: `domain_query` needs the snapshot from the bundle folder."""
    from ogk_agent.service import resources
    from ogk_core.domain.registrable import registrable_domain

    provisioned, bundle_data, exe_data = _fake_frozen_install(tmp_path, monkeypatch)

    def site(tld: str) -> str | None:
        suffixes = resources.find_public_suffixes(provisioned)
        return None if suffixes is None else registrable_domain(f"www.shop.{tld}", suffixes)

    (exe_data / "public_suffix_snapshot.dat").write_text("beside\n", encoding="utf-8")
    assert site("beside") == "shop.beside"  # next to the exe

    (bundle_data / "public_suffix_snapshot.dat").write_text("bundled\n", encoding="utf-8")
    assert site("bundled") == "shop.bundled"  # the bundle folder comes before the exe folder
    assert site("beside") is None

    (provisioned / "public_suffix_snapshot.dat").write_text("provisioned\n", encoding="utf-8")
    assert site("provisioned") == "shop.provisioned"  # a provisioned copy wins over both
    assert site("bundled") is None


def test_t103_frozen_build_never_reads_a_data_folder_above_the_install(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A user-writable `C:\\data` above the module must not feed an installed service (T-103 review)."""
    from ogk_agent.service import resources

    provisioned, _, _ = _fake_frozen_install(tmp_path, monkeypatch)
    planted = tmp_path / "data"  # what a standard user can create next to the install root
    planted.mkdir()
    (planted / "public_suffix_snapshot.dat").write_text("planted\n", encoding="utf-8")
    (planted / "nt6_allowlist.json").write_text('{"domains":["planted.test"]}', encoding="utf-8")
    (planted / "doh_endpoints.csv").write_text("host,ip,note\nplanted.test,192.0.2.7,x\n", encoding="utf-8")
    monkeypatch.setattr(resources, "__file__", str(tmp_path / "ogk_agent" / "service" / "resources.py"))

    assert resources.find_public_suffixes(provisioned) is None
    assert resources.find_nt6_allowlist(provisioned) == frozenset()
    assert resources.find_doh_endpoints(provisioned) == ()


def test_t060_not_frozen_ignores_the_frozen_folders(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A stray `sys._MEIPASS` on a source checkout must not add a search folder."""
    from ogk_agent.service import resources

    provisioned, bundle_data, _ = _fake_frozen_install(tmp_path, monkeypatch)
    monkeypatch.delattr(sys, "frozen")
    (bundle_data / "nt6_allowlist.json").write_text('{"domains":["bundle.test"]}', encoding="utf-8")

    assert resources.find_nt6_allowlist(provisioned) == frozenset()


def test_t060_data_subfolder_name_is_shared_with_the_build() -> None:
    """The build copies the data files to this sub-folder of the bundle; one constant keeps both in step."""
    from ogk_agent.service import resources

    assert resources.BUNDLED_DATA_DIR == "data"
