"""Checks for `data/test_domains.csv` and `data/doh_endpoints.csv`.

These CSV files feed the web-filtering test suite (F2.3) and the DoH blocker (F2.6).
Checking them in unit tests catches typos, duplicate domains, accidental real adult
domains, or malformed IP addresses before the suite runs on the Windows test machine.

Owner: SV-Client · Task: T-031
"""

from __future__ import annotations

import csv
import ipaddress
import json
from collections import Counter
from pathlib import Path

import pytest
from devkit.dns_suite import main

ROOT = Path(__file__).resolve().parents[4]
TEST_DOMAINS_CSV = ROOT / "data" / "test_domains.csv"
DOH_ENDPOINTS_CSV = ROOT / "data" / "doh_endpoints.csv"

EXPECTED_DOH_HOSTS = {
    "dns.google",
    "cloudflare-dns.com",
    "dns.quad9.net",
    "doh.opendns.com",
    "dns.adguard-dns.com",
}

EXPECTED_GROUP_COUNTS = {
    "education": 20,
    "entertainment": 10,
    "social": 8,
    "games": 7,
    "doh": 5,
    "simulated": 10,
}


def _read_csv_with_header(path: Path) -> tuple[list[str], list[dict[str, str]]]:
    """Read a CSV file while skipping `#` comment lines that appear after the header."""
    lines = [
        line
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    reader = csv.DictReader(lines)
    assert reader.fieldnames is not None
    return list(reader.fieldnames), list(reader)


def test_test_domains_csv_header_and_row_counts() -> None:
    """The domain test set must have the exact header, 60 data rows and group distribution."""
    header, rows = _read_csv_with_header(TEST_DOMAINS_CSV)
    assert header == ["domain", "group", "expected"]
    assert len(rows) == sum(EXPECTED_GROUP_COUNTS.values())
    counts = Counter(row["group"] for row in rows)
    assert dict(counts) == EXPECTED_GROUP_COUNTS


def test_test_domains_csv_values_and_no_duplicates() -> None:
    """Every row must have a valid expected verdict, and no domain may appear twice."""
    _, rows = _read_csv_with_header(TEST_DOMAINS_CSV)
    domains = [row["domain"] for row in rows]
    assert len(domains) == len(set(domains)), "duplicate domain found in test_domains.csv"
    for row in rows:
        assert row["domain"] == row["domain"].strip().lower()
        assert row["domain"], "empty domain in test_domains.csv"
        assert row["expected"] in {"allow", "block"}
        if row["group"] in {"education", "entertainment"}:
            assert row["expected"] == "allow"
        else:
            assert row["expected"] == "block"


def test_non_doh_blocked_domains_use_reserved_tlds() -> None:
    """Every blocked domain other than a DoH host must stay under .example or .test (RFC 2606/6761)."""
    _, rows = _read_csv_with_header(TEST_DOMAINS_CSV)
    for row in rows:
        if row["expected"] == "block" and row["group"] != "doh":
            domain = row["domain"]
            assert domain.endswith((".example", ".test")), (
                f"non-DoH blocked domain {domain!r} must end with .example or .test"
            )


def test_doh_hosts_in_suite_match_doh_endpoints_csv() -> None:
    """Every DoH host in test_domains.csv must appear in doh_endpoints.csv and match the 5 test-plan hosts."""
    _, domain_rows = _read_csv_with_header(TEST_DOMAINS_CSV)
    _, endpoint_rows = _read_csv_with_header(DOH_ENDPOINTS_CSV)
    suite_doh_hosts = {row["domain"] for row in domain_rows if row["group"] == "doh"}
    endpoint_hosts = {row["host"] for row in endpoint_rows}
    assert suite_doh_hosts == EXPECTED_DOH_HOSTS
    assert suite_doh_hosts <= endpoint_hosts


def test_doh_endpoints_csv_header_and_ip_addresses() -> None:
    """Each of the 5 DoH providers must have valid IP addresses, including at least one IPv4 and one IPv6."""
    header, rows = _read_csv_with_header(DOH_ENDPOINTS_CSV)
    assert header == ["host", "ip", "note"]
    hosts = {row["host"] for row in rows}
    assert hosts == EXPECTED_DOH_HOSTS

    seen_pairs: set[tuple[str, str]] = set()
    families_by_host: dict[str, set[int]] = {host: set() for host in EXPECTED_DOH_HOSTS}
    for row in rows:
        host = row["host"]
        ip_text = row["ip"]
        assert host in EXPECTED_DOH_HOSTS
        addr = ipaddress.ip_address(ip_text)
        pair = (host, str(addr))
        assert pair not in seen_pairs, f"duplicate (host, ip) row: {pair}"
        seen_pairs.add(pair)
        families_by_host[host].add(addr.version)

    for host, versions in families_by_host.items():
        assert versions == {4, 6}, f"{host} must have both IPv4 and IPv6 addresses, got {versions}"


@pytest.mark.parametrize(
    ("host", "address"),
    [
        ("cloudflare-dns.com", "104.16.248.249"),
        ("cloudflare-dns.com", "104.16.249.249"),
        ("cloudflare-dns.com", "2606:4700::6810:f8f9"),
        ("cloudflare-dns.com", "2606:4700::6810:f9f9"),
        ("doh.opendns.com", "146.112.41.2"),
        ("doh.opendns.com", "2620:119:fc::2"),
    ],
)
def test_f2_6_doh_list_covers_the_addresses_the_provider_names_resolve_to(host: str, address: str) -> None:
    """The well-known resolver addresses are not the ones a DoH client connects to for these two names.

    Measured on the Windows test machine: with only 1.1.1.1 listed, DoH through cloudflare-dns.com still worked.
    """
    with DOH_ENDPOINTS_CSV.open(encoding="utf-8", newline="") as handle:
        rows = [row for row in csv.reader(handle) if row and not row[0].startswith("#")]
    assert [host, address] in [row[:2] for row in rows[1:]]


FAKE_UPSTREAM_SUFFIXES = (".example", ".test", ".invalid", ".lan", ".example.edu.vn")
NT6_ALLOWLIST_JSON = ROOT / "data" / "nt6_allowlist.json"


def test_t092_allow_rows_do_not_end_in_a_name_suffix_that_never_resolves() -> None:
    """An allow row under a reserved or fictional suffix gets NXDOMAIN upstream, so the suite cannot show 0/20.

    This checks the suffix only. A name such as `no-such-school.example.com` would pass it and still get
    NXDOMAIN: that the 20 education names really resolve is proved by the suite's own run on the VM
    (it reports UNRESOLVABLE), not by this offline test.

    The NT6 names (`school.example.edu.vn`, `ogk.lan`, ...) are fictional too: they belong in
    `nt6_allowlist.json` and in the guard tests, not in the live DNS suite.
    """
    _, rows = _read_csv_with_header(TEST_DOMAINS_CSV)
    for row in rows:
        if row["expected"] == "allow":
            assert not row["domain"].endswith(FAKE_UPSTREAM_SUFFIXES), (
                f"allow row {row['domain']!r} does not exist upstream: replace it with a real, resolvable name"
            )


def test_t092_nt6_names_in_the_suite_are_never_expected_blocked() -> None:
    """Whatever the NT6 allowlist names must never be a to-block row (NT6 is never blocked)."""
    nt6 = {name.lower() for name in json.loads(NT6_ALLOWLIST_JSON.read_text(encoding="utf-8"))["domains"]}
    _, rows = _read_csv_with_header(TEST_DOMAINS_CSV)
    for row in rows:
        domain = row["domain"]
        covered = any(domain == name or domain.endswith("." + name) for name in nt6)
        assert not (covered and row["expected"] == "block"), f"{domain!r} is under an NT6 name but is expected=block"


def test_t092_the_real_test_domains_pass_the_suite_validation(capsys: pytest.CaptureFixture[str]) -> None:
    """`--print-sign-args` validates the data first, so exit 0 means the shipped CSV matches the test plan.

    That includes the check that the five doh rows are the hostnames of `data/doh_endpoints.csv`.
    """
    assert main(["--csv", str(TEST_DOMAINS_CSV), "--print-sign-args"]) == 0
    assert capsys.readouterr().out.startswith("--block-domain ")
