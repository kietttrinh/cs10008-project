"""DNS filtering and SafeSearch verification suite for local and VM testing (F2.3, F2.5, G4).

This development tool queries a running DnsGuard proxy (default `127.0.0.1:53`) for every row in
`data/test_domains.csv` and checks the four SafeSearch CNAME rewrites. It is never packaged into
the end-user installer. An injectable `resolver` lets unit tests run offline without opening sockets.

Example:
    uv run python apps/agent/devkit/dns_suite.py
    uv run python apps/agent/devkit/dns_suite.py --print-sign-args

Owner: SV-Client · Task: T-031
"""

from __future__ import annotations

import argparse
import csv
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from dnslib import QTYPE, RCODE, DNSRecord

DEFAULT_CSV = Path("data/test_domains.csv")
STRICT_BLOCK_GROUPS = frozenset({"social", "games", "doh", "simulated"})
STRICT_BLOCK_DENOMINATOR = 30
BLOCK_RATE_THRESHOLD = 0.95

SAFESEARCH_TARGETS: dict[str, str] = {
    "www.google.com": "forcesafesearch.google.com",
    "www.bing.com": "strict.bing.com",
    "www.youtube.com": "restrict.youtube.com",
    "duckduckgo.com": "safe.duckduckgo.com",
}


@dataclass(frozen=True)
class Answer:
    """Normalized DNS answer returned by the live UDP query or an injected test fake.

    Keeping only the RCODE name and record strings decouples the suite logic from wire-format
    details so unit tests can construct answers directly.

    Owner: SV-Client · Task: T-031
    """

    rcode: str = "NOERROR"
    a: tuple[str, ...] = ()
    aaaa: tuple[str, ...] = ()
    cname: tuple[str, ...] = ()


Resolver = Callable[[str, str], Answer]


@dataclass
class SuiteStats:
    """Running counters collected while checking every domain row in the CSV."""

    group_totals: dict[str, int]
    group_blocked: dict[str, int]
    group_no_answer: dict[str, int] | None = None
    total_expected_block: int = 0
    ok_blocked: int = 0
    strict_ok_blocked: int = 0
    false_positives: list[str] | None = None
    no_answer: int = 0


def _parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser."""
    p = argparse.ArgumentParser(description="Run the OGK DNS filtering and SafeSearch test suite.")
    p.add_argument("--csv", type=Path, default=DEFAULT_CSV, help="path to test_domains.csv")
    p.add_argument("--server", default="127.0.0.1", help="DNS server IP to query (default 127.0.0.1)")
    p.add_argument("--port", type=int, default=53, help="DNS server port (default 53)")
    p.add_argument("--timeout", type=float, default=3.0, help="query timeout in seconds (default 3.0)")
    p.add_argument(
        "--print-sign-args",
        action="store_true",
        help="print --block-domain <domain> for every expected=block row and exit",
    )
    return p


def _load_rows(csv_path: Path) -> list[dict[str, str]]:
    """Read CSV rows while skipping empty lines and `#` comments."""
    lines = [
        line
        for line in csv_path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    return list(csv.DictReader(lines))


def _make_udp_resolver(server: str, port: int, timeout: float) -> Resolver:
    """Create a resolver that sends UDP DNS queries with dnslib and parses the response."""

    def _resolve(name: str, qtype: str) -> Answer:
        raw = DNSRecord.question(name, qtype).send(server, port, timeout=timeout)
        parsed = DNSRecord.parse(raw)
        rcode_name = str(RCODE[parsed.header.rcode])
        a_records: list[str] = []
        aaaa_records: list[str] = []
        cname_records: list[str] = []
        for rr in parsed.rr:
            rtype_name = QTYPE[rr.rtype]
            rdata_text = str(rr.rdata).rstrip(".")
            if rtype_name == "A":
                a_records.append(rdata_text)
            elif rtype_name == "AAAA":
                aaaa_records.append(rdata_text)
            elif rtype_name == "CNAME":
                cname_records.append(rdata_text)
        return Answer(
            rcode=rcode_name,
            a=tuple(a_records),
            aaaa=tuple(aaaa_records),
            cname=tuple(cname_records),
        )

    return _resolve


def _is_blocked(ans: Answer) -> bool:
    """Return True when the DNS answer represents a blocked domain (NXDOMAIN, 0.0.0.0, or ::).

    Only an explicit NXDOMAIN RCODE or a NOERROR response containing the IPv4 (`0.0.0.0`) or
    IPv6 (`::`) sinkhole address counts as blocked. Errors like SERVFAIL or REFUSED do not.
    """
    rcode = ans.rcode.upper()
    if rcode == "NXDOMAIN":
        return True
    if rcode != "NOERROR":
        return False
    return "0.0.0.0" in ans.a or "::" in ans.aaaa  # noqa: S104 — checking sinkhole IP, not binding


def _is_answered(ans: Answer) -> bool:
    """Return True when a DNS answer is a valid non-empty response (either blocked or allowed IP).

    SERVFAIL, REFUSED, and an empty NOERROR response (no A or AAAA records) are treated as
    'no answer' so a broken or unreachable upstream never looks like a clean allow or block.
    """
    if _is_blocked(ans):
        return True
    if ans.rcode.upper() != "NOERROR":
        return False
    return bool(ans.a or ans.aaaa)


def _query_domain(domain: str, resolve: Resolver) -> str:
    """Query both `A` and `AAAA` for `domain` and classify as `'blocked'`, `'allowed'`, or `'no_answer'`."""
    got_any_answer = False
    for qtype in ("A", "AAAA"):
        try:
            ans = resolve(domain, qtype)
        except (TimeoutError, OSError):
            continue
        if _is_blocked(ans):
            return "blocked"
        if _is_answered(ans):
            got_any_answer = True
    return "allowed" if got_any_answer else "no_answer"


def _evaluate_domains(rows: list[dict[str, str]], resolve: Resolver) -> SuiteStats:
    """Query every CSV domain (A and AAAA) and tally per-group blocks, false positives, and no-answers."""
    stats = SuiteStats(group_totals={}, group_blocked={}, group_no_answer={}, false_positives=[])
    for row in rows:
        domain = row["domain"].strip()
        group = row["group"].strip()
        expected = row["expected"].strip()
        stats.group_totals[group] = stats.group_totals.get(group, 0) + 1
        stats.group_blocked.setdefault(group, 0)
        if stats.group_no_answer is not None:
            stats.group_no_answer.setdefault(group, 0)
        if expected == "block":
            stats.total_expected_block += 1
        outcome = _query_domain(domain, resolve)
        if outcome == "no_answer":
            stats.no_answer += 1
            if stats.group_no_answer is not None:
                stats.group_no_answer[group] += 1
            continue
        if outcome != "blocked":
            continue
        stats.group_blocked[group] += 1
        if expected == "block":
            stats.ok_blocked += 1
            if group in STRICT_BLOCK_GROUPS:
                stats.strict_ok_blocked += 1
        elif stats.false_positives is not None:
            stats.false_positives.append(domain)
    return stats


def _check_safesearch(resolve: Resolver) -> bool:
    """Verify that each of the four search engines answers with its SafeSearch CNAME target."""
    all_ok = True
    print("SafeSearch checks:")
    for host, expected_target in SAFESEARCH_TARGETS.items():
        try:
            ans = resolve(host, "A")
        except (TimeoutError, OSError):
            print(f"  FAIL {host}: no answer (expected CNAME {expected_target})")
            all_ok = False
            continue
        normalized_cnames = {c.rstrip(".").lower() for c in ans.cname}
        if expected_target.lower() in normalized_cnames:
            print(f"  PASS {host} -> CNAME {expected_target}")
        else:
            got = ", ".join(ans.cname) if ans.cname else "no CNAME"
            print(f"  FAIL {host}: got {got} (expected CNAME {expected_target})")
            all_ok = False
    return all_ok


def _print_report(stats: SuiteStats) -> float:
    """Print per-group tallies (including no-answer per group), block figures, false positives, and no-answers."""
    print("Per-group blocked/total (and no-answer):")
    group_no_ans = stats.group_no_answer or {}
    for group, total in stats.group_totals.items():
        blocked = stats.group_blocked.get(group, 0)
        no_ans = group_no_ans.get(group, 0)
        print(f"  {group}: {blocked}/{total} (no-answer: {no_ans})")
    rate = (stats.ok_blocked / stats.total_expected_block) if stats.total_expected_block else 1.0
    print(f"Overall block rate (all expected=block): {stats.ok_blocked}/{stats.total_expected_block} ({rate:.1%})")
    print(f"Strict to-block figure (test plan): {stats.strict_ok_blocked}/{STRICT_BLOCK_DENOMINATOR}")
    fps = stats.false_positives or []
    print(f"False positives: {len(fps)}")
    for domain in fps:
        print(f"  FALSE POSITIVE: {domain}")
    print(f"No answer: {stats.no_answer}")
    print(f"No answer (timeout): {stats.no_answer}")
    return rate


def main(argv: list[str] | None = None, *, resolver: Resolver | None = None) -> int:
    """Run the DNS test suite and return 0 only when all acceptance checks pass.

    Owner: SV-Client · Task: T-031
    """
    args = _parser().parse_args(argv)
    rows = _load_rows(args.csv)
    if args.print_sign_args:
        block_args = [f"--block-domain {row['domain'].strip()}" for row in rows if row["expected"].strip() == "block"]
        print(" ".join(block_args))
        return 0
    active_resolver = resolver or _make_udp_resolver(args.server, args.port, args.timeout)
    stats = _evaluate_domains(rows, active_resolver)
    rate = _print_report(stats)
    safesearch_ok = _check_safesearch(active_resolver)
    fps = stats.false_positives or []
    passed = rate >= BLOCK_RATE_THRESHOLD and len(fps) == 0 and stats.no_answer == 0 and safesearch_ok
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
