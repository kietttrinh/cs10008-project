"""DNS filtering and SafeSearch verification suite for local and VM testing (F2.3, F2.5, F2.6, G4).

This development tool queries a running DnsGuard proxy (default `127.0.0.1:53`) for every row in
`data/test_domains.csv` and checks the four SafeSearch CNAME rewrites. It is never packaged into
the end-user installer. An injectable `resolver` lets unit tests run offline without opening sockets.

A pass has to prove that the filter did the blocking, so the rules are strict:

* A to-block name counts only when BOTH the A and the AAAA answer are the sinkhole addresses
  (`0.0.0.0`, `::`) that `blocked_reply` returns. An NXDOMAIN does not count: the upstream resolver
  answers NXDOMAIN for every `.example` / `.test` name by itself, with no filter at all.
* An allow name that does not exist upstream is reported as UNRESOLVABLE (a data problem), not as a
  false positive, and it still fails the run, so that "0/20 education blocked" is never certified
  with fewer than 20 names that were really reachable.
* The test data must have the group sizes and verdicts of `docs/en/06_TEST_PLAN.md` section 3, or the
  run stops with exit code 2 before any query. The data cannot shrink its own target.

Example:
    uv run python apps/agent/devkit/dns_suite.py
    uv run python apps/agent/devkit/dns_suite.py --print-sign-args

Owner: SV-Client · Task: T-031, T-092
"""

from __future__ import annotations

import argparse
import csv
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from dnslib import EDNS0, QTYPE, RCODE, DNSRecord

DEFAULT_CSV = Path("data/test_domains.csv")
STRICT_BLOCK_GROUPS = frozenset({"social", "games", "doh", "simulated"})
STRICT_BLOCK_DENOMINATOR = 30
STRICT_BLOCK_MINIMUM = 29
BLOCK_RATE_THRESHOLD = 0.95
EXIT_INVALID_DATA = 2

SINKHOLE_V4 = "0.0.0.0"  # noqa: S104 — the answer DnsGuard returns for a blocked name, not a bind address
SINKHOLE_V6 = "::"

# The group sizes and verdicts of docs/en/06_TEST_PLAN.md section 3: (row count, expected verdict).
EXPECTED_GROUPS: dict[str, tuple[int, str]] = {
    "education": (20, "allow"),
    "entertainment": (10, "allow"),
    "social": (8, "block"),
    "games": (7, "block"),
    "doh": (5, "block"),
    "simulated": (10, "block"),
}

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
    doh_total: int = 0
    doh_blocked: int = 0
    false_positives: list[str] | None = None
    not_blocked: list[tuple[str, str]] = field(default_factory=list)
    unresolvable: list[str] = field(default_factory=list)
    no_answer_rows: list[tuple[str, str]] = field(default_factory=list)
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
        help=(
            "print --block-domain <domain> for the expected=block rows that need a policy rule and exit "
            "(DoH hosts and subdomains of another listed domain are left out and named on stderr)"
        ),
    )
    return p


def _norm(domain: str) -> str:
    """Lower-case a name and drop spaces and a trailing dot, so `A.example.` and `a.example` are one name."""
    return domain.strip().lower().rstrip(".")


def _load_rows(csv_path: Path) -> list[dict[str, str]]:
    """Read CSV rows while skipping empty lines and `#` comments."""
    lines = [
        line
        for line in csv_path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    return list(csv.DictReader(lines))


def _validate_rows(rows: list[dict[str, str]]) -> list[str]:
    """Return one message per way in which the data differs from the test plan (empty = valid)."""
    problems: list[str] = []
    seen: set[str] = set()
    counts: dict[str, int] = dict.fromkeys(EXPECTED_GROUPS, 0)
    for number, row in enumerate(rows, start=1):
        domain = _norm(row.get("domain") or "")
        group = (row.get("group") or "").strip()
        expected = (row.get("expected") or "").strip()
        if not domain or not group or not expected:
            problems.append(f"row {number}: domain, group and expected must all be filled in")
            continue
        if domain in seen:
            problems.append(f"row {number}: duplicate domain {domain}")
        seen.add(domain)
        if group not in EXPECTED_GROUPS:
            problems.append(f"row {number}: unknown group {group!r}")
            continue
        counts[group] += 1
        if expected != EXPECTED_GROUPS[group][1]:
            problems.append(f"group {group}: {domain} must be expected={EXPECTED_GROUPS[group][1]}, not {expected}")
    for group, (size, _verdict) in EXPECTED_GROUPS.items():
        if counts[group] != size:
            problems.append(f"group {group}: {counts[group]} rows, the test plan needs {size}")
    return problems


def _make_udp_resolver(server: str, port: int, timeout: float) -> Resolver:
    """Create a resolver that sends UDP DNS queries with dnslib and parses the response."""

    def _resolve(name: str, qtype: str) -> Answer:
        question = DNSRecord.question(name, qtype)
        # Announce a larger UDP size like a browser's resolver does: without EDNS the guard truncates any
        # answer over 512 bytes (TC bit), and an allow name with a long CNAME chain would look empty.
        question.add_ar(EDNS0(udp_len=1232))
        raw = question.send(server, port, timeout=timeout)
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


def _classify_family(ans: Answer | None, qtype: str) -> str:
    """Name what one address family answered: sinkhole, real, nxdomain, nodata, error or timeout.

    Why so many states: only `sinkhole` proves that the filter answered. `nxdomain` is what any
    upstream says for a name that does not exist, so it must never be credited to the filter.
    """
    if ans is None:
        return "timeout"
    rcode = ans.rcode.upper()
    if rcode == "NXDOMAIN":
        return "nxdomain"
    if rcode != "NOERROR":
        return "error"
    addresses = ans.a if qtype == "A" else ans.aaaa
    if not addresses:
        return "nodata"
    sinkhole = SINKHOLE_V4 if qtype == "A" else SINKHOLE_V6
    if not all(address == sinkhole for address in addresses):
        return "real"
    # DnsGuard answers a blocked name directly. A sinkhole address behind a CNAME came from somewhere else.
    return "indirect" if ans.cname else "sinkhole"


def _query_family(domain: str, qtype: str, resolve: Resolver) -> str:
    """Ask one question and classify the answer; a timeout or socket error is a `timeout`."""
    try:
        ans = resolve(domain, qtype)
    except (TimeoutError, OSError):
        return "timeout"
    return _classify_family(ans, qtype)


def _judge_block_row(v4: str, v6: str) -> tuple[str, str]:
    """Outcome and detail for an expected=block row. Only two sinkholes count as blocked."""
    states = {v4, v6}
    if v4 == v6 == "sinkhole":
        return "blocked", ""
    if states & {"timeout", "error"}:
        return "no_answer", f"A={v4}, AAAA={v6}: inconclusive, not a verdict on the filter"
    if "indirect" in states:
        return "not_blocked", f"sinkhole address behind a CNAME (A={v4}, AAAA={v6}): not answered by the filter"
    if "real" in states:
        return (
            "not_blocked",
            f"real address (A={v4}, AAAA={v6}): no policy rule matched, or the rule covers one family only",
        )
    if "nxdomain" in states:
        return "not_blocked", f"NXDOMAIN (A={v4}, AAAA={v6}): the upstream answered, not the filter"
    if "sinkhole" in states:
        return "not_blocked", f"only one family sinkholed (A={v4}, AAAA={v6})"
    return "no_answer", f"A={v4}, AAAA={v6}"


def _judge_allow_row(v4: str, v6: str) -> tuple[str, str]:
    """Outcome and detail for an expected=allow row. NXDOMAIN is a data problem, not a block."""
    states = {v4, v6}
    if states & {"timeout", "error"}:
        return "no_answer", f"A={v4}, AAAA={v6}: inconclusive, not a verdict on the filter"
    if states & {"sinkhole", "indirect"}:
        return "blocked", f"A={v4}, AAAA={v6}"
    if "nxdomain" in states:
        return "unresolvable", f"the name does not exist upstream (A={v4}, AAAA={v6})"
    return ("allowed", "") if "real" in states else ("no_answer", f"A={v4}, AAAA={v6}")


def _record_row(stats: SuiteStats, row: dict[str, str], outcome: str, detail: str) -> None:
    """Add one judged row to the counters and the lists that the report prints."""
    domain = row["domain"].strip()
    group = row["group"].strip()
    expect_block = row["expected"].strip() == "block"
    if group == "doh":
        stats.doh_total += 1
        stats.doh_blocked += outcome == "blocked"
    if outcome == "no_answer":
        stats.no_answer += 1
        stats.no_answer_rows.append((domain, detail))
        if stats.group_no_answer is not None:
            stats.group_no_answer[group] += 1
        return
    if outcome == "unresolvable":
        stats.unresolvable.append(domain)
    elif outcome == "not_blocked":
        stats.not_blocked.append((domain, detail))
    elif outcome == "blocked":
        stats.group_blocked[group] += 1
        if expect_block:
            stats.ok_blocked += 1
            if group in STRICT_BLOCK_GROUPS:
                stats.strict_ok_blocked += 1
        elif stats.false_positives is not None:
            stats.false_positives.append(domain)


def _evaluate_domains(rows: list[dict[str, str]], resolve: Resolver) -> SuiteStats:
    """Query every CSV domain (A and AAAA) and tally per-group blocks, false positives, and no-answers."""
    stats = SuiteStats(group_totals={}, group_blocked={}, group_no_answer={}, false_positives=[])
    for row in rows:
        domain = row["domain"].strip()
        group = row["group"].strip()
        expect_block = row["expected"].strip() == "block"
        stats.group_totals[group] = stats.group_totals.get(group, 0) + 1
        stats.group_blocked.setdefault(group, 0)
        if stats.group_no_answer is not None:
            stats.group_no_answer.setdefault(group, 0)
        stats.total_expected_block += expect_block
        v4 = _query_family(domain, "A", resolve)
        v6 = _query_family(domain, "AAAA", resolve)
        outcome, detail = (_judge_block_row if expect_block else _judge_allow_row)(v4, v6)
        _record_row(stats, row, outcome, detail)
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
    """Print per-group tallies, the block figures, every row that failed and why, and the no-answers."""
    print("Per-group blocked/total (and no-answer):")
    group_no_ans = stats.group_no_answer or {}
    for group, total in stats.group_totals.items():
        blocked = stats.group_blocked.get(group, 0)
        no_ans = group_no_ans.get(group, 0)
        print(f"  {group}: {blocked}/{total} (no-answer: {no_ans})")
    rate = (stats.ok_blocked / stats.total_expected_block) if stats.total_expected_block else 0.0
    print(f"Overall block rate (all expected=block): {stats.ok_blocked}/{stats.total_expected_block} ({rate:.1%})")
    print(f"Strict to-block figure (test plan): {stats.strict_ok_blocked}/{STRICT_BLOCK_DENOMINATOR}")
    if stats.doh_total:
        print(f"DoH hosts blocked: {stats.doh_blocked}/{stats.doh_total}")
    print(f"Not blocked: {len(stats.not_blocked)}")
    for domain, detail in stats.not_blocked:
        print(f"  NOT BLOCKED: {domain} ({detail})")
    print(f"Unresolvable allow rows: {len(stats.unresolvable)}")
    for domain in stats.unresolvable:
        print(f"  UNRESOLVABLE: {domain} (fix the data: the name does not exist upstream)")
    fps = stats.false_positives or []
    print(f"False positives: {len(fps)}")
    for domain in fps:
        print(f"  FALSE POSITIVE: {domain}")
    print(f"No answer: {stats.no_answer}")
    for domain, detail in stats.no_answer_rows:
        print(f"  NO ANSWER: {domain} ({detail})")
    print(f"No answer (timeout): {stats.no_answer}")
    return rate


def _sign_args(rows: list[dict[str, str]]) -> tuple[list[str], list[tuple[str, str]]]:
    """Split the to-block rows into names that need a policy rule and names that are left out, with why.

    A DoH host is blocked by `DohHostFilter`; signing it too would hide a regression in that filter.
    A subdomain of another listed name is left out so that the test proves the signed parent rule
    covers it (a matcher that only knows exact names would otherwise still pass).
    """
    block = [r for r in rows if r["expected"].strip() == "block"]
    roots = {_norm(r["domain"]) for r in block if r["group"].strip() != "doh"}
    signed: list[str] = []
    omitted: list[tuple[str, str]] = []
    for row in block:
        domain = _norm(row["domain"])
        parent = next((p for p in sorted(roots) if p != domain and domain.endswith("." + p)), None)
        if row["group"].strip() == "doh":
            omitted.append((domain, "DoH host, blocked by DohHostFilter without a policy rule"))
        elif parent is not None:
            omitted.append((domain, f"subdomain of {parent}, must be covered by that signed rule"))
        else:
            signed.append(domain)
    return signed, omitted


def _passed(stats: SuiteStats, rate: float, safesearch_ok: bool, validated: bool) -> bool:
    """Decide the exit code: every acceptance check of F2.3 and F2.6 must hold at once.

    A single not-blocked to-block row is allowed (29/30 and 95 %, as the test plan says), but it is
    always listed in the report. The five DoH hosts are different: F2.6 needs all of them.
    """
    strict_ok = stats.strict_ok_blocked >= STRICT_BLOCK_MINIMUM or not validated
    return (
        rate >= BLOCK_RATE_THRESHOLD
        and strict_ok
        and stats.doh_blocked == stats.doh_total
        and not stats.false_positives
        and not stats.unresolvable
        and stats.no_answer == 0
        and safesearch_ok
    )


def main(argv: list[str] | None = None, *, resolver: Resolver | None = None, validate_data: bool = True) -> int:
    """Run the DNS test suite and return 0 only when all acceptance checks pass (2 for invalid data).

    `validate_data=False` exists for unit tests that use small CSV files; the command line cannot set it.

    Owner: SV-Client · Task: T-031, T-092
    """
    args = _parser().parse_args(argv)
    rows = _load_rows(args.csv)
    if validate_data and (problems := _validate_rows(rows)):
        # stderr, so that `$x = (... --print-sign-args)` in a shell never captures an error text as arguments
        print("invalid test data (docs/en/06_TEST_PLAN.md section 3):", file=sys.stderr)
        for problem in problems:
            print(f"  - {problem}", file=sys.stderr)
        return EXIT_INVALID_DATA
    if args.print_sign_args:
        signed, omitted = _sign_args(rows)
        print(" ".join(f"--block-domain {domain}" for domain in signed))
        for domain, why in omitted:
            print(f"# omitted {domain}: {why}", file=sys.stderr)
        return 0
    active_resolver = resolver or _make_udp_resolver(args.server, args.port, args.timeout)
    stats = _evaluate_domains(rows, active_resolver)
    rate = _print_report(stats)
    safesearch_ok = _check_safesearch(active_resolver)
    return 0 if _passed(stats, rate, safesearch_ok, validate_data) else 1


if __name__ == "__main__":
    raise SystemExit(main())
