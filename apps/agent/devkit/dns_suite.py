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
* The test data must have the group sizes and verdicts of `docs/en/06_TEST_PLAN.md` section 3, and its five
  `doh` rows must be the hostnames of `doh_endpoints.csv`, or the run stops with exit code 2 before any
  query. The data cannot shrink its own target or swap a DoH host for a name that a policy rule covers.
* The last line is `RESULT: PASS` or `RESULT: FAIL (<reasons>)`, always consistent with the exit code
  (0 = pass, 1 = failed checks, 2 = unusable data).
* A sinkhole from an upstream that filters by itself (a family DNS) looks the same as one from OGK, so
  run the suite once WITHOUT a policy first (docs/guides/WINDOWS_TESTING.md): that run must fail.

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

from dnslib import EDNS0, QTYPE, RCODE, DNSError, DNSRecord

DEFAULT_CSV = Path("data/test_domains.csv")
# The list that the agent really blocks, found from this script's place (apps/agent/devkit -> repository root)
# and not from the --csv file: a copy beside a edited CSV would let the data choose its own DoH hosts.
DEFAULT_DOH_CSV = Path(__file__).resolve().parents[3] / "data" / "doh_endpoints.csv"
STRICT_BLOCK_GROUPS = frozenset({"social", "games", "doh", "simulated"})
STRICT_BLOCK_DENOMINATOR = 30
STRICT_BLOCK_MINIMUM = 29
BLOCK_RATE_THRESHOLD = 0.95
EXIT_INVALID_DATA = 2

# What one address family can answer. Only `sinkhole` proves that the filter answered. These states say
# "the resolver did not give a usable answer", which is not a verdict on the filter either way.
# An rcode failure keeps its own lower-cased name (`servfail`, `refused`, `notimp`, ...), so it is not listed here.
CONCLUSIVE_STATES = frozenset({"sinkhole", "real", "nxdomain", "nodata", "indirect"})
NON_RCODE_STATES = CONCLUSIVE_STATES | {"timeout", "socket-error", "malformed"}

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
    # Why the no-answer rows had no answer, counted per row (they add up to `no_answer`).
    no_answer_timeouts: int = 0
    no_answer_socket_errors: int = 0
    no_answer_rcode_errors: int = 0
    no_answer_other: int = 0


def _parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser."""
    p = argparse.ArgumentParser(description="Run the OGK DNS filtering and SafeSearch test suite.")
    p.add_argument("--csv", type=Path, default=DEFAULT_CSV, help="path to test_domains.csv")
    p.add_argument(
        "--doh-csv",
        type=Path,
        default=DEFAULT_DOH_CSV,
        help="path to doh_endpoints.csv (default: data/doh_endpoints.csv of this repository)",
    )
    p.add_argument("--server", default="127.0.0.1", help="DNS server IP to query (default 127.0.0.1)")
    p.add_argument("--port", type=int, default=53, help="DNS server port (default 53)")
    p.add_argument("--timeout", type=float, default=3.0, help="query timeout in seconds (default 3.0)")
    p.add_argument(
        "--print-sign-args",
        action="store_true",
        help=(
            "print --block-domain <domain> for the expected=block rows that need a policy rule and exit "
            "(DoH hosts and subdomains of another block row are left out and named on stderr)"
        ),
    )
    return p


def _norm(domain: str) -> str:
    """Lower-case a name and drop spaces and a trailing dot, so `A.example.` and `a.example` are one name."""
    return domain.strip().lower().rstrip(".")


class DataFileError(Exception):
    """A test data file cannot be read or parsed; the message names the file and the reason."""


def _load_rows(csv_path: Path) -> list[dict[str, str]]:
    """Read CSV rows while skipping empty lines and `#` comments.

    Every way the read can fail (missing file, a directory, not UTF-8, a broken CSV) becomes a
    `DataFileError` that names the file, so `main` can end with exit code 2 instead of a traceback.
    """
    try:
        # utf-8-sig: a file saved by a Windows editor starts with a BOM that would otherwise glue itself to the header.
        text = csv_path.read_text(encoding="utf-8-sig")
    except UnicodeDecodeError as exc:
        raise DataFileError(f"cannot read {csv_path}: not valid UTF-8 (byte {exc.start})") from exc
    except OSError as exc:
        raise DataFileError(f"cannot read {csv_path}: {exc.strerror or exc}") from exc
    lines = [line for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    try:
        return list(csv.DictReader(lines))
    except csv.Error as exc:
        raise DataFileError(f"cannot parse {csv_path}: {exc}") from exc


def _load_doh_hosts(csv_path: Path) -> set[str]:
    """Read the `host` column of `doh_endpoints.csv` (the list the agent really blocks)."""
    return {_norm(row.get("host") or "") for row in _load_rows(csv_path)} - {""}


def _check_doh_rows(rows: list[dict[str, str]], doh_hosts: set[str] | None) -> list[str]:
    """The five doh rows must be the blocked DoH hostnames and must not be covered by a policy rule.

    Why both: a substitute such as `probe.social-1.example` is not a DoH host, and even when a copy of the
    list names it, a signed `social-1.example` rule would sinkhole it. The DoH line would then read 5/5
    with `DohHostFilter` switched off. `doh_hosts=None` skips the list comparison (small unit-test files).
    """
    doh = {_norm(r.get("domain") or "") for r in rows if (r.get("group") or "").strip() == "doh"}
    rule_rows = {
        _norm(r.get("domain") or "")
        for r in rows
        if (r.get("expected") or "").strip() == "block" and (r.get("group") or "").strip() != "doh"
    }
    problems = [
        f"group doh: {host} is covered by the policy rule for {parent}, so it would not prove DohHostFilter"
        for host in sorted(doh)
        for parent in sorted(rule_rows)
        if host == parent or host.endswith("." + parent)
    ]
    if doh_hosts is not None and doh != doh_hosts:
        missing = ", ".join(sorted(doh_hosts - doh)) or "none"
        unexpected = ", ".join(sorted(doh - doh_hosts)) or "none"
        problems.append(
            f"group doh: hosts must equal those of doh_endpoints.csv (missing: {missing}; unexpected: {unexpected})"
        )
    return problems


def _validate_rows(rows: list[dict[str, str]], doh_hosts: set[str] | None = None) -> list[str]:
    """Return one message per way in which the data differs from the test plan (empty = valid).

    `doh_hosts` is the host list of `doh_endpoints.csv`; `None` skips that comparison (small unit-test files).
    """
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
        if any(ch.isspace() for ch in domain):
            # The runbook splits the printed arguments on spaces, so a space would cut the name in two.
            problems.append(f"row {number}: whitespace inside the hostname {domain!r}")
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
    problems.extend(_check_doh_rows(rows, doh_hosts))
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
    """Name what one address family answered: sinkhole, real, nxdomain, nodata or a failure state.

    The failure states are `timeout`, `socket-error`, `malformed` and the lower-cased name of any other rcode
    (`servfail`, `refused`, `notimp`, ...); the report shows them as they are, so a reader can tell a broken
    resolver from a missing rule.

    Why so many states: only `sinkhole` proves that the filter answered. `nxdomain` is what any
    upstream says for a name that does not exist, so it must never be credited to the filter.
    """
    if ans is None:
        return "timeout"
    rcode = ans.rcode.upper()
    if rcode == "NXDOMAIN":
        return "nxdomain"
    if rcode != "NOERROR":
        return rcode.lower()
    addresses = ans.a if qtype == "A" else ans.aaaa
    if not addresses:
        return "nodata"
    sinkhole = SINKHOLE_V4 if qtype == "A" else SINKHOLE_V6
    if not all(address == sinkhole for address in addresses):
        return "real"
    # DnsGuard answers a blocked name directly. A sinkhole address behind a CNAME came from somewhere else.
    return "indirect" if ans.cname else "sinkhole"


def _query_family(domain: str, qtype: str, resolve: Resolver) -> str:
    """Ask one question and classify the answer.

    A timeout is `timeout`, any other socket error (for example "network unreachable") is `socket-error`, and a
    reply that dnslib cannot parse is `malformed`. None of them stops the run.
    """
    try:
        ans = resolve(domain, qtype)
    except TimeoutError:
        return "timeout"
    except OSError:
        return "socket-error"
    except (DNSError, KeyError):
        return "malformed"
    return _classify_family(ans, qtype)


def _judge_block_row(v4: str, v6: str) -> tuple[str, str]:
    """Outcome and detail for an expected=block row. Only two sinkholes count as blocked."""
    states = {v4, v6}
    if v4 == v6 == "sinkhole":
        return "blocked", ""
    if not states <= CONCLUSIVE_STATES:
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
    if not states <= CONCLUSIVE_STATES:
        return "no_answer", f"A={v4}, AAAA={v6}: inconclusive, not a verdict on the filter"
    if states & {"sinkhole", "indirect"}:
        return "blocked", f"A={v4}, AAAA={v6}"
    if "nxdomain" in states:
        return "unresolvable", f"the name does not exist upstream (A={v4}, AAAA={v6})"
    return ("allowed", "") if "real" in states else ("no_answer", f"A={v4}, AAAA={v6}")


def _count_no_answer(stats: SuiteStats, states: tuple[str, str]) -> None:
    """Say why a row had no answer: timeout, socket error, rcode error, and anything else (empty, malformed)."""
    if "timeout" in states:
        stats.no_answer_timeouts += 1
    elif "socket-error" in states:
        stats.no_answer_socket_errors += 1
    elif not set(states) <= NON_RCODE_STATES:
        stats.no_answer_rcode_errors += 1
    else:
        stats.no_answer_other += 1


def _record_row(stats: SuiteStats, row: dict[str, str], judged: tuple[str, str], states: tuple[str, str]) -> None:
    """Add one judged row (outcome, detail) to the counters and the lists that the report prints."""
    outcome, detail = judged
    domain = row["domain"].strip()
    group = row["group"].strip()
    expect_block = row["expected"].strip() == "block"
    if group == "doh":
        stats.doh_total += 1
        stats.doh_blocked += outcome == "blocked"
    if outcome == "no_answer":
        stats.no_answer += 1
        _count_no_answer(stats, states)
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
        judged = (_judge_block_row if expect_block else _judge_allow_row)(v4, v6)
        _record_row(stats, row, judged, (v4, v6))
    return stats


def _safesearch_failure(host: str, expected_target: str, resolve: Resolver) -> str | None:
    """Return why a SafeSearch host failed, or None when it passed.

    A pass needs NOERROR and the expected CNAME: a SERVFAIL that still carries the CNAME is not a working answer.
    """
    try:
        ans = resolve(host, "A")
    except TimeoutError:
        return "no answer"
    except OSError:
        return "socket error"
    except (DNSError, KeyError):
        return "malformed reply"
    if ans.rcode.upper() != "NOERROR":
        return f"rcode {ans.rcode.upper()}"
    cnames = {c.rstrip(".").lower() for c in ans.cname}
    if expected_target.lower() in cnames:
        return None
    return f"got {', '.join(ans.cname)}" if ans.cname else "got no CNAME"


def _check_safesearch(resolve: Resolver) -> bool:
    """Verify that each of the four search engines answers with its SafeSearch CNAME target."""
    all_ok = True
    print("SafeSearch checks:")
    for host, expected_target in SAFESEARCH_TARGETS.items():
        failure = _safesearch_failure(host, expected_target, resolve)
        if failure is None:
            print(f"  PASS {host} -> CNAME {expected_target}")
        else:
            print(f"  FAIL {host}: {failure} (expected CNAME {expected_target})")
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
    print(
        f"No answer: {stats.no_answer} (timeouts: {stats.no_answer_timeouts}, "
        f"socket errors: {stats.no_answer_socket_errors}, rcode errors: {stats.no_answer_rcode_errors}, "
        f"other: {stats.no_answer_other})"
    )
    for domain, detail in stats.no_answer_rows:
        print(f"  NO ANSWER: {domain} ({detail})")
    return rate


def _sign_args(rows: list[dict[str, str]]) -> tuple[list[str], list[tuple[str, str]]]:
    """Split the to-block rows into names that need a policy rule and names that are left out, with why.

    A DoH host is blocked by `DohHostFilter`; signing it too would hide a regression in that filter.
    A subdomain of any other block row, a DoH row included, is left out so that the test proves the
    parent's rule covers it (a matcher that only knows exact names would otherwise still pass).
    """
    block = [r for r in rows if r["expected"].strip() == "block"]
    roots = {_norm(r["domain"]) for r in block}
    doh_roots = {_norm(r["domain"]) for r in block if r["group"].strip() == "doh"}
    signed: list[str] = []
    omitted: list[tuple[str, str]] = []
    for row in block:
        domain = _norm(row["domain"])
        parents = [p for p in roots if p != domain and domain.endswith("." + p)]
        parent = min(parents, key=len) if parents else None  # the shortest one is the root-most parent
        if row["group"].strip() == "doh":
            omitted.append((domain, "DoH host, blocked by DohHostFilter without a policy rule"))
        elif parent in doh_roots:
            omitted.append((domain, f"subdomain of {parent} (a DoH host), must be covered by DohHostFilter"))
        elif parent is not None:
            omitted.append((domain, f"subdomain of {parent}, must be covered by that signed rule"))
        else:
            signed.append(domain)
    return signed, omitted


def _failure_reasons(stats: SuiteStats, rate: float, safesearch_ok: bool, validated: bool) -> list[str]:
    """List every acceptance check of F2.3 and F2.6 that does not hold (empty = the run passed).

    A single not-blocked to-block row is allowed (29/30 and 95 %, as the test plan says), but it is
    always listed in the report. The five DoH hosts are different: F2.6 needs all of them.
    """
    reasons: list[str] = []
    if rate < BLOCK_RATE_THRESHOLD:
        reasons.append(f"block rate {rate:.1%} is below {BLOCK_RATE_THRESHOLD:.0%}")
    if validated and stats.strict_ok_blocked < STRICT_BLOCK_MINIMUM:
        reasons.append(
            f"strict figure {stats.strict_ok_blocked}/{STRICT_BLOCK_DENOMINATOR} is below {STRICT_BLOCK_MINIMUM}"
        )
    if stats.doh_blocked != stats.doh_total:
        reasons.append(f"DoH hosts blocked {stats.doh_blocked}/{stats.doh_total}")
    if stats.false_positives:
        reasons.append(f"{len(stats.false_positives)} false positive(s)")
    if stats.unresolvable:
        reasons.append(f"{len(stats.unresolvable)} unresolvable allow row(s)")
    if stats.no_answer:
        reasons.append(f"{stats.no_answer} no answer")
    if not safesearch_ok:
        reasons.append("SafeSearch check failed")
    return reasons


def _print_result(reasons: list[str]) -> int:
    """Print the final RESULT line and return the exit code that matches it (0 or 1)."""
    if reasons:
        print(f"RESULT: FAIL ({', '.join(reasons)})")
        return 1
    print("RESULT: PASS")
    return 0


def _stop_unusable(header: str, problems: list[str], reason: str) -> int:
    """Report unusable test data on stderr and return exit code 2.

    stderr, so that `$x = (... --print-sign-args)` in a shell never captures an error text as arguments.
    """
    print(header, file=sys.stderr)
    for problem in problems:
        print(f"  - {problem}", file=sys.stderr)
    print(f"RESULT: FAIL ({reason})", file=sys.stderr)
    return EXIT_INVALID_DATA


def main(argv: list[str] | None = None, *, resolver: Resolver | None = None, validate_data: bool = True) -> int:
    """Run the DNS test suite: 0 = pass, 1 = a check failed, 2 = the test data cannot be used.

    `validate_data=False` exists for unit tests that use small CSV files; the command line cannot set it.

    Owner: SV-Client · Task: T-031, T-092
    """
    args = _parser().parse_args(argv)
    try:
        rows = _load_rows(args.csv)
        doh_hosts = _load_doh_hosts(args.doh_csv) if validate_data else None
    except DataFileError as exc:
        return _stop_unusable("cannot use a test data file:", [str(exc)], "cannot use a test data file")
    if validate_data and (problems := _validate_rows(rows, doh_hosts)):
        header = "invalid test data (docs/en/06_TEST_PLAN.md section 3):"
        return _stop_unusable(header, problems, f"invalid test data, {len(problems)} problem(s)")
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
    return _print_result(_failure_reasons(stats, rate, safesearch_ok, validate_data))


if __name__ == "__main__":
    raise SystemExit(main())
