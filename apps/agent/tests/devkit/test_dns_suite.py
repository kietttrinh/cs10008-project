"""Unit tests for `devkit/dns_suite.py` using an injected fake resolver and temporary CSV files.

By injecting a fake resolver callable `(name, qtype) -> Answer`, we test every decision branch
without a live DNS server on port 53. A pass of the suite must prove that the filter did the
blocking, so the tests cover: sinkhole-only credit in both address families (an NXDOMAIN from the
upstream is not a block), unresolvable allow rows, runtime validation of the test data, the strict
29/30 figure, the separate DoH line, and the filtering of `--print-sign-args`.

Small CSV files are checked with `validate_data=False` (a keyword that only exists on `main()`,
never on the command line); the canonical 60-row set is checked with validation on.

Owner: SV-Client · Task: T-031, T-092
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import pytest
from devkit.dns_suite import SAFESEARCH_TARGETS, Answer, Resolver, main
from dnslib import DNSError

# The group sizes and verdicts of docs/en/06_TEST_PLAN.md section 3.
CANONICAL = {
    "education": (20, "allow"),
    "entertainment": (10, "allow"),
    "social": (8, "block"),
    "games": (7, "block"),
    "doh": (5, "block"),
    "simulated": (10, "block"),
}


# The five hostnames of data/doh_endpoints.csv: the suite checks its doh rows against them.
DOH_HOSTS = ("dns.google", "cloudflare-dns.com", "dns.quad9.net", "doh.opendns.com", "dns.adguard-dns.com")
REAL_ADDRESS_V4 = "93.184.216.34"
REAL_ADDRESS_V6 = "2606:2800:220:1:248:1893:25c8:1946"


def _write_csv(path: Path, rows: list[tuple[str, str, str]]) -> Path:
    """Write a small domain test CSV with the standard header and one comment line.

    The DoH list is not written here: the suite uses the repository's own `data/doh_endpoints.csv` unless a
    test passes `--doh-csv` (see `_write_doh_csv`).
    """
    lines = ["domain,group,expected", "# test comment line"]
    lines.extend(f"{domain},{group},{expected}" for domain, group, expected in rows)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _write_doh_csv(path: Path, hosts: tuple[str, ...] | list[str]) -> Path:
    """Write a DoH list in the format of `data/doh_endpoints.csv` (one address per host is enough here)."""
    lines = ["host,ip,note", "# one address per host is enough for the suite"]
    lines.extend(f"{host},192.0.2.1,test" for host in hosts)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _social_children_rows() -> list[tuple[str, str, str]]:
    """The canonical rows with the five doh rows replaced by children of signed social rows.

    A signed `social-N.example` rule would sinkhole `probe.social-N.example`, so these five rows would score
    "DoH blocked 5/5" even if DohHostFilter did nothing.
    """
    rows = _canonical_rows()
    children = iter(f"probe.social-{i}.example" for i in range(1, 6))
    return [(next(children), g, e) if g == "doh" else (d, g, e) for d, g, e in rows]


def _canonical_rows() -> list[tuple[str, str, str]]:
    """Build a 60-row data set with the exact group sizes and verdicts of the test plan."""
    rows: list[tuple[str, str, str]] = []
    for group, (count, expected) in CANONICAL.items():
        if group == "doh":
            rows.extend((host, group, expected) for host in DOH_HOSTS)
        else:
            rows.extend((f"{group}-{i}.example", group, expected) for i in range(1, count + 1))
    return rows


@dataclass
class _FakeDns:
    """An in-memory resolver: it answers from sets and dicts instead of the network.

    `sinkhole` names get `0.0.0.0` and `::` (what the real `blocked_reply` returns for both families).
    `blocked_a` / `blocked_aaaa` sinkhole only one family, to test the both-families rule.
    Every other name gets a real IPv4 and IPv6 address.
    """

    sinkhole: set[str] = field(default_factory=set)
    blocked_a: set[str] = field(default_factory=set)
    blocked_aaaa: set[str] = field(default_factory=set)
    nxdomain: set[str] = field(default_factory=set)
    timeouts: set[str] = field(default_factory=set)
    cnames: dict[str, str] = field(default_factory=lambda: dict(SAFESEARCH_TARGETS))
    overrides: dict[tuple[str, str], Answer | Exception] = field(default_factory=dict)

    def __call__(self, name: str, qtype: str) -> Answer:
        key = name.rstrip(".").lower()
        q = qtype.upper()
        if (key, q) in self.overrides:
            return self._override(self.overrides[(key, q)])
        if key in self.timeouts:
            raise TimeoutError(f"simulated timeout for {key}")
        if key in self.cnames:
            return self._cname_answer(self.cnames[key], q)
        if key in self.nxdomain:
            return Answer(rcode="NXDOMAIN")
        return self._address_answer(key, q)

    @staticmethod
    def _override(value: Answer | Exception) -> Answer:
        if isinstance(value, Exception):
            raise value
        return value

    @staticmethod
    def _cname_answer(target: str, qtype: str) -> Answer:
        """A SafeSearch host answers with its CNAME and one real address."""
        if qtype == "AAAA":
            return Answer(rcode="NOERROR", aaaa=(REAL_ADDRESS_V6,), cname=(target,))
        return Answer(rcode="NOERROR", a=(REAL_ADDRESS_V4,), aaaa=(), cname=(target,))

    def _address_answer(self, key: str, qtype: str) -> Answer:
        """A plain name: a sinkhole address when listed for that family, a real address otherwise."""
        if qtype == "AAAA":
            sinkholed = key in self.blocked_aaaa | self.sinkhole
            return Answer(rcode="NOERROR", aaaa=("::",) if sinkholed else (REAL_ADDRESS_V6,))
        sinkholed = key in self.blocked_a | self.sinkhole
        return Answer(rcode="NOERROR", a=("0.0.0.0",) if sinkholed else (REAL_ADDRESS_V4,))


def _make_resolver(
    *,
    sinkhole: set[str] | None = None,
    blocked_a: set[str] | None = None,
    blocked_aaaa: set[str] | None = None,
    nxdomain: set[str] | None = None,
    timeouts: set[str] | None = None,
    cnames: dict[str, str] | None = None,
    overrides: dict[tuple[str, str], Answer | Exception] | None = None,
) -> Resolver:
    """Build the fake resolver; every argument is optional and means "nothing special"."""
    fake = _FakeDns(
        sinkhole=sinkhole or set(),
        blocked_a=blocked_a or set(),
        blocked_aaaa=blocked_aaaa or set(),
        nxdomain=nxdomain or set(),
        timeouts=timeouts or set(),
        overrides=overrides or {},
    )
    if cnames is not None:
        fake.cnames = dict(cnames)
    return fake


def _block_names(rows: list[tuple[str, str, str]]) -> set[str]:
    return {domain for domain, _group, expected in rows if expected == "block"}


# --- counting, reporting and the unchanged behaviour ---------------------------------------------


def test_counting_per_group_and_both_figures_printed(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Each group shows blocked/total, and both the overall percentage and ok/30 figure appear."""
    csv_path = _write_csv(
        tmp_path / "domains.csv",
        [
            ("edu-1.example", "education", "allow"),
            ("ent-1.example", "entertainment", "allow"),
            ("soc-1.test", "social", "block"),
            ("game-1.example", "games", "block"),
            ("doh-1.example", "doh", "block"),
            ("sim-1.example", "simulated", "block"),
        ],
    )
    resolver = _make_resolver(sinkhole={"soc-1.test", "game-1.example", "doh-1.example", "sim-1.example"})
    code = main(["--csv", str(csv_path)], resolver=resolver, validate_data=False)
    out = capsys.readouterr().out
    assert code == 0
    assert "education: 0/1" in out
    assert "entertainment: 0/1" in out
    assert "social: 1/1" in out
    assert "games: 1/1" in out
    assert "doh: 1/1" in out
    assert "simulated: 1/1" in out
    assert "4/4" in out and "100.0%" in out
    assert "4/30" in out
    assert "False positives: 0" in out
    assert "No answer: 0" in out
    assert "No answer (timeout)" not in out, "one no-answer line only"


def test_false_positive_is_listed_and_makes_exit_code_1(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """An expected=allow domain that comes back sinkholed must be printed and fail the run."""
    csv_path = _write_csv(
        tmp_path / "domains.csv",
        [
            ("wikipedia.org", "education", "allow"),
            ("olm.vn", "education", "allow"),
            ("blocked-1.example", "simulated", "block"),
        ],
    )
    resolver = _make_resolver(sinkhole={"blocked-1.example", "olm.vn"})
    code = main(["--csv", str(csv_path)], resolver=resolver, validate_data=False)
    out = capsys.readouterr().out
    assert code == 1
    assert "FALSE POSITIVE: olm.vn" in out
    assert "False positives: 1" in out


def test_timeout_is_counted_as_no_answer_and_not_blocked(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """A query that times out is recorded under 'no answer' rather than 'blocked' or false positive."""
    csv_path = _write_csv(
        tmp_path / "domains.csv",
        [
            ("wikipedia.org", "education", "allow"),
            ("blocked-1.example", "simulated", "block"),
            ("blocked-2.example", "simulated", "block"),
        ],
    )
    resolver = _make_resolver(sinkhole={"blocked-1.example"}, timeouts={"wikipedia.org", "blocked-2.example"})
    code = main(["--csv", str(csv_path)], resolver=resolver, validate_data=False)
    out = capsys.readouterr().out
    assert code == 1  # only 1/2 blocked (50% < 95%)
    assert "simulated: 1/2" in out
    assert "education: 0/1" in out
    assert "False positives: 0" in out
    assert "No answer: 2 (timeouts: 2, socket errors: 0, rcode errors: 0, other: 0)" in out
    assert "No answer (timeout)" not in out, "the old duplicate line is gone"


def test_threshold_95_percent_boundary(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """19/20 blocked (95.0%) passes with exit code 0; 18/20 blocked (90.0%) fails with exit code 1."""
    rows = [(f"sim-{i}.example", "simulated", "block") for i in range(1, 21)]
    rows.append(("wikipedia.org", "education", "allow"))
    csv_path = _write_csv(tmp_path / "domains.csv", rows)

    blocked_19 = {f"sim-{i}.example" for i in range(1, 20)}
    code_pass = main(["--csv", str(csv_path)], resolver=_make_resolver(sinkhole=blocked_19), validate_data=False)
    out_pass = capsys.readouterr().out
    assert code_pass == 0
    assert "19/20" in out_pass and "95.0%" in out_pass
    assert "19/30" in out_pass

    blocked_18 = {f"sim-{i}.example" for i in range(1, 19)}
    code_fail = main(["--csv", str(csv_path)], resolver=_make_resolver(sinkhole=blocked_18), validate_data=False)
    out_fail = capsys.readouterr().out
    assert code_fail == 1
    assert "18/20" in out_fail and "90.0%" in out_fail


def test_safesearch_checks_pass_and_fail(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """All four SafeSearch hosts must return their expected CNAME target for the suite to pass."""
    csv_path = _write_csv(tmp_path / "domains.csv", [("blocked-1.example", "simulated", "block")])
    good_resolver = _make_resolver(sinkhole={"blocked-1.example"})
    assert main(["--csv", str(csv_path)], resolver=good_resolver, validate_data=False) == 0
    good_out = capsys.readouterr().out
    for host, target in SAFESEARCH_TARGETS.items():
        assert host in good_out and target in good_out

    bad_cnames = dict(SAFESEARCH_TARGETS)
    bad_cnames["www.bing.com"] = "wrong.bing.com."
    bad_resolver = _make_resolver(sinkhole={"blocked-1.example"}, cnames=bad_cnames)
    assert main(["--csv", str(csv_path)], resolver=bad_resolver, validate_data=False) == 1
    bad_out = capsys.readouterr().out
    assert "FAIL" in bad_out and "www.bing.com" in bad_out


def test_servfail_and_refused_are_no_answer_not_blocked(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """SERVFAIL and REFUSED must count as no-answer (never as blocked or allowed) and fail the run."""
    csv_path = _write_csv(
        tmp_path / "domains.csv",
        [
            ("servfail.example", "simulated", "block"),
            ("refused.example", "social", "block"),
            ("edu-fail.example", "education", "allow"),
        ],
    )
    resolver = _make_resolver(
        overrides={
            ("servfail.example", "A"): Answer(rcode="SERVFAIL"),
            ("servfail.example", "AAAA"): Answer(rcode="SERVFAIL"),
            ("refused.example", "A"): Answer(rcode="REFUSED"),
            ("refused.example", "AAAA"): Answer(rcode="REFUSED"),
            ("edu-fail.example", "A"): Answer(rcode="SERVFAIL"),
            ("edu-fail.example", "AAAA"): Answer(rcode="SERVFAIL"),
        }
    )
    code = main(["--csv", str(csv_path)], resolver=resolver, validate_data=False)
    out = capsys.readouterr().out
    assert code == 1
    assert "simulated: 0/1 (no-answer: 1)" in out
    assert "social: 0/1 (no-answer: 1)" in out
    assert "education: 0/1 (no-answer: 1)" in out
    assert "False positives: 0" in out
    assert "No answer: 3" in out


def test_empty_noerror_is_no_answer_not_blocked(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """An empty NOERROR answer (no A or AAAA records) is treated as no-answer, never as blocked."""
    csv_path = _write_csv(
        tmp_path / "domains.csv",
        [("empty.example", "simulated", "block"), ("allow-empty.example", "education", "allow")],
    )
    resolver = _make_resolver(
        overrides={
            ("empty.example", "A"): Answer(rcode="NOERROR"),
            ("empty.example", "AAAA"): Answer(rcode="NOERROR"),
            ("allow-empty.example", "A"): Answer(rcode="NOERROR"),
            ("allow-empty.example", "AAAA"): Answer(rcode="NOERROR"),
        }
    )
    code = main(["--csv", str(csv_path)], resolver=resolver, validate_data=False)
    out = capsys.readouterr().out
    assert code == 1
    assert "simulated: 0/1 (no-answer: 1)" in out
    assert "education: 0/1 (no-answer: 1)" in out
    assert "False positives: 0" in out
    assert "No answer: 2" in out


def test_no_answer_row_makes_exit_code_1_even_when_block_rate_is_100_percent(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Any no-answer row (even on an expected=allow domain with 100% block rate) forces exit code 1."""
    csv_path = _write_csv(
        tmp_path / "domains.csv",
        [("blocked-1.example", "simulated", "block"), ("dead-allow.example", "education", "allow")],
    )
    resolver = _make_resolver(sinkhole={"blocked-1.example"}, timeouts={"dead-allow.example"})
    code = main(["--csv", str(csv_path)], resolver=resolver, validate_data=False)
    out = capsys.readouterr().out
    assert code == 1
    assert "1/1" in out and "100.0%" in out
    assert "no answer: 1" in out.lower()


# --- T-092: what counts as blocked -----------------------------------------------------------------


def test_t092_nxdomain_on_a_block_row_is_not_blocked(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """An NXDOMAIN comes from the upstream for any `.example` name, so it proves nothing about the filter."""
    csv_path = _write_csv(tmp_path / "domains.csv", [("ghost.example", "simulated", "block")])
    code = main(["--csv", str(csv_path)], resolver=_make_resolver(nxdomain={"ghost.example"}), validate_data=False)
    out = capsys.readouterr().out
    assert code == 1
    assert "simulated: 0/1" in out
    assert "NOT BLOCKED: ghost.example" in out and "NXDOMAIN" in out


@pytest.mark.parametrize("one_family", ["blocked_a", "blocked_aaaa"])
def test_t092_one_family_sinkhole_is_not_enough(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], one_family: str
) -> None:
    """An A sinkhole must not hide a working AAAA address (and the other way round)."""
    csv_path = _write_csv(tmp_path / "domains.csv", [("leaky.example", "simulated", "block")])
    resolver = _make_resolver(**{one_family: {"leaky.example"}})
    code = main(["--csv", str(csv_path)], resolver=resolver, validate_data=False)
    out = capsys.readouterr().out
    assert code == 1
    assert "simulated: 0/1" in out
    assert "NOT BLOCKED: leaky.example" in out


def test_t092_both_families_sinkholed_is_blocked(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    csv_path = _write_csv(tmp_path / "domains.csv", [("tight.example", "simulated", "block")])
    code = main(["--csv", str(csv_path)], resolver=_make_resolver(sinkhole={"tight.example"}), validate_data=False)
    assert code == 0
    assert "simulated: 1/1" in capsys.readouterr().out


def test_t092_real_address_on_a_block_row_is_reported_as_not_filtered(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A block row that resolves to a real address means the policy rule is missing."""
    csv_path = _write_csv(tmp_path / "domains.csv", [("open.example", "social", "block")])
    code = main(["--csv", str(csv_path)], resolver=_make_resolver(), validate_data=False)
    out = capsys.readouterr().out
    assert code == 1
    assert "NOT BLOCKED: open.example" in out and "real address" in out


# --- T-092: allow rows that do not exist upstream --------------------------------------------------


def test_t092_unresolvable_allow_row_is_not_a_false_positive(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """NXDOMAIN on an allow row is a data problem, reported separately, and it still fails the run."""
    csv_path = _write_csv(
        tmp_path / "domains.csv",
        [("blocked-1.example", "simulated", "block"), ("made-up-school.example", "education", "allow")],
    )
    resolver = _make_resolver(sinkhole={"blocked-1.example"}, nxdomain={"made-up-school.example"})
    code = main(["--csv", str(csv_path)], resolver=resolver, validate_data=False)
    out = capsys.readouterr().out
    assert code == 1
    assert "False positives: 0" in out
    assert "UNRESOLVABLE: made-up-school.example" in out
    assert "fix the data" in out


# --- T-092: runtime validation of the test data ----------------------------------------------------


def _never_called(name: str, qtype: str) -> Answer:
    raise AssertionError("resolver must not be called for invalid data")


def test_t092_invalid_data_exits_2_before_any_query(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    csv_path = _write_csv(tmp_path / "domains.csv", [("only-one.example", "simulated", "block")])
    assert main(["--csv", str(csv_path)], resolver=_never_called) == 2
    captured = capsys.readouterr()
    assert "invalid test data" in captured.err
    assert captured.out == "", "errors go to stderr so that a shell variable never captures them"


def test_t092_games_marked_allow_is_invalid_data(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """The data may not shrink its own target: the 7 games must stay expected=block."""
    rows = [(d, g, "allow" if g == "games" else e) for d, g, e in _canonical_rows()]
    csv_path = _write_csv(tmp_path / "domains.csv", rows)
    assert main(["--csv", str(csv_path)], resolver=_never_called) == 2
    assert "games" in capsys.readouterr().err


def test_t092_unknown_group_and_duplicate_domain_are_invalid(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rows = _canonical_rows()
    unknown = _write_csv(tmp_path / "unknown.csv", [*rows[:-1], ("x.example", "gambling", "block")])
    assert main(["--csv", str(unknown)], resolver=_never_called) == 2
    capsys.readouterr()
    # a duplicate inside one group, so that the group sizes stay right and only the duplicate rule can fire
    twin = [(rows[0][0], g, e) if i == 1 else (d, g, e) for i, (d, g, e) in enumerate(rows)]
    duplicate = _write_csv(tmp_path / "duplicate.csv", twin)
    assert main(["--csv", str(duplicate)], resolver=_never_called) == 2
    assert "duplicate domain" in capsys.readouterr().err
    dotted = [(rows[0][0].upper() + ".", g, e) if i == 1 else (d, g, e) for i, (d, g, e) in enumerate(rows)]
    trailing_dot = _write_csv(tmp_path / "dotted.csv", dotted)
    assert main(["--csv", str(trailing_dot)], resolver=_never_called) == 2
    assert "duplicate domain" in capsys.readouterr().err


def test_t092_canonical_data_passes_with_all_blocked(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rows = _canonical_rows()
    csv_path = _write_csv(tmp_path / "domains.csv", rows)
    code = main(["--csv", str(csv_path)], resolver=_make_resolver(sinkhole=_block_names(rows)))
    out = capsys.readouterr().out
    assert code == 0
    assert "30/30" in out
    assert "DoH hosts blocked: 5/5" in out


def test_t092_strict_figure_29_of_30_passes_and_28_fails(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rows = _canonical_rows()
    csv_path = _write_csv(tmp_path / "domains.csv", rows)
    block = sorted(d for d, g, e in rows if e == "block" and g != "doh")
    all_block = _block_names(rows)
    assert main(["--csv", str(csv_path)], resolver=_make_resolver(sinkhole=all_block - {block[0]})) == 0
    out_29 = capsys.readouterr().out
    assert "29/30" in out_29 and f"NOT BLOCKED: {block[0]}" in out_29, "the tolerated miss is listed by name"
    assert main(["--csv", str(csv_path)], resolver=_make_resolver(sinkhole=all_block - set(block[:2]))) == 1
    assert "28/30" in capsys.readouterr().out


def test_t092_every_doh_host_must_be_blocked_even_when_29_of_30_pass(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """F2.6 is a separate requirement: one missed DoH host fails the run although 29/30 is reached."""
    rows = _canonical_rows()
    csv_path = _write_csv(tmp_path / "domains.csv", rows)
    missed = DOH_HOSTS[0]
    code = main(["--csv", str(csv_path)], resolver=_make_resolver(sinkhole=_block_names(rows) - {missed}))
    out = capsys.readouterr().out
    assert code == 1
    assert "29/30" in out
    assert "DoH hosts blocked: 4/5" in out


# --- T-092: --print-sign-args ----------------------------------------------------------------------


def test_print_sign_args_outputs_block_domain_flags_without_network(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """`--print-sign-args` prints `--block-domain <domain>` for block rows and exits 0 without a query."""
    csv_path = _write_csv(
        tmp_path / "domains.csv",
        [
            ("wikipedia.org", "education", "allow"),
            ("blocked-1.example", "simulated", "block"),
            ("social-sim-1.test", "social", "block"),
        ],
    )
    code = main(["--csv", str(csv_path), "--print-sign-args"], resolver=_never_called, validate_data=False)
    out = capsys.readouterr().out
    assert code == 0
    assert "--block-domain blocked-1.example" in out
    assert "--block-domain social-sim-1.test" in out
    assert "wikipedia.org" not in out


def test_t092_sign_args_skip_doh_and_children_and_say_so(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """DoH hosts are blocked by their own filter; a child row must be covered by its signed parent."""
    csv_path = _write_csv(
        tmp_path / "domains.csv",
        [
            ("blocked-1.example", "simulated", "block"),
            ("sub.blocked-1.example", "simulated", "block"),
            ("doh-1.example", "doh", "block"),
            ("social-sim-1.test", "social", "block"),
        ],
    )
    code = main(["--csv", str(csv_path), "--print-sign-args"], resolver=_never_called, validate_data=False)
    captured = capsys.readouterr()
    assert code == 0
    assert captured.out.split() == [
        "--block-domain",
        "blocked-1.example",
        "--block-domain",
        "social-sim-1.test",
    ]
    assert "doh-1.example" in captured.err and "DohHostFilter" in captured.err
    assert "sub.blocked-1.example" in captured.err and "blocked-1.example" in captured.err


def test_t092_print_sign_args_also_validates_the_data(tmp_path: Path) -> None:
    csv_path = _write_csv(tmp_path / "domains.csv", [("only-one.example", "simulated", "block")])
    assert main(["--csv", str(csv_path), "--print-sign-args"]) == 2


def test_t092_timeout_on_one_family_of_a_block_row_is_inconclusive(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A flaky network must not be read as a verdict on the filter (and must not use the 29/30 slot)."""
    csv_path = _write_csv(tmp_path / "domains.csv", [("flaky.example", "simulated", "block")])
    resolver = _make_resolver(
        overrides={
            ("flaky.example", "A"): Answer(rcode="NOERROR", a=("93.184.216.34",)),
            ("flaky.example", "AAAA"): TimeoutError("simulated"),
        }
    )
    code = main(["--csv", str(csv_path)], resolver=resolver, validate_data=False)
    out = capsys.readouterr().out
    assert code == 1
    assert "simulated: 0/1 (no-answer: 1)" in out
    assert "Not blocked: 0" in out


def test_t092_doh_host_that_times_out_is_still_counted_in_the_doh_line(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    csv_path = _write_csv(
        tmp_path / "domains.csv",
        [("doh-1.example", "doh", "block"), ("doh-2.example", "doh", "block")],
    )
    resolver = _make_resolver(sinkhole={"doh-1.example"}, timeouts={"doh-2.example"})
    code = main(["--csv", str(csv_path)], resolver=resolver, validate_data=False)
    out = capsys.readouterr().out
    assert code == 1
    assert "DoH hosts blocked: 1/2" in out


def test_t092_allow_row_with_a_timeout_is_inconclusive_not_allowed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    csv_path = _write_csv(tmp_path / "domains.csv", [("half.example", "education", "allow")])
    resolver = _make_resolver(overrides={("half.example", "AAAA"): TimeoutError("simulated")})
    assert main(["--csv", str(csv_path)], resolver=resolver, validate_data=False) == 1
    out = capsys.readouterr().out
    assert "NO ANSWER: half.example" in out and "inconclusive" in out


def test_t092_allow_row_with_real_a_and_nxdomain_aaaa_is_unresolvable(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    csv_path = _write_csv(tmp_path / "domains.csv", [("odd.example", "education", "allow")])
    resolver = _make_resolver(overrides={("odd.example", "AAAA"): Answer(rcode="NXDOMAIN")})
    assert main(["--csv", str(csv_path)], resolver=resolver, validate_data=False) == 1
    assert "UNRESOLVABLE: odd.example" in capsys.readouterr().out


def test_t092_sinkhole_behind_a_cname_is_not_a_block(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Only a direct sinkhole proves that DnsGuard answered; a forwarded CNAME chain does not."""
    csv_path = _write_csv(tmp_path / "domains.csv", [("alias.example", "simulated", "block")])
    resolver = _make_resolver(
        overrides={
            ("alias.example", "A"): Answer(rcode="NOERROR", a=("0.0.0.0",), cname=("elsewhere.example",)),
            ("alias.example", "AAAA"): Answer(rcode="NOERROR", aaaa=("::",), cname=("elsewhere.example",)),
        }
    )
    assert main(["--csv", str(csv_path)], resolver=resolver, validate_data=False) == 1
    assert "behind a CNAME" in capsys.readouterr().out


def test_t092_sign_args_treat_a_trailing_dot_as_the_same_name(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    csv_path = _write_csv(
        tmp_path / "domains.csv",
        [("Blocked-1.example.", "simulated", "block"), ("sub.blocked-1.example", "simulated", "block")],
    )
    assert main(["--csv", str(csv_path), "--print-sign-args"], validate_data=False) == 0
    captured = capsys.readouterr()
    assert captured.out.split() == ["--block-domain", "blocked-1.example"]
    assert "sub.blocked-1.example" in captured.err


# --- T-092 review round: DoH list, SafeSearch, rcode names, RESULT line, CSV reading -----------------


def test_t092_doh_rows_must_equal_the_bundled_doh_list_by_default(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Without `--doh-csv` the suite compares with the repository's list, not with a file beside the CSV."""
    csv_path = _write_csv(tmp_path / "domains.csv", _social_children_rows())
    _write_doh_csv(tmp_path / "doh_endpoints.csv", [d for d, g, _e in _social_children_rows() if g == "doh"])
    assert main(["--csv", str(csv_path)], resolver=_never_called) == 2
    err = capsys.readouterr().err
    assert "group doh" in err and "doh_endpoints.csv" in err, "a sibling file must not replace the bundled list"


def test_t092_doh_override_cannot_legalise_hosts_covered_by_a_signed_rule(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Both files agree on five social children, so only the "covered by another block row" rule can stop them."""
    rows = _social_children_rows()
    csv_path = _write_csv(tmp_path / "domains.csv", rows)
    doh_csv = _write_doh_csv(tmp_path / "mine.csv", [d for d, g, _e in rows if g == "doh"])
    assert main(["--csv", str(csv_path), "--doh-csv", str(doh_csv)], resolver=_never_called) == 2
    err = capsys.readouterr().err
    assert "probe.social-1.example" in err and "covered by the policy rule" in err and "social-1.example" in err


def test_t092_doh_row_equal_to_another_block_row_is_invalid(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """A doh row that is also a signed block row is proven by the rule, not by DohHostFilter."""
    rows = [("social-1.example", g, e) if d == DOH_HOSTS[0] else (d, g, e) for d, g, e in _canonical_rows()]
    csv_path = _write_csv(tmp_path / "domains.csv", rows)
    doh_csv = _write_doh_csv(tmp_path / "mine.csv", ["social-1.example", *DOH_HOSTS[1:]])
    assert main(["--csv", str(csv_path), "--doh-csv", str(doh_csv)], resolver=_never_called) == 2
    assert "covered by the policy rule" in capsys.readouterr().err


def test_t092_the_real_doh_rows_are_accepted_with_an_explicit_override(tmp_path: Path) -> None:
    csv_path = _write_csv(tmp_path / "domains.csv", _canonical_rows())
    doh_csv = _write_doh_csv(tmp_path / "mine.csv", DOH_HOSTS)
    assert main(["--csv", str(csv_path), "--doh-csv", str(doh_csv), "--print-sign-args"]) == 0


def test_t092_missing_doh_endpoints_file_is_exit_2_with_the_path(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    csv_path = _write_csv(tmp_path / "domains.csv", _canonical_rows())
    code = main(["--csv", str(csv_path), "--doh-csv", str(tmp_path / "nope-doh.csv")], resolver=_never_called)
    err = capsys.readouterr().err
    assert code == 2
    assert "nope-doh.csv" in err and "Traceback" not in err and "RESULT: FAIL" in err


def test_t092_csv_pointing_at_a_directory_is_exit_2_not_a_traceback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    assert main(["--csv", "."], resolver=_never_called) == 2
    err = capsys.readouterr().err
    assert "cannot read" in err and "Traceback" not in err and err.splitlines()[-1].startswith("RESULT: FAIL")


@pytest.mark.parametrize("which", ["domains", "doh"])
def test_t092_a_csv_that_is_not_utf8_is_exit_2_naming_the_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], which: str
) -> None:
    csv_path = _write_csv(tmp_path / "domains.csv", _canonical_rows())
    doh_csv = _write_doh_csv(tmp_path / "mine.csv", DOH_HOSTS)
    broken = csv_path if which == "domains" else doh_csv
    broken.write_bytes(b"domain,group,expected\n\xff\xfe\x00bad,education,allow\n")
    assert main(["--csv", str(csv_path), "--doh-csv", str(doh_csv)], resolver=_never_called) == 2
    err = capsys.readouterr().err
    assert broken.name in err and "not valid UTF-8" in err
    assert "Traceback" not in err and err.splitlines()[-1].startswith("RESULT: FAIL")


def test_t092_an_unparsable_csv_is_exit_2_naming_the_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    csv_path = tmp_path / "domains.csv"
    csv_path.write_text("domain,group,expected\n" + "x" * 200_000 + ",education,allow\n", encoding="utf-8")
    assert main(["--csv", str(csv_path)], resolver=_never_called) == 2
    err = capsys.readouterr().err
    assert "domains.csv" in err and "cannot parse" in err and "Traceback" not in err


def test_t092_safesearch_needs_noerror_not_just_a_cname(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """A SERVFAIL that still carries the CNAME must not print PASS."""
    csv_path = _write_csv(tmp_path / "domains.csv", [("blocked-1.example", "simulated", "block")])
    target = SAFESEARCH_TARGETS["www.bing.com"]
    resolver = _make_resolver(
        sinkhole={"blocked-1.example"},
        overrides={("www.bing.com", "A"): Answer(rcode="SERVFAIL", cname=(target,))},
    )
    assert main(["--csv", str(csv_path)], resolver=resolver, validate_data=False) == 1
    out = capsys.readouterr().out
    assert "FAIL www.bing.com" in out and "SERVFAIL" in out
    assert "PASS www.bing.com" not in out


@pytest.mark.parametrize("error", [DNSError("bad packet"), KeyError(11)])
def test_t092_malformed_safesearch_reply_is_a_fail_not_a_traceback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], error: Exception
) -> None:
    csv_path = _write_csv(tmp_path / "domains.csv", [("blocked-1.example", "simulated", "block")])
    resolver = _make_resolver(sinkhole={"blocked-1.example"}, overrides={("www.google.com", "A"): error})
    assert main(["--csv", str(csv_path)], resolver=resolver, validate_data=False) == 1
    out = capsys.readouterr().out
    assert "FAIL www.google.com" in out and "malformed" in out
    assert "PASS www.bing.com" in out, "the other hosts are still checked"


def test_t092_malformed_reply_on_a_domain_row_is_no_answer(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    csv_path = _write_csv(tmp_path / "domains.csv", [("garbled.example", "simulated", "block")])
    resolver = _make_resolver(overrides={("garbled.example", "A"): DNSError("bad packet")})
    assert main(["--csv", str(csv_path)], resolver=resolver, validate_data=False) == 1
    out = capsys.readouterr().out
    assert "NO ANSWER: garbled.example" in out and "A=malformed" in out
    assert "Not blocked: 0" in out


def test_t092_report_names_servfail_refused_and_other_rcodes_per_family(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """`error` hid which failure happened; the detail now shows the RCODE of each family."""
    csv_path = _write_csv(
        tmp_path / "domains.csv",
        [
            ("mixed.example", "simulated", "block"),
            ("odd.example", "social", "block"),
            ("slow.example", "games", "block"),
            ("empty.example", "education", "allow"),
            ("unplugged.example", "entertainment", "allow"),
        ],
    )
    resolver = _make_resolver(
        timeouts={"slow.example"},
        overrides={
            ("unplugged.example", "A"): OSError("network is unreachable"),
            ("mixed.example", "A"): Answer(rcode="SERVFAIL"),
            ("mixed.example", "AAAA"): Answer(rcode="REFUSED"),
            ("odd.example", "A"): Answer(rcode="NOTIMP"),
            ("empty.example", "A"): Answer(rcode="NOERROR"),
            ("empty.example", "AAAA"): Answer(rcode="NOERROR"),
        },
    )
    assert main(["--csv", str(csv_path)], resolver=resolver, validate_data=False) == 1
    out = capsys.readouterr().out
    assert "NO ANSWER: mixed.example (A=servfail, AAAA=refused" in out
    assert "NO ANSWER: odd.example (A=notimp" in out, "every RCODE keeps its own name"
    assert "NO ANSWER: unplugged.example (A=socket-error" in out
    assert "other-rcode" not in out and "A=error" not in out
    assert "No answer: 5 (timeouts: 1, socket errors: 1, rcode errors: 2, other: 1)" in out
    assert out.count("No answer") == 1


def test_t092_a_block_answer_that_mixes_a_sinkhole_with_a_real_address_is_not_blocked(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Every address in the family must be the sinkhole: `all()`, not `any()`."""
    csv_path = _write_csv(tmp_path / "domains.csv", [("mixed.example", "simulated", "block")])
    resolver = _make_resolver(
        overrides={
            ("mixed.example", "A"): Answer(rcode="NOERROR", a=("0.0.0.0", "192.0.2.1")),
            ("mixed.example", "AAAA"): Answer(rcode="NOERROR", aaaa=("::",)),
        }
    )
    assert main(["--csv", str(csv_path)], resolver=resolver, validate_data=False) == 1
    out = capsys.readouterr().out
    assert "NOT BLOCKED: mixed.example" in out and "real address" in out
    assert "simulated: 0/1" in out


@pytest.mark.parametrize("sinkholed_family", ["blocked_a", "blocked_aaaa"])
def test_t092_an_allow_row_with_one_family_sinkholed_is_a_false_positive(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], sinkholed_family: str
) -> None:
    """A half-blocked allow name still breaks the child's browsing, so it counts as a false positive."""
    csv_path = _write_csv(tmp_path / "domains.csv", [("school.example", "education", "allow")])
    resolver = _make_resolver(**{sinkholed_family: {"school.example"}})
    assert main(["--csv", str(csv_path)], resolver=resolver, validate_data=False) == 1
    out = capsys.readouterr().out
    assert "FALSE POSITIVE: school.example" in out


def test_t092_sign_args_name_a_doh_row_as_the_covering_parent(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A child of a DoH host is not signed either: the DoH filter must be the one that catches it."""
    csv_path = _write_csv(
        tmp_path / "domains.csv",
        [
            ("doh-1.example", "doh", "block"),
            ("probe.doh-1.example", "simulated", "block"),
            ("blocked-1.example", "simulated", "block"),
        ],
    )
    assert main(["--csv", str(csv_path), "--print-sign-args"], validate_data=False) == 0
    captured = capsys.readouterr()
    assert captured.out.split() == ["--block-domain", "blocked-1.example"]
    assert "probe.doh-1.example" in captured.err and "subdomain of doh-1.example" in captured.err


def test_t092_csv_with_a_utf8_bom_is_read(tmp_path: Path) -> None:
    """Windows editors save a BOM; it must not turn the `domain` header into `\ufeffdomain`."""
    rows = _canonical_rows()
    csv_path = _write_csv(tmp_path / "domains.csv", rows)
    csv_path.write_text(csv_path.read_text(encoding="utf-8"), encoding="utf-8-sig")
    assert csv_path.read_bytes().startswith(b"\xef\xbb\xbf")
    assert main(["--csv", str(csv_path)], resolver=_make_resolver(sinkhole=_block_names(rows))) == 0


def test_t092_missing_csv_file_is_exit_2_with_a_message(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["--csv", str(tmp_path / "nope.csv")], resolver=_never_called)
    captured = capsys.readouterr()
    assert code == 2
    assert "nope.csv" in captured.err and "Traceback" not in captured.err
    assert captured.out == ""


def test_t092_whitespace_inside_a_hostname_is_invalid_data(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """`block name.example` would be split into three tokens by the PowerShell runbook."""
    rows = [("block name.example", g, e) if i == 40 else (d, g, e) for i, (d, g, e) in enumerate(_canonical_rows())]
    csv_path = _write_csv(tmp_path / "domains.csv", rows)
    assert main(["--csv", str(csv_path)], resolver=_never_called) == 2
    assert "whitespace" in capsys.readouterr().err


def test_t092_result_line_says_pass_and_matches_exit_code_0(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rows = _canonical_rows()
    csv_path = _write_csv(tmp_path / "domains.csv", rows)
    assert main(["--csv", str(csv_path)], resolver=_make_resolver(sinkhole=_block_names(rows))) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[-1] == "RESULT: PASS"


def test_t092_result_line_lists_every_reason_when_the_run_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    csv_path = _write_csv(
        tmp_path / "domains.csv",
        [("school.example", "education", "allow"), ("blocked-1.example", "simulated", "block")],
    )
    resolver = _make_resolver(sinkhole={"school.example"}, timeouts={"blocked-1.example"})
    assert main(["--csv", str(csv_path)], resolver=resolver, validate_data=False) == 1
    last = capsys.readouterr().out.splitlines()[-1]
    assert last.startswith("RESULT: FAIL (") and last.endswith(")")
    assert "false positive" in last and "no answer" in last and "block rate" in last


def test_t092_exit_2_prints_a_result_line_on_stderr(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    csv_path = _write_csv(tmp_path / "domains.csv", [("only-one.example", "simulated", "block")])
    assert main(["--csv", str(csv_path)], resolver=_never_called) == 2
    captured = capsys.readouterr()
    assert captured.err.splitlines()[-1].startswith("RESULT: FAIL (invalid test data")
    assert captured.out == ""
