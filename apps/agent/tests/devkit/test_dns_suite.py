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

from pathlib import Path

import pytest
from devkit.dns_suite import SAFESEARCH_TARGETS, Answer, Resolver, main

# The group sizes and verdicts of docs/en/06_TEST_PLAN.md section 3.
CANONICAL = {
    "education": (20, "allow"),
    "entertainment": (10, "allow"),
    "social": (8, "block"),
    "games": (7, "block"),
    "doh": (5, "block"),
    "simulated": (10, "block"),
}


def _write_csv(path: Path, rows: list[tuple[str, str, str]]) -> Path:
    """Write a small domain test CSV with the standard header and one comment line."""
    lines = ["domain,group,expected", "# test comment line"]
    lines.extend(f"{domain},{group},{expected}" for domain, group, expected in rows)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _canonical_rows() -> list[tuple[str, str, str]]:
    """Build a 60-row data set with the exact group sizes and verdicts of the test plan."""
    rows: list[tuple[str, str, str]] = []
    for group, (count, expected) in CANONICAL.items():
        rows.extend((f"{group}-{i}.example", group, expected) for i in range(1, count + 1))
    return rows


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
    """Build a fake resolver that answers from in-memory sets instead of the network.

    `sinkhole` names get `0.0.0.0` and `::` (what the real `blocked_reply` returns for both families).
    `blocked_a` / `blocked_aaaa` sinkhole only one family, to test the both-families rule.
    Every other name gets a real IPv4 and IPv6 address.
    """
    both = sinkhole or set()
    a_only = (blocked_a or set()) | both
    aaaa_only = (blocked_aaaa or set()) | both
    nxdomain_set = nxdomain or set()
    timeout_set = timeouts or set()
    cname_map = dict(SAFESEARCH_TARGETS) if cnames is None else dict(cnames)
    override_map = overrides or {}

    def _resolve(name: str, qtype: str) -> Answer:
        key = name.rstrip(".").lower()
        q = qtype.upper()
        if (key, q) in override_map:
            val = override_map[(key, q)]
            if isinstance(val, Exception):
                raise val
            return val
        if key in timeout_set:
            raise TimeoutError(f"simulated timeout for {key}")
        if key in cname_map:
            target = cname_map[key]
            if q == "AAAA":
                return Answer(rcode="NOERROR", aaaa=("2606:2800:220:1:248:1893:25c8:1946",), cname=(target,))
            return Answer(rcode="NOERROR", a=("93.184.216.34",), aaaa=(), cname=(target,))
        if key in nxdomain_set:
            return Answer(rcode="NXDOMAIN")
        if q == "A":
            return Answer(rcode="NOERROR", a=("0.0.0.0",) if key in a_only else ("93.184.216.34",))
        if q == "AAAA":
            return Answer(
                rcode="NOERROR", aaaa=("::",) if key in aaaa_only else ("2606:2800:220:1:248:1893:25c8:1946",)
            )
        return Answer(rcode="NOERROR", a=("93.184.216.34",))

    return _resolve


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
            ("dns.google", "doh", "block"),
            ("sim-1.example", "simulated", "block"),
        ],
    )
    resolver = _make_resolver(sinkhole={"soc-1.test", "game-1.example", "dns.google", "sim-1.example"})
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
    assert "No answer (timeout): 0" in out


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
    assert "No answer (timeout): 2" in out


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
    missed = "doh-1.example"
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
            ("dns.google", "doh", "block"),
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
    assert "dns.google" in captured.err and "DohHostFilter" in captured.err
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
        [("dns.google", "doh", "block"), ("cloudflare-dns.com", "doh", "block")],
    )
    resolver = _make_resolver(sinkhole={"dns.google"}, timeouts={"cloudflare-dns.com"})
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
