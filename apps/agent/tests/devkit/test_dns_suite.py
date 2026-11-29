"""Unit tests for `devkit/dns_suite.py` using an injected fake resolver and temporary CSV files.

By injecting a fake resolver callable `(name, qtype) -> Answer`, we test every decision branch
(group tallies, false positives, timeouts, the 95 % threshold boundary, both reported figures,
SafeSearch CNAME checks, and `--print-sign-args`) without needing a live DNS server on port 53.

Owner: SV-Client · Task: T-031
"""

from __future__ import annotations

from pathlib import Path

import pytest
from devkit.dns_suite import SAFESEARCH_TARGETS, Answer, Resolver, main


def _write_csv(path: Path, rows: list[tuple[str, str, str]]) -> Path:
    """Write a small domain test CSV with the standard header and one comment line."""
    lines = ["domain,group,expected", "# test comment line"]
    lines.extend(f"{domain},{group},{expected}" for domain, group, expected in rows)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _make_resolver(
    *,
    blocked_a: set[str] | None = None,
    nxdomain: set[str] | None = None,
    blocked_aaaa: set[str] | None = None,
    timeouts: set[str] | None = None,
    cnames: dict[str, str] | None = None,
    overrides: dict[tuple[str, str], Answer | Exception] | None = None,
) -> Resolver:
    """Build a fake resolver that answers from in-memory sets instead of the network.

    For type `A` queries, domains not in any special set return an allowed IPv4 address.
    For type `AAAA` queries, domains not in `blocked_aaaa` or `nxdomain` return an allowed IPv6
    address so that both `A` and `AAAA` have valid non-empty NOERROR answers unless overridden.
    """
    blocked_a_set = blocked_a or set()
    nxdomain_set = nxdomain or set()
    blocked_aaaa_set = blocked_aaaa or set()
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
            if key in blocked_a_set:
                return Answer(rcode="NOERROR", a=("0.0.0.0",))
            return Answer(rcode="NOERROR", a=("93.184.216.34",))
        if q == "AAAA":
            if key in blocked_aaaa_set:
                return Answer(rcode="NOERROR", aaaa=("::",))
            return Answer(rcode="NOERROR", aaaa=("2606:2800:220:1:248:1893:25c8:1946",))
        return Answer(rcode="NOERROR", a=("93.184.216.34",))

    return _resolve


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
    resolver = _make_resolver(
        blocked_a={"soc-1.test", "game-1.example"},
        nxdomain={"dns.google"},
        blocked_aaaa={"sim-1.example"},
    )
    code = main(["--csv", str(csv_path)], resolver=resolver)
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
    """An expected=allow domain that comes back blocked must be printed and fail the run."""
    csv_path = _write_csv(
        tmp_path / "domains.csv",
        [
            ("wikipedia.org", "education", "allow"),
            ("olm.vn", "education", "allow"),
            ("blocked-1.example", "simulated", "block"),
        ],
    )
    resolver = _make_resolver(blocked_a={"blocked-1.example", "olm.vn"})
    code = main(["--csv", str(csv_path)], resolver=resolver)
    out = capsys.readouterr().out
    assert code == 1
    assert "olm.vn" in out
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
    resolver = _make_resolver(
        blocked_a={"blocked-1.example"},
        timeouts={"wikipedia.org", "blocked-2.example"},
    )
    code = main(["--csv", str(csv_path)], resolver=resolver)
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
    code_pass = main(["--csv", str(csv_path)], resolver=_make_resolver(blocked_a=blocked_19))
    out_pass = capsys.readouterr().out
    assert code_pass == 0
    assert "19/20" in out_pass and "95.0%" in out_pass
    assert "19/30" in out_pass

    blocked_18 = {f"sim-{i}.example" for i in range(1, 19)}
    code_fail = main(["--csv", str(csv_path)], resolver=_make_resolver(blocked_a=blocked_18))
    out_fail = capsys.readouterr().out
    assert code_fail == 1
    assert "18/20" in out_fail and "90.0%" in out_fail


def test_safesearch_checks_pass_and_fail(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """All four SafeSearch hosts must return their expected CNAME target for the suite to pass."""
    csv_path = _write_csv(
        tmp_path / "domains.csv",
        [("blocked-1.example", "simulated", "block")],
    )
    good_resolver = _make_resolver(blocked_a={"blocked-1.example"})
    assert main(["--csv", str(csv_path)], resolver=good_resolver) == 0
    good_out = capsys.readouterr().out
    for host, target in SAFESEARCH_TARGETS.items():
        assert host in good_out and target in good_out

    bad_cnames = dict(SAFESEARCH_TARGETS)
    bad_cnames["www.bing.com"] = "wrong.bing.com."
    bad_resolver = _make_resolver(blocked_a={"blocked-1.example"}, cnames=bad_cnames)
    assert main(["--csv", str(csv_path)], resolver=bad_resolver) == 1
    bad_out = capsys.readouterr().out
    assert "FAIL" in bad_out and "www.bing.com" in bad_out


def test_print_sign_args_outputs_block_domain_flags_without_network(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """`--print-sign-args` prints `--block-domain <domain>` for every expected=block row and exits 0."""
    csv_path = _write_csv(
        tmp_path / "domains.csv",
        [
            ("wikipedia.org", "education", "allow"),
            ("blocked-1.example", "simulated", "block"),
            ("social-sim-1.test", "social", "block"),
        ],
    )

    def _never_called(name: str, qtype: str) -> Answer:
        raise AssertionError("resolver should not be called when --print-sign-args is set")

    code = main(["--csv", str(csv_path), "--print-sign-args"], resolver=_never_called)
    out = capsys.readouterr().out
    assert code == 0
    assert "--block-domain blocked-1.example" in out
    assert "--block-domain social-sim-1.test" in out
    assert "wikipedia.org" not in out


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
    code = main(["--csv", str(csv_path)], resolver=resolver)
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
        [
            ("empty.example", "simulated", "block"),
            ("allow-empty.example", "education", "allow"),
        ],
    )
    resolver = _make_resolver(
        overrides={
            ("empty.example", "A"): Answer(rcode="NOERROR", a=(), aaaa=()),
            ("empty.example", "AAAA"): Answer(rcode="NOERROR", a=(), aaaa=()),
            ("allow-empty.example", "A"): Answer(rcode="NOERROR", a=(), aaaa=()),
            ("allow-empty.example", "AAAA"): Answer(rcode="NOERROR", a=(), aaaa=()),
        }
    )
    code = main(["--csv", str(csv_path)], resolver=resolver)
    out = capsys.readouterr().out
    assert code == 1
    assert "simulated: 0/1 (no-answer: 1)" in out
    assert "education: 0/1 (no-answer: 1)" in out
    assert "False positives: 0" in out
    assert "No answer: 2" in out


def test_aaaa_zero_sinkhole_and_mixed_a_aaaa_queries(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Both A and AAAA are queried for every row; blocked if either returns NXDOMAIN, 0.0.0.0, or ::."""
    csv_path = _write_csv(
        tmp_path / "domains.csv",
        [
            ("v6-only-block.example", "simulated", "block"),
            ("v4-block-v6-empty.example", "games", "block"),
            ("v4-empty-v6-block.example", "social", "block"),
            ("v4-allow-v6-empty.example", "education", "allow"),
        ],
    )
    queried: list[tuple[str, str]] = []
    base_resolver = _make_resolver(
        overrides={
            ("v6-only-block.example", "A"): Answer(rcode="NOERROR", a=("93.184.216.34",)),
            ("v6-only-block.example", "AAAA"): Answer(rcode="NOERROR", aaaa=("::",)),
            ("v4-block-v6-empty.example", "A"): Answer(rcode="NOERROR", a=("0.0.0.0",)),
            ("v4-block-v6-empty.example", "AAAA"): Answer(rcode="NOERROR"),
            ("v4-empty-v6-block.example", "A"): Answer(rcode="SERVFAIL"),
            ("v4-empty-v6-block.example", "AAAA"): Answer(rcode="NOERROR", aaaa=("::",)),
            ("v4-allow-v6-empty.example", "A"): Answer(rcode="NOERROR", a=("93.184.216.34",)),
            ("v4-allow-v6-empty.example", "AAAA"): Answer(rcode="NOERROR"),
        }
    )

    def _tracking_resolver(name: str, qtype: str) -> Answer:
        queried.append((name, qtype))
        return base_resolver(name, qtype)

    code = main(["--csv", str(csv_path)], resolver=_tracking_resolver)
    out = capsys.readouterr().out
    assert code == 0
    assert ("v6-only-block.example", "A") in queried
    assert ("v6-only-block.example", "AAAA") in queried
    assert ("v4-allow-v6-empty.example", "A") in queried
    assert ("v4-allow-v6-empty.example", "AAAA") in queried
    assert "3/3" in out and "100.0%" in out
    assert "False positives: 0" in out
    assert "No answer: 0" in out


def test_no_answer_row_makes_exit_code_1_even_when_block_rate_is_100_percent(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Any no-answer row (even on an expected=allow domain with 100% block rate) forces exit code 1."""
    csv_path = _write_csv(
        tmp_path / "domains.csv",
        [
            ("blocked-1.example", "simulated", "block"),
            ("dead-allow.example", "education", "allow"),
        ],
    )
    resolver = _make_resolver(
        blocked_a={"blocked-1.example"},
        timeouts={"dead-allow.example"},
    )
    code = main(["--csv", str(csv_path)], resolver=resolver)
    out = capsys.readouterr().out
    assert code == 1
    assert "1/1" in out and "100.0%" in out
    assert "no_answer=1" in out or "no answer: 1" in out.lower()
