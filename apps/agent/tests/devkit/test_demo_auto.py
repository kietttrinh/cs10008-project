"""Unit tests for `devkit/demo_auto.py` covering pure judgment logic and side-effect wrappers.

Why these tests matter: the demo runner drives unattended Remote Desktop checks, so every failure
branch (late GRACE, shrinking used_sec, missing clock_tamper flag, never reaching IDLE, bad DNS
reply, hung renamed app) must be caught without touching the real system clock or needing
Administrator privileges.

Owner: SV-Client · Task: T-031
"""

from __future__ import annotations

import json
import socket
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from devkit.demo_auto import (
    CheckResult,
    Row,
    Sample,
    check_renamed_app,
    evaluate_dns_checks,
    first_seen,
    format_row,
    judge_clock,
    judge_idle,
    judge_timeline,
    longest_gap,
    main,
    parse_row,
    query_udp_dns,
    render_table,
    run_clock_scenario,
    started_too_late,
)
from dnslib import CNAME, QTYPE, RCODE, RR, A, DNSRecord
from ogk_agent.service.status import StatusWriter


def _sample_status(
    *,
    phase: str = "ACTIVE",
    used_sec: int = 10,
    remaining_sec: int = 170,
    quota_sec: int = 180,
    gate_open: bool = True,
    flags: list[str] | None = None,
) -> dict[str, Any]:
    """Build a valid status.json dictionary for tests."""
    return {
        "phase": phase,
        "used_sec": used_sec,
        "remaining_sec": remaining_sec,
        "quota_sec": quota_sec,
        "flags": flags if flags is not None else [],
        "policy_version": 1,
        "last_policy_error": None,
        "offline_mode": "normal",
        "gate_open": gate_open,
        "budgets_left": {},
        "updated_at": "2026-11-29T10:00:00+00:00",
    }


def _write_status(data_dir: Path, status: dict[str, Any]) -> None:
    """Write a validated status.json into `data_dir` using the real StatusWriter."""
    body = {k: v for k, v in status.items() if k != "updated_at"}
    StatusWriter(data_dir / "status.json").write(body, updated_at=datetime(2026, 11, 29, 10, 0, tzinfo=UTC))


def test_parse_row_and_format_row() -> None:
    """`parse_row` extracts operational fields and `format_row` formats local time, elapsed, and fields."""
    raw = _sample_status(
        phase="GRACE",
        used_sec=180,
        remaining_sec=0,
        gate_open=True,
        flags=["clock_tamper", "offline"],
    )
    row = parse_row(raw)
    assert row == Row(
        phase="GRACE",
        used_sec=180,
        remaining_sec=0,
        gate_open=True,
        flags=("clock_tamper", "offline"),
    )
    line = format_row(row, 185.4, now_hms="14:05:09")
    assert "14:05:09" in line
    assert "185" in line
    assert "GRACE" in line
    assert "used=180s" in line
    assert "rem=0s" in line
    assert "gate=yes" in line
    assert "clock_tamper,offline" in line

    empty_flags_row = parse_row(_sample_status(flags=[], gate_open=False))
    empty_line = format_row(empty_flags_row, 0.0, now_hms="14:00:00")
    assert "gate=no" in empty_line
    assert "flags=none" in empty_line


def test_first_seen_counts_from_when_usage_started() -> None:
    """Times in `first_seen` count from the moment usage began: the first positive sample minus its `used_sec`."""
    samples = [
        Sample(elapsed=0.0, row=Row("IDLE", 0, 180, True, ())),
        Sample(elapsed=5.0, row=Row("ACTIVE", 1, 179, True, ())),
        Sample(elapsed=15.0, row=Row("ACTIVE", 11, 169, True, ())),
        Sample(elapsed=186.0, row=Row("GRACE", 180, 0, True, ())),
        Sample(elapsed=196.0, row=Row("GRACE", 180, 0, True, ())),
        Sample(elapsed=247.0, row=Row("LOCKED", 180, 0, True, ())),
    ]
    seen = first_seen(samples)
    assert seen["ACTIVE"] == pytest.approx(1.0)
    assert seen["GRACE"] == pytest.approx(182.0)
    assert seen["LOCKED"] == pytest.approx(243.0)
    assert "IDLE" not in seen


def test_t031_timeline_is_correct_when_the_tool_starts_after_the_demo() -> None:
    """The tester starts the tool 30 s into the quota: grace is still on time and must pass."""
    samples = [
        Sample(elapsed=0.0, row=Row("ACTIVE", 30, 150, True, ())),
        Sample(elapsed=150.0, row=Row("GRACE", 180, 0, True, ())),
        Sample(elapsed=210.0, row=Row("LOCKED", 180, 0, True, ())),
    ]
    results = judge_timeline(first_seen(samples), quota_sec=180, grace_sec=60, tolerance=8)
    assert [r.ok for r in results] == [True, True]


def test_t031_idle_time_before_the_first_active_sample_is_not_counted() -> None:
    """Starting the tool during a pause: the clock starts when the meter is counting again."""
    samples = [
        Sample(elapsed=0.0, row=Row("IDLE", 30, 150, True, ())),
        Sample(elapsed=15.0, row=Row("ACTIVE", 31, 149, True, ())),
        Sample(elapsed=164.0, row=Row("GRACE", 180, 0, True, ())),
    ]
    assert first_seen(samples)["GRACE"] == pytest.approx(180.0)


@pytest.mark.parametrize(("phase", "late"), [("ACTIVE", False), ("GRACE", True), ("LOCKED", True)])
def test_t031_a_start_after_the_quota_ran_out_is_recognised(phase: str, late: bool) -> None:
    samples = [Sample(elapsed=0.0, row=Row("IDLE", 0, 180, True, ())), Sample(5.0, Row(phase, 180, 0, True, ()))]
    assert started_too_late(samples) is late


def test_t031_longest_gap_shows_that_the_tool_stopped_sampling() -> None:
    row = Row("ACTIVE", 10, 170, True, ())
    assert longest_gap([Sample(0.0, row), Sample(10.0, row), Sample(85.0, row), Sample(95.0, row)]) == 75.0
    assert longest_gap([Sample(0.0, row)]) == 0.0


def test_judge_timeline_passes_within_tolerance_and_fails_when_grace_is_late() -> None:
    """GRACE at quota±8s and LOCKED at quota+60±8s pass; GRACE late by 20s fails."""
    good_seen = {"ACTIVE": 0.0, "GRACE": 183.0, "LOCKED": 244.0}
    good_results = judge_timeline(good_seen, quota_sec=180, grace_sec=60, tolerance=8)
    assert all(r.ok for r in good_results)
    assert len(good_results) == 2

    late_grace = {"ACTIVE": 0.0, "GRACE": 200.0, "LOCKED": 240.0}
    late_results = judge_timeline(late_grace, quota_sec=180, grace_sec=60, tolerance=8)
    by_name = {r.name: r for r in late_results}
    assert not by_name["quota_grace_time"].ok
    assert "200" in by_name["quota_grace_time"].detail
    assert by_name["quota_locked_time"].ok

    missing_locked = {"ACTIVE": 0.0, "GRACE": 180.0}
    missing_results = judge_timeline(missing_locked, quota_sec=180, grace_sec=60, tolerance=8)
    by_name_missing = {r.name: r for r in missing_results}
    assert by_name_missing["quota_grace_time"].ok
    assert not by_name_missing["quota_locked_time"].ok


def test_judge_idle_passes_and_fails_when_never_idle_or_used_grows() -> None:
    """IDLE around 300s (±30s) with stable used_sec (<= +2s) passes; missing IDLE or growing used_sec fails."""
    good_samples = [
        Sample(0.0, Row("ACTIVE", 10, 1790, True, ())),
        Sample(150.0, Row("ACTIVE", 160, 1640, True, ())),
        Sample(295.0, Row("IDLE", 300, 1500, True, ())),
        Sample(330.0, Row("IDLE", 301, 1499, True, ())),
        Sample(360.0, Row("IDLE", 301, 1499, True, ())),
    ]
    good = judge_idle(good_samples, expected_idle_sec=300, tolerance=30, max_idle_growth=2)
    assert all(r.ok for r in good)

    never_idle_samples = [
        Sample(0.0, Row("ACTIVE", 10, 1790, True, ())),
        Sample(310.0, Row("ACTIVE", 320, 1480, True, ())),
    ]
    never_idle = {r.name: r for r in judge_idle(never_idle_samples)}
    assert not never_idle["idle_reached"].ok
    assert not never_idle["idle_counter_frozen"].ok

    growing_idle_samples = [
        Sample(0.0, Row("ACTIVE", 10, 1790, True, ())),
        Sample(300.0, Row("IDLE", 300, 1500, True, ())),
        Sample(340.0, Row("IDLE", 315, 1485, True, ())),
    ]
    growing = {r.name: r for r in judge_idle(growing_idle_samples)}
    assert growing["idle_reached"].ok
    assert not growing["idle_counter_frozen"].ok


def test_judge_clock_checks_tamper_flag_and_monotonic_counters() -> None:
    """Moving the clock back must raise `clock_tamper`, not decrease `used_sec`, and not increase `remaining_sec`."""
    before = Row("ACTIVE", used_sec=60, remaining_sec=120, gate_open=True, flags=())
    after_ok = Row("ACTIVE", used_sec=70, remaining_sec=110, gate_open=True, flags=("clock_tamper",))
    res_ok = judge_clock(before, after_ok)
    assert all(r.ok for r in res_ok)

    after_no_flag = Row("ACTIVE", used_sec=70, remaining_sec=110, gate_open=True, flags=())
    by_name_flag = {r.name: r for r in judge_clock(before, after_no_flag)}
    assert not by_name_flag["clock_tamper_flag"].ok

    after_used_decreased = Row("ACTIVE", used_sec=50, remaining_sec=110, gate_open=True, flags=("clock_tamper",))
    by_name_used = {r.name: r for r in judge_clock(before, after_used_decreased)}
    assert not by_name_used["clock_used_non_decreasing"].ok

    after_rem_increased = Row("ACTIVE", used_sec=60, remaining_sec=130, gate_open=True, flags=("clock_tamper",))
    by_name_rem = {r.name: r for r in judge_clock(before, after_rem_increased)}
    assert not by_name_rem["clock_remaining_non_increasing"].ok


def test_render_table_formats_name_pass_fail_and_detail() -> None:
    """`render_table` prints a header and `NAME | PASS/FAIL | detail` rows."""
    results = [
        CheckResult("dns_blocked_root", True, "0.0.0.0"),
        CheckResult("clock_tamper_flag", False, "flags=none"),
    ]
    table = render_table(results)
    assert "NAME" in table and "PASS/FAIL" in table and "detail" in table
    assert "dns_blocked_root" in table and "PASS" in table and "0.0.0.0" in table
    assert "clock_tamper_flag" in table and "FAIL" in table and "flags=none" in table


class _FakeDnsServer:
    """Small in-process UDP DNS server on 127.0.0.1:<free port> built with dnslib for real socket tests."""

    def __init__(self, handler: Any) -> None:
        self._handler = handler
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind(("127.0.0.1", 0))
        self.port: int = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def _serve(self) -> None:
        self._sock.settimeout(0.05)
        while not self._stop.is_set():
            try:
                data, addr = self._sock.recvfrom(2048)
            except TimeoutError:
                continue
            except OSError:
                break
            query = DNSRecord.parse(data)
            reply = self._handler(query)
            self._sock.sendto(reply.pack(), addr)

    def close(self) -> None:
        self._stop.set()
        self._thread.join(timeout=1.0)
        self._sock.close()


def _good_dns_reply(query: DNSRecord) -> DNSRecord:
    """Produce the expected demo DNS responses for every domain in the `dns` scenario."""
    reply = query.reply()
    qname = str(query.q.qname).rstrip(".").lower()
    if qname in {"blocked-1.example", "sub.blocked-1.example"}:
        reply.add_answer(RR(query.q.qname, QTYPE.A, rdata=A("0.0.0.0"), ttl=60))
    elif qname == "www.google.com":
        reply.add_answer(RR(query.q.qname, QTYPE.CNAME, rdata=CNAME("forcesafesearch.google.com."), ttl=60))
        reply.add_answer(RR("forcesafesearch.google.com.", QTYPE.A, rdata=A("216.239.38.120"), ttl=60))
    elif qname == "use-application-dns.net":
        reply.header.rcode = RCODE.NXDOMAIN
    elif qname == "example.com":
        reply.add_answer(RR(query.q.qname, QTYPE.A, rdata=A("93.184.216.34"), ttl=120))
    return reply


def test_evaluate_dns_checks_against_local_udp_server() -> None:
    """Send real UDP queries with dnslib to a local test server and verify all 5 DNS checks pass."""
    server = _FakeDnsServer(_good_dns_reply)
    server.start()
    try:
        results = evaluate_dns_checks(
            lambda name, qtype: query_udp_dns(name, qtype, host="127.0.0.1", port=server.port, timeout=1.0)
        )
    finally:
        server.close()
    assert len(results) == 5
    assert all(r.ok for r in results), [r for r in results if not r.ok]


def test_evaluate_dns_checks_detects_bad_answers() -> None:
    """When the DNS server returns wrong answers, each corresponding DNS check fails clearly."""

    def _bad_reply(query: DNSRecord) -> DNSRecord:
        reply = query.reply()
        qname = str(query.q.qname).rstrip(".").lower()
        if qname == "example.com":
            reply.add_answer(RR(query.q.qname, QTYPE.A, rdata=A("0.0.0.0"), ttl=60))
        else:
            reply.add_answer(RR(query.q.qname, QTYPE.A, rdata=A("1.2.3.4"), ttl=60))
        return reply

    server = _FakeDnsServer(_bad_reply)
    server.start()
    try:
        results = evaluate_dns_checks(
            lambda name, qtype: query_udp_dns(name, qtype, host="127.0.0.1", port=server.port, timeout=1.0)
        )
    finally:
        server.close()
    assert len(results) == 5
    assert all(not r.ok for r in results)


def test_check_renamed_app_passes_when_fast_and_fails_when_slow() -> None:
    """`%TEMP%\\game.exe` ending under 3s passes; surviving or taking >= 3s fails."""
    fast = check_renamed_app(
        exe_path=Path("C:/Temp/game.exe"),
        runner=lambda cmd, timeout: (True, 0.8),
    )
    assert fast.ok

    slow = check_renamed_app(
        exe_path=Path("C:/Temp/game.exe"),
        runner=lambda cmd, timeout: (True, 3.5),
    )
    assert not slow.ok

    hung = check_renamed_app(
        exe_path=Path("C:/Temp/game.exe"),
        runner=lambda cmd, timeout: (False, 5.0),
    )
    assert not hung.ok
    assert "still alive" in hung.detail or "killed" in hung.detail


def test_clock_is_restored_in_finally_even_when_status_read_raises() -> None:
    """`run_clock_scenario` must ALWAYS restore the system clock by adding elapsed monotonic seconds."""
    set_calls: list[datetime] = []
    start_wall = datetime(2026, 11, 29, 15, 0, 0, tzinfo=UTC)
    mono_values = iter([100.0, 112.5])
    read_count = 0

    def _failing_reader() -> Row:
        nonlocal read_count
        read_count += 1
        if read_count == 1:
            return Row("ACTIVE", 30, 150, True, ())
        raise RuntimeError("simulated status read error after moving clock back")

    with pytest.raises(RuntimeError, match="simulated status read error"):
        run_clock_scenario(
            read_row=_failing_reader,
            is_admin=lambda: True,
            get_wall_clock=lambda: start_wall,
            set_wall_clock=lambda dt: set_calls.append(dt),
            monotonic=lambda: next(mono_values),
            sleep=lambda s: None,
        )

    assert len(set_calls) == 2
    assert set_calls[0] == datetime(2026, 11, 29, 12, 0, 0, tzinfo=UTC)
    assert set_calls[1] == datetime(2026, 11, 29, 15, 0, 12, 500000, tzinfo=UTC)


def test_clock_scenario_stops_without_touching_clock_when_not_admin() -> None:
    """Without Administrator rights, `run_clock_scenario` returns a failing check and never calls `set_wall_clock`."""
    set_calls: list[datetime] = []
    results = run_clock_scenario(
        read_row=lambda: Row("ACTIVE", 30, 150, True, ()),
        is_admin=lambda: False,
        get_wall_clock=lambda: datetime(2026, 11, 29, 15, 0, 0, tzinfo=UTC),
        set_wall_clock=lambda dt: set_calls.append(dt),
        monotonic=lambda: 0.0,
        sleep=lambda s: None,
    )
    assert set_calls == []
    assert len(results) == 1
    assert not results[0].ok
    assert "Administrator" in results[0].detail


def test_main_writes_periodic_rows_and_table_to_auto_report(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """`main` reads status.json with `read_status`, appends rows and the final table to `auto_report.txt`."""
    _write_status(
        tmp_path,
        _sample_status(phase="ACTIVE", used_sec=65, remaining_sec=115, flags=["clock_tamper"]),
    )
    server = _FakeDnsServer(_good_dns_reply)
    server.start()
    try:
        code = main(
            ["--scenario", "dns", "--data-dir", str(tmp_path), "--dns-port", str(server.port)],
            app_runner=lambda cmd, timeout: (True, 0.7),
        )
    finally:
        server.close()

    assert code == 0
    report_path = tmp_path / "auto_report.txt"
    assert report_path.is_file()
    report_text = report_path.read_text(encoding="utf-8")
    out = capsys.readouterr().out
    assert "NAME" in report_text and "PASS" in report_text
    assert "ACTIVE" in report_text
    assert "NAME" in out and "PASS" in out
    assert json.loads((tmp_path / "status.json").read_text(encoding="utf-8"))["phase"] == "ACTIVE"


def test_main_quota_scenario_samples_until_locked_and_prints_rdp_note(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """`main --scenario quota` runs DNS + app checks, polls status until LOCKED, and prints the RDP lock note.

    A fake clock drives the whole run: `sleep` advances time and the status file follows the time, exactly
    as the real agent would (ACTIVE until the 180 s quota is used, GRACE for 60 s, then LOCKED).
    """
    clock = {"now": 0.0}

    def _status_at(now: float) -> dict[str, Any]:
        if now < 180:
            return _sample_status(phase="ACTIVE", used_sec=int(now) + 1, remaining_sec=179 - int(now))
        if now < 240:
            return _sample_status(phase="GRACE", used_sec=180, remaining_sec=0)
        return _sample_status(phase="LOCKED", used_sec=180, remaining_sec=0)

    def _step_sleep(sec: float) -> None:
        clock["now"] += sec
        _write_status(tmp_path, _status_at(clock["now"]))

    _write_status(tmp_path, _status_at(0.0))
    server = _FakeDnsServer(_good_dns_reply)
    server.start()
    try:
        code = main(
            [
                "--scenario",
                "quota",
                "--data-dir",
                str(tmp_path),
                "--dns-port",
                str(server.port),
                "--quota-minutes",
                "3",
                "--interval",
                "10",
            ],
            app_runner=lambda cmd, timeout: (True, 0.5),
            monotonic=lambda: clock["now"],
            sleep=_step_sleep,
        )
    finally:
        server.close()

    out = capsys.readouterr().out
    assert code == 0, out
    assert "quota_grace_time" in out
    assert "quota_locked_time" in out
    assert "RDP session" in out and "unlocked by hand" in out


@pytest.mark.parametrize(
    ("idle_at", "ok"), [(300.0, True), (325.0, True), (275.0, True), (200.0, False), (360.0, False)]
)
def test_idle_is_judged_against_five_minutes_with_a_tolerance(idle_at: float, ok: bool) -> None:
    """IDLE far too early or far too late means the idle limit is wrong, so the check must fail."""
    samples = [
        Sample(elapsed=0.0, row=Row("ACTIVE", 5, 175, True, ())),
        Sample(elapsed=idle_at, row=Row("IDLE", 60, 120, True, ())),
    ]
    results = {r.name: r for r in judge_idle(samples)}
    assert results["idle_reached"].ok is ok
