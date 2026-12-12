"""Scripted scenario runner for the Windows demo (`demo_run.ps1`).

Why this tool exists: when testing the agent over Remote Desktop, typing `nslookup`, starting
`%TEMP%\\game.exe`, and watching a stopwatch by hand in a second window is error-prone. While
`demo_run.ps1` runs in window 1, this tool runs in window 2, reads `status.json` every few seconds
using the agent's own validated reader, drives the scenario checks (`dns`, `quota`, `idle`, `clock`),
streams each progress row to the console and `<data dir>\\auto_report.txt`, and finishes with a
`NAME | PASS/FAIL | detail` summary table.

Example (PowerShell):
    .venv\\Scripts\\python.exe apps\\agent\\devkit\\demo_auto.py --scenario dns
    .venv\\Scripts\\python.exe apps\\agent\\devkit\\demo_auto.py --scenario quota --interval 10 --quota-minutes 3

Owner: SV-Client · Task: T-031
"""

from __future__ import annotations

import argparse
import ctypes
import os
import subprocess
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from itertools import pairwise
from pathlib import Path
from typing import Any

from dnslib import QTYPE, RCODE, DNSRecord
from ogk_agent.service.status import StatusUnavailable, read_status

BLOCKED_ROOT = "blocked-1.example"
BLOCKED_SUB = "sub.blocked-1.example"
GOOGLE_HOST = "www.google.com"
GOOGLE_SAFESEARCH_CNAME = "forcesafesearch.google.com"
DOH_CANARY = "use-application-dns.net"
ALLOWED_HOST = "example.com"


@dataclass(frozen=True)
class Row:
    """One operational snapshot extracted from a validated `status.json` dictionary.

    Keeping only the fields printed in the periodic row makes the pure formatting and judgment
    functions easy to test with hand-made samples.

    Owner: SV-Client · Task: T-031
    """

    phase: str
    used_sec: int
    remaining_sec: int
    gate_open: bool
    flags: tuple[str, ...]


@dataclass(frozen=True)
class Sample:
    """A status `Row` paired with the monotonic seconds elapsed since the scenario started."""

    elapsed: float
    row: Row


@dataclass(frozen=True)
class CheckResult:
    """Outcome of one automated verification check (`ok=True` means PASS)."""

    name: str
    ok: bool
    detail: str


@dataclass(frozen=True)
class DnsAnswer:
    """Normalized UDP DNS reply containing the RCODE name, IPv4 addresses, and CNAME targets."""

    rcode: str
    a: tuple[str, ...] = ()
    cname: tuple[str, ...] = ()


DnsQueryFn = Callable[[str, str], DnsAnswer]
AppRunnerFn = Callable[[list[str], float], tuple[bool, float]]


def default_demo_data_dir(environ: Mapping[str, str] = os.environ) -> Path:
    """Return `%LOCALAPPDATA%\\OGK-demo\\OGK`, matching `demo_run.ps1` line 67-68."""
    local_app_data = environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    return Path(local_app_data) / "OGK-demo" / "OGK"


def parse_row(status: Mapping[str, Any]) -> Row:
    """Convert a validated status dictionary from `read_status` into a typed `Row`."""
    raw_flags = status.get("flags")
    flags = tuple(str(f) for f in raw_flags) if isinstance(raw_flags, Sequence) else ()
    return Row(
        phase=str(status["phase"]),
        used_sec=int(status["used_sec"]),
        remaining_sec=int(status["remaining_sec"]),
        gate_open=bool(status["gate_open"]),
        flags=flags,
    )


def format_row(row: Row, elapsed: float, *, now_hms: str | None = None) -> str:
    """Format one periodic status line with local HH:MM:SS, elapsed seconds, phase, counters, gate, and flags."""
    hms = now_hms if now_hms is not None else time.strftime("%H:%M:%S", time.localtime())
    gate_text = "yes" if row.gate_open else "no"
    flags_text = ",".join(row.flags) if row.flags else "none"
    return (
        f"{hms} | +{round(elapsed):>4}s | phase={row.phase:<15} | "
        f"used={row.used_sec}s | rem={row.remaining_sec}s | gate={gate_text} | flags={flags_text}"
    )


def first_seen(samples: Sequence[Sample]) -> dict[str, float]:
    """Return the first time each phase was seen, in seconds counted from the moment usage began.

    The meter only counts while the child's session is active, so the clock starts at the first
    sample with `used_sec > 0`, moved back by the seconds already used then. Without that step a
    tester who starts this tool 30 s after the demo would see GRACE "30 s too early".
    """
    anchor: float | None = None
    seen: dict[str, float] = {}
    for sample in samples:
        if anchor is None and sample.row.used_sec > 0 and sample.row.phase != "IDLE":
            anchor = sample.elapsed - sample.row.used_sec
        if anchor is None:
            continue
        rel = max(0.0, sample.elapsed - anchor)
        if sample.row.phase not in seen:
            seen[sample.row.phase] = rel
    return seen


def started_too_late(samples: Sequence[Sample]) -> bool:
    """True when the quota had already run out at the first measurement, so nothing can be timed."""
    first = next((sample.row for sample in samples if sample.row.used_sec > 0), None)
    return first is not None and first.phase in ("GRACE", "LOCKED")


def longest_gap(samples: Sequence[Sample]) -> float:
    """Longest time without a measurement. A big one means this tool was paused, not the agent."""
    return max((later.elapsed - earlier.elapsed for earlier, later in pairwise(samples)), default=0.0)


def judge_timeline(
    seen: Mapping[str, float],
    quota_sec: int,
    grace_sec: int = 60,
    tolerance: int = 8,
) -> list[CheckResult]:
    """Check whether GRACE appeared at `quota_sec` and LOCKED at `quota_sec + grace_sec` (±`tolerance` s)."""
    results: list[CheckResult] = []
    targets = [
        ("quota_grace_time", "GRACE", float(quota_sec)),
        ("quota_locked_time", "LOCKED", float(quota_sec + grace_sec)),
    ]
    for check_name, phase, expected in targets:
        observed = seen.get(phase)
        if observed is None:
            results.append(
                CheckResult(check_name, False, f"phase {phase} never seen (expected {expected:.0f}s ±{tolerance}s)")
            )
            continue
        ok = abs(observed - expected) <= tolerance
        detail = f"observed={observed:.1f}s expected={expected:.0f}s ±{tolerance}s"
        results.append(CheckResult(check_name, ok, detail))
    return results


def judge_idle(
    samples: Sequence[Sample],
    expected_idle_sec: int = 300,
    tolerance: int = 30,
    max_idle_growth: int = 2,
) -> list[CheckResult]:
    """Check that phase IDLE is reached around 5 minutes (±30s) and `used_sec` stays frozen while IDLE."""
    if not samples:
        return [
            CheckResult("idle_reached", False, "no status samples collected"),
            CheckResult("idle_counter_frozen", False, "no IDLE samples collected"),
        ]
    start_elapsed = samples[0].elapsed
    idle_samples = [s for s in samples if s.row.phase == "IDLE"]
    if not idle_samples:
        return [
            CheckResult(
                "idle_reached",
                False,
                f"phase IDLE never reached (expected ~{expected_idle_sec}s ±{tolerance}s)",
            ),
            CheckResult("idle_counter_frozen", False, "cannot verify counter freeze without IDLE phase"),
        ]
    first_idle_at = idle_samples[0].elapsed - start_elapsed
    reached_ok = abs(first_idle_at - expected_idle_sec) <= tolerance
    reached_detail = f"first IDLE at {first_idle_at:.1f}s (expected {expected_idle_sec}s ±{tolerance}s)"

    base_used = idle_samples[0].row.used_sec
    peak_used = max(s.row.used_sec for s in idle_samples)
    growth = peak_used - base_used
    frozen_ok = growth <= max_idle_growth
    frozen_detail = f"used_sec during IDLE: start={base_used}s max={peak_used}s (+{growth}s, limit +{max_idle_growth}s)"
    return [
        CheckResult("idle_reached", reached_ok, reached_detail),
        CheckResult("idle_counter_frozen", frozen_ok, frozen_detail),
    ]


def judge_clock(before: Row, after: Row) -> list[CheckResult]:
    """Check that moving the wall clock backward raises `clock_tamper` and never rewinds usage time."""
    has_flag = "clock_tamper" in after.flags
    used_ok = after.used_sec >= before.used_sec
    rem_ok = after.remaining_sec <= before.remaining_sec
    flags_text = ",".join(after.flags) if after.flags else "none"
    return [
        CheckResult("clock_tamper_flag", has_flag, f"flags={flags_text} (expected clock_tamper)"),
        CheckResult(
            "clock_used_non_decreasing",
            used_ok,
            f"before={before.used_sec}s after={after.used_sec}s",
        ),
        CheckResult(
            "clock_remaining_non_increasing",
            rem_ok,
            f"before={before.remaining_sec}s after={after.remaining_sec}s",
        ),
    ]


def render_table(results: Sequence[CheckResult]) -> str:
    """Format the final `NAME | PASS/FAIL | detail` summary table."""
    name_width = max([len("NAME"), *(len(r.name) for r in results)])
    header = f"{'NAME':<{name_width}} | PASS/FAIL | detail"
    sep = f"{'-' * name_width}-+-----------+-------"
    lines = [header, sep]
    for r in results:
        verdict = "PASS" if r.ok else "FAIL"
        lines.append(f"{r.name:<{name_width}} | {verdict:<9} | {r.detail}")
    return "\n".join(lines)


def query_udp_dns(
    name: str,
    qtype: str = "A",
    *,
    host: str = "127.0.0.1",
    port: int = 53,
    timeout: float = 3.0,
) -> DnsAnswer:
    """Send one UDP DNS query with `dnslib` to `host:port` and parse A and CNAME records."""
    raw = DNSRecord.question(name, qtype).send(host, port, timeout=timeout)
    parsed = DNSRecord.parse(raw)
    rcode_name = str(RCODE[parsed.header.rcode])
    a_list: list[str] = []
    cname_list: list[str] = []
    for rr in parsed.rr:
        rtype_name = QTYPE[rr.rtype]
        text = str(rr.rdata).rstrip(".")
        if rtype_name == "A":
            a_list.append(text)
        elif rtype_name == "CNAME":
            cname_list.append(text)
    return DnsAnswer(rcode=rcode_name, a=tuple(a_list), cname=tuple(cname_list))


def _safe_query(query_fn: DnsQueryFn, name: str, qtype: str = "A") -> tuple[DnsAnswer | None, str | None]:
    """Call `query_fn` and capture network or parse errors as a readable string."""
    try:
        return query_fn(name, qtype), None
    except Exception as exc:
        return None, f"{type(exc).__name__}: {exc}"


def evaluate_dns_checks(query_fn: DnsQueryFn) -> list[CheckResult]:
    """Run the 5 required DNS checks for the `dns` and `quota` scenarios."""
    results: list[CheckResult] = []
    for check_name, domain in [("dns_blocked_root", BLOCKED_ROOT), ("dns_blocked_sub", BLOCKED_SUB)]:
        ans, err = _safe_query(query_fn, domain, "A")
        ok = ans is not None and ans.rcode == "NOERROR" and "0.0.0.0" in ans.a  # noqa: S104
        detail = err if err else f"rcode={ans.rcode} A={list(ans.a)} (expected 0.0.0.0)" if ans else ""
        results.append(CheckResult(check_name, ok, detail))

    ans_g, err_g = _safe_query(query_fn, GOOGLE_HOST, "A")
    cnames_lower = {c.lower() for c in ans_g.cname} if ans_g else set()
    ok_g = ans_g is not None and GOOGLE_SAFESEARCH_CNAME in cnames_lower
    detail_g = err_g if err_g else f"CNAME={list(ans_g.cname)} (expected {GOOGLE_SAFESEARCH_CNAME})" if ans_g else ""
    results.append(CheckResult("dns_safesearch_google", ok_g, detail_g))

    ans_doh, err_doh = _safe_query(query_fn, DOH_CANARY, "A")
    ok_doh = ans_doh is not None and ans_doh.rcode == "NXDOMAIN"
    detail_doh = err_doh if err_doh else f"rcode={ans_doh.rcode} (expected NXDOMAIN)" if ans_doh else ""
    results.append(CheckResult("dns_doh_canary_nxdomain", ok_doh, detail_doh))

    ans_ok, err_ok = _safe_query(query_fn, ALLOWED_HOST, "A")
    non_zero = [ip for ip in (ans_ok.a if ans_ok else ()) if ip != "0.0.0.0"]  # noqa: S104
    ok_allow = ans_ok is not None and ans_ok.rcode == "NOERROR" and len(non_zero) > 0
    detail_allow = err_ok if err_ok else f"rcode={ans_ok.rcode} A={list(ans_ok.a)}" if ans_ok else ""
    results.append(CheckResult("dns_allowed_example_com", ok_allow, detail_allow))
    return results


def _default_app_runner(cmd: list[str], timeout_sec: float) -> tuple[bool, float]:
    """Start `cmd`, wait up to `timeout_sec`, kill it if still alive, and return `(exited, elapsed_sec)`."""
    start = time.monotonic()
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)  # noqa: S603
    try:
        proc.wait(timeout=timeout_sec)
        return True, time.monotonic() - start
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=2.0)
        return False, time.monotonic() - start


def check_renamed_app(
    *,
    exe_path: Path | None = None,
    runner: AppRunnerFn = _default_app_runner,
    max_kill_sec: float = 3.0,
    wait_timeout_sec: float = 5.0,
) -> CheckResult:
    """Start `%TEMP%\\game.exe -n 40 127.0.0.1` and verify AppGuard terminates it within 3 seconds."""
    target = exe_path if exe_path is not None else Path(os.environ.get("TEMP", "C:/Temp")) / "game.exe"
    cmd = [str(target), "-n", "40", "127.0.0.1"]
    try:
        exited, elapsed = runner(cmd, wait_timeout_sec)
    except OSError as exc:
        return CheckResult("app_renamed_game_exe", False, f"could not start {target}: {exc}")
    if not exited:
        return CheckResult(
            "app_renamed_game_exe",
            False,
            f"still alive after {wait_timeout_sec:.1f}s (killed by runner)",
        )
    ok = elapsed <= max_kill_sec
    return CheckResult(
        "app_renamed_game_exe",
        ok,
        f"terminated in {elapsed:.2f}s (limit {max_kill_sec:.1f}s)",
    )


def _is_windows_admin() -> bool:
    """Return True when the current process holds Administrator privileges on Windows."""
    windll = getattr(ctypes, "windll", None)
    if windll is None:
        return False
    try:
        return bool(windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _set_system_clock_powershell(target: datetime) -> None:
    """Set the Windows system clock via `powershell.exe -NoProfile -Command` using an argument list."""
    iso_text = target.astimezone().strftime("%Y-%m-%dT%H:%M:%S")
    subprocess.run(  # noqa: S603
        [  # noqa: S607
            "powershell.exe",
            "-NoProfile",
            "-Command",
            f"Set-Date -Date ([datetime]::Parse('{iso_text}'))",
        ],
        check=True,
        capture_output=True,
        text=True,
    )


def run_clock_scenario(
    *,
    read_row: Callable[[], Row],
    is_admin: Callable[[], bool] = _is_windows_admin,
    get_wall_clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    set_wall_clock: Callable[[datetime], None] = _set_system_clock_powershell,
    monotonic: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    log: Callable[[str], None] = print,
) -> list[CheckResult]:
    """Move the system clock back 3 hours, wait 10s, verify tamper detection, and always restore the clock."""
    if not is_admin():
        msg = "clock scenario requires an elevated (Administrator) PowerShell window; stopping without changing clock"
        log(msg)
        return [CheckResult("clock_admin_required", False, msg)]

    before = read_row()
    original_wall = get_wall_clock()
    mono_start = monotonic()
    try:
        set_wall_clock(original_wall - timedelta(hours=3))
        sleep(10.0)
        after = read_row()
    finally:
        elapsed_sec = max(0.0, monotonic() - mono_start)
        set_wall_clock(original_wall + timedelta(seconds=elapsed_sec))
    return judge_clock(before, after)


class _Reporter:
    """Prints lines to stdout and appends the same UTF-8 lines to `<data_dir>\\auto_report.txt`."""

    def __init__(self, report_path: Path) -> None:
        self._path = report_path
        self._path.parent.mkdir(parents=True, exist_ok=True)

    def emit(self, text: str) -> None:
        print(text, flush=True)
        with self._path.open("a", encoding="utf-8") as handle:
            handle.write(text + "\n")


def _sample_once(
    status_path: Path,
    start_mono: float,
    reporter: _Reporter,
    *,
    monotonic: Callable[[], float] = time.monotonic,
) -> Sample | None:
    """Read `status.json` with `read_status`, log one formatted row, and return the `Sample`."""
    elapsed = max(0.0, monotonic() - start_mono)
    try:
        status = read_status(status_path)
    except StatusUnavailable as exc:
        reporter.emit(f"status.json unavailable at +{round(elapsed)}s: {exc}")
        return None
    row = parse_row(status)
    reporter.emit(format_row(row, elapsed))
    return Sample(elapsed=elapsed, row=row)


def _run_quota_loop(
    status_path: Path,
    reporter: _Reporter,
    *,
    interval: float,
    quota_sec: int,
    monotonic: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> list[CheckResult]:
    """Poll `status.json` every `interval` seconds until LOCKED or `quota + 60 + 90` seconds."""
    deadline = float(quota_sec + 60 + 90)
    start_mono = monotonic()
    samples: list[Sample] = []
    while True:
        sample = _sample_once(status_path, start_mono, reporter, monotonic=monotonic)
        if sample is not None:
            samples.append(sample)
            if sample.row.phase == "LOCKED":
                break
        if monotonic() - start_mono >= deadline:
            break
        sleep(interval)

    results = _judge_quota_samples(samples, quota_sec, interval, reporter)
    for res in results:
        reporter.emit(f"{res.name}: {res.detail}")
    reporter.emit("NOTE: When phase reaches LOCKED, the screen locks in the RDP session and must be unlocked by hand.")
    return results


def _judge_quota_samples(
    samples: Sequence[Sample], quota_sec: int, interval: float, reporter: _Reporter
) -> list[CheckResult]:
    """Judge the lock timeline and say so when the measurement itself cannot be trusted."""
    gap = longest_gap(samples)
    if gap > 2 * interval:
        reporter.emit(
            f"NOTE: no measurement for {gap:.0f}s, so this window was paused (a click selects text in a "
            "Windows console; press Esc). A late time below may come from this tool, not from the agent."
        )
    if started_too_late(samples):
        detail = "the quota had already run out: restart the demo, then start this scenario right away"
        return [CheckResult(name, False, detail) for name in ("quota_grace_time", "quota_locked_time")]
    return judge_timeline(first_seen(samples), quota_sec=quota_sec, grace_sec=60, tolerance=8)


def _run_idle_loop(
    status_path: Path,
    reporter: _Reporter,
    *,
    interval: float,
    monotonic: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> list[CheckResult]:
    """Poll `status.json` for up to 7 minutes without user input and check the IDLE transition."""
    reporter.emit("IDLE scenario started: do not touch the mouse or keyboard for up to 7 minutes.")
    deadline = 7 * 60.0
    start_mono = monotonic()
    samples: list[Sample] = []
    idle_count = 0
    while True:
        sample = _sample_once(status_path, start_mono, reporter, monotonic=monotonic)
        if sample is not None:
            samples.append(sample)
            if sample.row.phase == "IDLE":
                idle_count += 1
                if idle_count >= 3:
                    break
        if monotonic() - start_mono >= deadline:
            break
        sleep(interval)
    return judge_idle(samples, expected_idle_sec=300, tolerance=30, max_idle_growth=2)


def _parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser for `demo_auto.py`."""
    p = argparse.ArgumentParser(description="Automated scenario runner for the OGK Windows demo.")
    p.add_argument(
        "--scenario",
        choices=("quota", "idle", "clock", "dns"),
        required=True,
        help="which scenario to execute against the running demo",
    )
    p.add_argument("--interval", type=float, default=10.0, help="seconds between status rows (default 10)")
    p.add_argument("--quota-minutes", type=int, default=3, help="expected daily quota in minutes (default 3)")
    p.add_argument("--dns-port", type=int, default=53, help="UDP port of local DnsGuard (default 53)")
    p.add_argument("--data-dir", type=Path, default=None, help="override %LOCALAPPDATA%\\OGK-demo\\OGK")
    return p


def _dispatch_scenario(
    args: argparse.Namespace,
    status_path: Path,
    reporter: _Reporter,
    start_mono: float,
    *,
    monotonic: Callable[[], float],
    sleep: Callable[[float], None],
) -> list[CheckResult]:
    """Run the scenario-specific status loop (`quota`, `idle`, or `clock`) and return its checks."""
    if args.scenario == "quota":
        return _run_quota_loop(
            status_path,
            reporter,
            interval=args.interval,
            quota_sec=args.quota_minutes * 60,
            monotonic=monotonic,
            sleep=sleep,
        )
    if args.scenario == "idle":
        return _run_idle_loop(status_path, reporter, interval=args.interval, monotonic=monotonic, sleep=sleep)
    if args.scenario == "clock":

        def _read_logged_row() -> Row:
            sample = _sample_once(status_path, start_mono, reporter, monotonic=monotonic)
            if sample is None:
                raise StatusUnavailable("status.json unavailable during clock scenario")
            return sample.row

        return run_clock_scenario(read_row=_read_logged_row, sleep=sleep, log=reporter.emit)
    return []


def main(
    argv: list[str] | None = None,
    *,
    dns_query_fn: DnsQueryFn | None = None,
    app_runner: AppRunnerFn = _default_app_runner,
    monotonic: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> int:
    """Run the chosen demo scenario, log periodic status rows and the final table, and return 0 on all PASS."""
    args = _parser().parse_args(argv)
    data_dir: Path = args.data_dir if args.data_dir is not None else default_demo_data_dir()
    status_path = data_dir / "status.json"
    reporter = _Reporter(data_dir / "auto_report.txt")
    start_mono = monotonic()
    query_fn = dns_query_fn or (lambda name, qtype: query_udp_dns(name, qtype, host="127.0.0.1", port=args.dns_port))
    results: list[CheckResult] = []
    if args.scenario in ("dns", "quota"):
        _sample_once(status_path, start_mono, reporter, monotonic=monotonic)
        results.extend(evaluate_dns_checks(query_fn))
        results.append(check_renamed_app(runner=app_runner))
    results.extend(_dispatch_scenario(args, status_path, reporter, start_mono, monotonic=monotonic, sleep=sleep))
    reporter.emit("")
    reporter.emit(render_table(results))
    return 0 if results and all(r.ok for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
