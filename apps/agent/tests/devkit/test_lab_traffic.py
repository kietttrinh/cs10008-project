"""Static checks for `apps/agent/devkit/lab_traffic.ps1` (Wireshark labs, T-056).

The script runs only on Windows, but it is plain text, so these tests read it as text on
any machine. They protect three promises: the script only talks to a fixed allowlist of
hosts (so it cannot be used to probe third parties), it never builds shell strings from
input, and the DoH addresses it accepts are exactly the ones listed in
`data/doh_endpoints.csv`.

Owner: SV-Client · Task: T-056
"""

from __future__ import annotations

import csv
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[4]
SCRIPT = ROOT / "apps" / "agent" / "devkit" / "lab_traffic.ps1"
DOH_CSV = ROOT / "data" / "doh_endpoints.csv"

DOH_HOST = "cloudflare-dns.com"
EXPECTED_LABS = {"L1", "L2", "L3", "L8", "L9a", "L9b-blocked", "L9b-control"}

# Names that are not network targets: the curl program file name.
PROGRAM_NAMES = {"curl.exe"}
# Reserved or fixed names the script may mention besides the DoH data.
# 0.0.0.0 appears only inside the printed route-lookup hint `0.0.0.0/0` (the default route prefix).
FIXED_ALLOWED = {"example.com", "www.google.com", "127.0.0.1", "localhost", "0.0.0.0"}

_IPV4 = re.compile(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.]*\w)")
_IPV6 = re.compile(
    r"(?<![\w:$])(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}(?![\w:])"
    r"|(?<![\w:$])(?:[0-9a-fA-F]{1,4}:){1,7}:(?:[0-9a-fA-F]{1,4})?(?![\w:])"
)
# A dotted name that does not start right after `$`, a word character, a dot or a dash:
# this skips PowerShell member access such as `$items.Count`.
_DOTTED_NAME = re.compile(r"(?<![\w$.\-])[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9\-]*[A-Za-z0-9])+")


def _strip_comments(text: str) -> str:
    """Remove `<# ... #>` blocks and `# ...` line comments, leaving quoted text alone."""
    text = re.sub(r"<#.*?#>", "", text, flags=re.DOTALL)
    out: list[str] = []
    for line in text.splitlines():
        quote = ""
        cut = len(line)
        for i, ch in enumerate(line):
            if quote:
                if ch == quote:
                    quote = ""
            elif ch in "'\"":
                quote = ch
            elif ch == "#":
                cut = i
                break
        out.append(line[:cut])
    return "\n".join(out)


def _code() -> str:
    return _strip_comments(SCRIPT.read_text(encoding="utf-8"))


def _targets(code: str) -> set[str]:
    """Every host name and IP literal found in code (comments already removed)."""
    found = {m.group(0) for m in _IPV4.finditer(code)}
    found |= {m.group(0).lower() for m in _IPV6.finditer(code)}
    names = {m.group(0).lower() for m in _DOTTED_NAME.finditer(code)}
    return found | (names - PROGRAM_NAMES)


def _doh_rows() -> list[tuple[str, str]]:
    lines = [ln for ln in DOH_CSV.read_text(encoding="utf-8").splitlines() if not ln.startswith("#")]
    return [(r["host"], r["ip"].lower()) for r in csv.DictReader(lines)]


def _allowed_targets() -> set[str]:
    allowed = set(FIXED_ALLOWED)
    for host, ip in _doh_rows():
        if host == DOH_HOST:
            allowed |= {host, ip}
    return allowed


def _is_allowed(target: str) -> bool:
    if target in _allowed_targets():
        return True
    return target.endswith((".example", ".test"))


def test_t056_script_targets_are_allowlisted() -> None:
    targets = _targets(_code())
    assert {"127.0.0.1", "www.google.com", DOH_HOST} <= targets  # the extractor really sees the code
    unknown = sorted(t for t in targets if not _is_allowed(t))
    assert unknown == [], f"hosts outside the allowlist: {unknown}"


def test_t056_extractor_flags_unknown_hosts() -> None:
    # Guards the guard: a stray host or IP must be reported, a commented-out one must not.
    sample = "Resolve-DnsName -Name 'evil.org' -Server 8.8.8.8\n# harmless.org\n$x = 'a.test'  # note.org\n"
    targets = _targets(_strip_comments(sample))
    assert {"evil.org", "8.8.8.8", "a.test"} <= targets
    assert "harmless.org" not in targets
    assert "note.org" not in targets
    assert not _is_allowed("evil.org")
    assert not _is_allowed("8.8.8.8")
    assert _is_allowed("anything.example")
    assert _is_allowed("anything.test")


def test_t056_script_never_uses_shell_strings() -> None:
    code = _code().lower()
    assert "invoke-expression" not in code
    assert not re.search(r"\biex\b", code)
    assert not re.search(r"\bcmd(\.exe)?\s+/[ck]\b", code)
    # Plain `curl` is an alias for Invoke-WebRequest in Windows PowerShell 5.1: only curl.exe is allowed.
    assert not re.search(r"(?<![\w$\-.])curl(?![\w.\-])", code)


def test_t056_doh_ips_in_script_match_csv() -> None:
    code = _code()
    block = re.search(r"\$DohAllowedIps\s*=\s*@\((.*?)\)", code, flags=re.DOTALL)
    assert block is not None, "the script must define $DohAllowedIps = @( ... )"
    script_ips = set(_IPV4.findall(block.group(1)))
    csv_ips = {ip for host, ip in _doh_rows() if host == DOH_HOST and "." in ip}
    assert script_ips, "the DoH allowlist is empty"
    assert script_ips <= csv_ips, f"not in data/doh_endpoints.csv: {sorted(script_ips - csv_ips)}"


def test_t056_script_has_every_lab() -> None:
    code = _code()
    match = re.search(r"\[ValidateSet\((.*?)\)\]", code, flags=re.DOTALL)
    assert match is not None, "the -Lab parameter needs a ValidateSet"
    assert set(re.findall(r"'([^']+)'", match.group(1))) == EXPECTED_LABS


def test_t056_every_resolve_call_is_pinned_to_the_proxy() -> None:
    # Every Resolve-DnsName call must name the loopback server, DnsOnly and an explicit type.
    code = _code()
    calls = re.findall(r"Resolve-DnsName[^\r\n]*", code)
    assert calls, "no Resolve-DnsName call found"
    for call in calls:
        assert "-Server $ProxyAddress" in call or "-Server '127.0.0.1'" in call, call
        assert "-DnsOnly" in call, call
        assert "-Type $" in call or "-Type A" in call, call


def test_t056_l9b_curl_ignores_user_config_and_proxy_variables() -> None:
    # `--disable` must be the first curl argument (a user .curlrc is only skipped if it comes first),
    # and `--noproxy *` stops HTTPS_PROXY/ALL_PROXY from changing where the connection goes.
    code = _code()
    block = re.search(r"function Invoke-Lab9b \{.*?\$curlArgs = @\((.*?)\)", code, flags=re.DOTALL)
    assert block is not None, "Invoke-Lab9b must build a $curlArgs array"
    args = block.group(1)
    assert re.match(r"\s*'--disable'", args), "'--disable' must be the first curl argument"
    assert re.search(r"'--noproxy',\s*'\*'", args)


def test_t056_l9b_runs_the_built_in_curl_by_full_path() -> None:
    # A bare `curl.exe` is looked up on PATH, which may find a Git or MSYS2 copy first. The lab
    # must run the curl that ships with Windows, so the run is the same on every machine.
    body = _function_body(_code(), "Invoke-Lab9b")
    assert "Join-Path $env:SystemRoot" in body
    assert "'System32'" in body
    # A 32-bit PowerShell on 64-bit Windows sees SysWOW64 under the name System32.
    assert "Is64BitProcess" in body
    assert "'Sysnative'" in body
    assert not re.search(r"&\s*curl\.exe", body), "call the pinned path, not curl.exe from PATH"


def test_t056_l9b_reads_the_exit_code_of_the_curl_that_really_ran() -> None:
    # $LASTEXITCODE keeps the code of the LAST native program: if curl.exe cannot start, an older
    # 7 would be reported as this run's result. Reset it first and stop if nothing set it.
    body = _function_body(_code(), "Invoke-Lab9b")
    assert body.index("$global:LASTEXITCODE = $null") < body.index("& $curlPath")
    assert "$null -eq $curlExit" in body


def _function_body(code: str, name: str) -> str:
    """Text of one PowerShell function (from its header to the next top-level function or section)."""
    match = re.search(rf"function {re.escape(name)} \{{(.*?)\n\}}\n", code, flags=re.DOTALL)
    assert match is not None, f"function {name} not found"
    return match.group(1)


def test_t056_l3_sends_only_the_a_query() -> None:
    # The lab answer sheet pins ONE query for www.google.com, so the script must not add an AAAA one.
    body = _function_body(_code(), "Invoke-Lab3")
    calls = re.findall(r"Send-DnsQuery[^\r\n]*", body)
    assert len(calls) == 1, calls
    assert "-Type 'A'" in calls[0]
    assert "AAAA" not in body


def test_t056_l8_prints_capture_first_then_removal_then_waits_before_the_echo() -> None:
    body = _function_body(_code(), "Invoke-Lab8")
    order = [
        body.index("start the capture"),
        body.index("Remove-NetNeighbor"),
        body.index("Read-Host 'Press Enter when the entry is removed'"),
        body.index("Test-Connection"),
    ]
    assert order == sorted(order), order
    # The owner must be told where to find the interface index when -InterfaceIndex is not given.
    # Windows picks the default route by route metric PLUS interface metric, so the hint sorts by both.
    hint = (
        "Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Sort-Object { $_.RouteMetric + "
        "(Get-NetIPInterface -InterfaceIndex $_.InterfaceIndex -AddressFamily IPv4).InterfaceMetric } "
        "| Select-Object -First 1"
    )
    assert hint in body
    assert "Sort-Object RouteMetric |" not in body


def test_t056_l8_has_an_optional_interface_index_and_never_removes_entries_itself() -> None:
    code = _code()
    assert re.search(r"\[int\]\$InterfaceIndex", code), "L8 needs an optional [int]$InterfaceIndex parameter"
    assert "-InterfaceIndex" in _function_body(code, "Invoke-Lab8")
    for line in code.splitlines():
        if "Remove-NetNeighbor" in line or "arp -d" in line:
            assert "Write-Output" in line, f"the script must only print removal commands: {line.strip()}"


def test_t056_header_says_start_the_capture_before_removing_the_neighbour_entry() -> None:
    header = SCRIPT.read_text(encoding="utf-8").split("[CmdletBinding()]")[0]
    assert "then start the capture" not in header
    body = _function_body(SCRIPT.read_text(encoding="utf-8"), "Invoke-Lab8")
    assert "once, then start the capture" not in body


def test_t056_l9b_tells_the_owner_to_write_down_the_curl_exit_code() -> None:
    body = _function_body(_code(), "Invoke-Lab9b")
    sentence = (
        "Write this exit code down: in the blocked run 7 means the firewall refused the connection; "
        "any other non-zero code (28 included) proves nothing about the firewall. The control run must print 0."
    )
    assert sentence in body
    assert body.index("exit code {0}") < body.index(sentence)


def _gateway_pattern() -> re.Pattern[str]:
    match = re.search(r"\$GatewayIpv4Pattern = '([^']+)'", SCRIPT.read_text(encoding="utf-8"))
    assert match is not None, "the script must define $GatewayIpv4Pattern"
    return re.compile(match.group(1), flags=re.ASCII)


@pytest.mark.parametrize(
    "text", ["192.168.1.1", "10.0.2.2", "172.16.0.1", "1.2.3.4", "126.0.0.1", "128.0.0.1", "223.255.255.254"]
)
def test_t056_gateway_pattern_accepts_a_dotted_unicast_ipv4_address(text: str) -> None:
    assert _gateway_pattern().fullmatch(text)


@pytest.mark.parametrize(
    "text",
    [
        "1",
        "10.1",
        "0.0.0.0",
        "0.1.2.3",
        "127.0.0.1",
        "127.10.0.1",
        "224.0.0.1",
        "255.255.255.255",
        "256.1.1.1",
        "01.2.3.4",
        "1.2.3.4 ",
        "١.2.3.4",
    ],
)
def test_t056_gateway_pattern_rejects_shorthand_and_non_unicast_forms(text: str) -> None:
    # [ipaddress]::TryParse alone accepts "1" as 0.0.0.1, so the script must check the form first.
    assert not _gateway_pattern().fullmatch(text)


def test_t056_gateway_check_uses_the_pattern_before_parsing() -> None:
    body = _function_body(_code(), "Test-GatewayAddress")
    assert body.index("-notmatch $GatewayIpv4Pattern") < body.index("TryParse")


def test_t056_l8_gateway_must_be_a_default_route_next_hop() -> None:
    # A well-formed address is not enough: the echo must go to this PC's own gateway, never to an
    # arbitrary host, and only a gateway on the local link makes Windows send the ARP request.
    body = _function_body(_code(), "Test-DefaultGateway")
    assert "Get-NetRoute" in body
    assert "-DestinationPrefix '0.0.0.0/0'" in body
    assert ".NextHop" in body
    l8_checks = re.search(r"if \(\$Lab -eq 'L8'\) \{(.*?)\n\}", _code(), flags=re.DOTALL)
    assert l8_checks is not None, "the script must check the L8 parameters"
    assert "Test-DefaultGateway -Address $GatewayIp" in l8_checks.group(1)
