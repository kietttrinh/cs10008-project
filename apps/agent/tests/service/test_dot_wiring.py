"""Owner: SV-Client · Task: T-064 — DNS-over-TLS wiring in the service (startup, live updates, stop, health).

The DoT transport and policy classes have their own tests. Here we only check how the SERVICE puts them together:
- which upstream `build_production_agent` builds for each `config.toml`;
- that invalid DoT settings never fall back to clear text (the fail-closed rule);
- that the resolver list updated by the adapter pass reaches the policy;
- that `DnsGuard.stop()` closes the upstream and `DnsGuard.health()` reports the DoT state.

The production wiring is tested through `build_production_agent` with platform "win32" and the fake DNS
configurator, exactly like `test_dns_production.py`. No socket to the outside is opened: `UdpUpstream` is replaced
by a spy that records instead of sending, which also lets a test prove that ZERO clear-text calls were made.
Only reserved names (*.test) and documentation addresses (192.0.2.0/24) are used. This file must not contain the
TLS-skipping tokens that the project's forbidden-code guard looks for.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any, ClassVar

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dnslib import RCODE, DNSRecord
from ogk_agent.modules.base import HealthReport
from ogk_agent.modules.dns_config import DnsConfigModule
from ogk_agent.modules.dns_guard.dot_policy import DotPolicyUpstream, FailClosedUpstream
from ogk_agent.modules.dns_guard.module import DnsGuard
from ogk_agent.modules.dns_guard.pipeline import Ctx, DnsServer, UdpUpstream
from ogk_agent.modules.policy_engine import PolicyEngine
from ogk_agent.platform.fake.dns_config import FakeDnsConfigurator
from ogk_agent.platform.fake.session import FakeSessionInfo
from ogk_agent.service import agent as agent_module
from ogk_agent.service.config import AgentConfig
from ogk_agent.service.event_bus import EventBus
from ogk_agent.store.pinned_keys import dump_public_key
from structlog.testing import capture_logs

from apps.agent.tests.service.test_dns_guard_module import HOST, make_ctx

SERVER = "192.0.2.53"
OTHER_SERVER = "198.51.100.53"
PIN_HEX = "ab" * 32


# ---------------------------------------------------------------- fakes and helpers


class SpyUdp:
    """Stands in for `UdpUpstream`: records how it was built and used, never touches the network."""

    instances: ClassVar[list[SpyUdp]] = []

    def __init__(self, servers: list[tuple[str, int]], *, recheck_servers: bool = False) -> None:
        self.servers = servers
        self.recheck_servers = recheck_servers
        self.calls = 0
        SpyUdp.instances.append(self)

    async def __call__(self, ctx: Ctx) -> DNSRecord:
        self.calls += 1
        return ctx.req.reply()

    async def query_server(self, host: str, port: int, ctx: Ctx, still_listed: Any = None) -> DNSRecord | None:
        self.calls += 1
        return ctx.req.reply()


class SpyDot:
    """Stands in for `DotUpstream`: records the keyword arguments it was built with."""

    instances: ClassVar[list[SpyDot]] = []

    def __init__(self, **kwargs: Any) -> None:
        self.kwargs = kwargs
        self.closed = 0
        SpyDot.instances.append(self)

    @property
    def has_pins(self) -> bool:
        return bool(self.kwargs.get("pins"))

    async def query_server(self, host: str, port: int, query: DNSRecord) -> DNSRecord:
        return query.reply()

    async def forget_server(self, host: str, port: int) -> None:
        return None

    async def aclose(self) -> None:
        self.closed += 1

    def abort_all(self) -> None:
        return None


@pytest.fixture(autouse=True)
def service_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Same set-up as the production DNS tests, plus spies for both transports."""
    SpyUdp.instances = []
    SpyDot.instances = []
    monkeypatch.setattr(agent_module, "service_data_dir", lambda **_: tmp_path)
    monkeypatch.setattr(agent_module, "_production_session_info", lambda _platform: FakeSessionInfo(active=1))
    monkeypatch.setattr(agent_module, "configure_logging", lambda _path: None)
    monkeypatch.setattr(agent_module, "_pause", lambda _seconds: None)  # an unreadable config is retried: no waiting
    monkeypatch.setattr(agent_module, "UdpUpstream", SpyUdp)
    monkeypatch.setattr(agent_module, "DotUpstream", SpyDot)


def build(tmp_path: Path, config_text: str | None, *, upstreams: list[str] | None = None) -> tuple[DnsGuard, Any]:
    """Write `config.toml` (when given), build the production agent and return (guard, dns_config module)."""
    if config_text is not None:
        (tmp_path / "config.toml").write_text(config_text, encoding="utf-8")
    fake = FakeDnsConfigurator(upstreams=[SERVER] if upstreams is None else upstreams)
    agent = agent_module.build_production_agent(platform="win32", dns_configurator=fake)
    # Find the DNS pair by type: the tray and connected modules are built after them.
    guards = [m for m in agent.modules if isinstance(m, DnsGuard)]
    configs = [m for m in agent.modules if isinstance(m, DnsConfigModule)]
    assert len(guards) == 1
    assert len(configs) == 1
    # The first adapter pass does this in the background (T-116); no listener runs here, so do it by hand.
    configs[0].upstream_setter(configs[0].read_upstreams())
    return guards[0], configs[0]


STRICT = f'dot_mode = "strict"\ndot_server = "{SERVER}"\ndot_pin_sha256 = ["{PIN_HEX}"]\n'


# ---------------------------------------------------------------- 1. choosing the upstream


async def test_t064_off_builds_udp_upstream_and_makes_no_tls_attempt(tmp_path: Path) -> None:
    for text in (None, 'dot_mode = "off"\n'):
        guard, _ = build(tmp_path, text)
        upstream = guard._pipeline.terminal
        assert upstream is SpyUdp.instances[-1]
        assert upstream.servers == [(SERVER, 53)]
    assert SpyDot.instances == []  # the DoT class was never even instantiated


async def test_t064_opportunistic_builds_policy_without_pins(tmp_path: Path) -> None:
    guard, _ = build(tmp_path, 'dot_mode = "opportunistic"\n')
    upstream = guard._pipeline.terminal
    assert isinstance(upstream, DotPolicyUpstream)
    assert upstream._mode == "opportunistic"
    assert upstream._strict is None
    assert upstream._servers == [SERVER]
    assert len(SpyDot.instances) == 1
    assert SpyDot.instances[0].kwargs["pins"] == ()
    assert SpyDot.instances[0].kwargs["clock"] is guard.ctx.clock
    assert upstream._clock is guard.ctx.clock
    assert SpyUdp.instances[-1].servers == []  # the clear-text helper gets its address from the policy


async def test_t064_strict_builds_policy_with_pins_and_server(tmp_path: Path) -> None:
    guard, _ = build(tmp_path, STRICT)
    upstream = guard._pipeline.terminal
    assert isinstance(upstream, DotPolicyUpstream)
    assert upstream._mode == "strict"
    assert upstream._strict == SERVER
    assert SpyDot.instances[0].kwargs["pins"] == (bytes.fromhex(PIN_HEX),)


# ---------------------------------------------------------------- 2. invalid settings fail closed

INVALID_DOT_CONFIGS = {
    "missing_pin": f'dot_mode = "strict"\ndot_server = "{SERVER}"\n',
    "malformed_pin": f'dot_mode = "strict"\ndot_server = "{SERVER}"\ndot_pin_sha256 = ["zz"]\n',
    "bad_mode": 'dot_mode = "sometimes"\n',
    "pin_without_strict": f'dot_mode = "opportunistic"\ndot_pin_sha256 = ["{PIN_HEX}"]\n',
    "strict_without_server": f'dot_mode = "strict"\ndot_pin_sha256 = ["{PIN_HEX}"]\n',
    "mistyped_key": 'dot_modee = "strict"\n',
    "unparsable_toml": 'dot_mode = "strict\n',
}


@pytest.mark.parametrize("name", sorted(INVALID_DOT_CONFIGS))
async def test_t064_invalid_dot_config_fails_closed_through_service_startup(tmp_path: Path, name: str) -> None:
    with capture_logs() as logs:
        guard, _ = build(tmp_path, INVALID_DOT_CONFIGS[name])
    upstream = guard._pipeline.terminal
    assert isinstance(upstream, FailClosedUpstream)
    assert SpyDot.instances == []
    # The only clear-text object is the NT6 fallback; an ordinary name never reaches it.
    assert [instance.calls for instance in SpyUdp.instances] == [0]
    reply = await guard._pipeline.run(DNSRecord.question("fails-closed.test"))
    assert reply.header.rcode == RCODE.SERVFAIL
    assert [instance.calls for instance in SpyUdp.instances] == [0]
    invalid = [entry for entry in logs if entry["event"] == "dot_config_invalid"]
    assert len(invalid) == 1
    assert set(invalid[0]) == {"event", "log_level"}  # a fixed code, no other key
    assert invalid[0]["log_level"] == "error"
    # Healthy on purpose: the proxy must be installed so the PC's DNS stops loudly instead of bypassing the filter.
    assert await guard.health() == HealthReport(False, "not_serving", "not_started")  # listener checks come first
    guard._listen = ((HOST, 0),)  # production binds port 53, which a test may not do
    await guard.start()
    try:
        assert await guard.health() == HealthReport(True, "ok", f"dot_config_invalid:{upstream.code}")
    finally:
        await guard.stop()


async def test_t064_config_error_without_a_dot_key_keeps_the_plain_upstream(tmp_path: Path) -> None:
    with capture_logs() as logs:
        guard, _ = build(tmp_path, 'strategy = "no_such_strategy"\n')
    upstream = guard._pipeline.terminal
    assert upstream is SpyUdp.instances[-1]
    assert upstream.servers == [(SERVER, 53)]
    assert not any(entry["event"] == "dot_config_invalid" for entry in logs)
    assert SpyDot.instances == []
    assert await guard._pipeline.run(DNSRecord.question("plain.test")) is not None
    assert upstream.calls == 1


async def test_t064_unreadable_config_fails_closed_because_it_cannot_be_classified(tmp_path: Path) -> None:
    # A folder named config.toml cannot be read. We cannot tell whether it held DoT settings, and guessing "no"
    # could turn a strict setup into clear text, so the guard fails closed.
    (tmp_path / "config.toml").mkdir()
    guard, _ = build(tmp_path, None)
    upstream = guard._pipeline.terminal
    assert isinstance(upstream, FailClosedUpstream)
    assert upstream.code == "config_unreadable"
    assert SpyDot.instances == []


def _fail_config_reads(monkeypatch: pytest.MonkeyPatch, failures: int) -> list[int]:
    """Make the first `failures` opens of config.toml raise PermissionError (an antivirus scan, an installer still
    writing). Returns a one-item list that counts every open of the file."""
    opens = [0]
    real_open = Path.open

    def flaky_open(self: Path, *args: Any, **kwargs: Any) -> Any:
        if self.name == "config.toml":
            opens[0] += 1
            if opens[0] <= failures:
                raise PermissionError
        return real_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", flaky_open)
    return opens


@pytest.mark.parametrize("failures", [1, 2])
async def test_t064_a_transient_read_error_is_retried_and_ends_in_the_normal_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failures: int
) -> None:
    (tmp_path / "config.toml").write_text(PROVISIONED + 'dot_mode = "opportunistic"\n', encoding="utf-8")
    opens = _fail_config_reads(monkeypatch, failures)
    sleeps: list[float] = []
    startup = agent_module._load_startup(tmp_path, sleep=sleeps.append)
    assert startup.dot_error is None  # NOT failed closed: the file was only locked for a moment
    assert (startup.config.child_id, startup.dot_config.dot_mode) == (CHILD, "opportunistic")
    assert opens[0] == failures + 1
    assert sleeps == [0.3] * failures  # a short pause between tries, observed through the injected sleep


async def test_t064_three_failed_reads_fail_closed_after_two_pauses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "config.toml").write_text(PROVISIONED, encoding="utf-8")
    opens = _fail_config_reads(monkeypatch, 3)
    sleeps: list[float] = []
    startup = agent_module._load_startup(tmp_path, sleep=sleeps.append)
    assert startup.dot_error == "config_unreadable"
    assert opens[0] == 3  # three tries, then it gives up
    assert sleeps == [0.3, 0.3]  # no pause after the last try
    assert startup.config == AgentConfig()  # and the policy side gets the defaults, as for any rejected file


async def test_t064_a_missing_config_file_is_not_retried(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    opens = _fail_config_reads(monkeypatch, 0)
    sleeps: list[float] = []
    startup = agent_module._load_startup(tmp_path, sleep=sleeps.append)
    assert startup.dot_error is None
    assert opens[0] == 1 and sleeps == []


async def test_t064_production_build_survives_a_transient_read_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "config.toml").write_text('dot_mode = "opportunistic"\n', encoding="utf-8")
    _fail_config_reads(monkeypatch, 1)
    guard, _ = build(tmp_path, None)
    assert isinstance(guard._pipeline.terminal, DotPolicyUpstream)  # not the fail-closed upstream


async def test_t064_missing_config_file_is_not_an_error(tmp_path: Path) -> None:
    guard, _ = build(tmp_path, None)  # no config.toml at all: today's behaviour, plain upstream
    assert guard._pipeline.terminal is SpyUdp.instances[-1]


# Each case is a config file that load_config REJECTS but that a parent clearly meant as DoT settings.
HIDDEN_DOT_CONFIGS: dict[str, bytes] = {
    "utf16_with_bom": 'dot_mode = "strict"\n'.encode("utf-16"),  # what a PowerShell redirect writes
    "utf16_big_endian_bom": b"\xfe\xff" + 'dot_mode = "strict"\n'.encode("utf-16-be"),
    "utf16_without_bom": 'dot_mode = "strict"\n'.encode("utf-16-le"),
    "upper_case_key": b'DOT_MODE = "strict"\n',
    "dash_key": b'dot-mode = "strict"\n',
    "mixed_case_dash_key": b'Dot-Server = "192.0.2.53"\n',
    "escaped_key": b'"d\\u006ft_mode" = "strict"\n',  # TOML decodes the escape to dot_mode
    "nested_table": b'[dot]\nmode = "strict"\n',
    "nested_key": b'[extra]\nDOT_pin_sha256 = ["zz"]\n',
    "settings_after_64_kib": b"# padding\n" * 8000 + b'dot_mode = "strict"\n',
    "utf8_bom": b'\xef\xbb\xbfDOT_MODE = "strict"\n',
    "unparsable_upper_case": b'DOT_MODE = "strict\n',
    "unparsable_dash": b'dot-mode = "strict\n',
    "unparsable_dotmode": b'DotMode "strict"\n',
    "latin1_bytes_with_a_dot_key": b'name = "caf\xe9"\nDOT_MODE = "strict"\n',
}


@pytest.mark.parametrize("name", sorted(HIDDEN_DOT_CONFIGS))
async def test_t064_hidden_dot_settings_still_fail_closed(tmp_path: Path, name: str) -> None:
    (tmp_path / "config.toml").write_bytes(HIDDEN_DOT_CONFIGS[name])
    guard, _ = build(tmp_path, None)
    assert isinstance(guard._pipeline.terminal, FailClosedUpstream)
    assert SpyDot.instances == []
    reply = await guard._pipeline.run(DNSRecord.question("fails-closed.test"))
    assert reply.header.rcode == RCODE.SERVFAIL
    assert [instance.calls for instance in SpyUdp.instances] == [0]


# Config errors that have nothing to do with DoT keep the plain upstream, as before T-064.
UNRELATED_CONFIG_ERRORS: dict[str, bytes] = {
    "bad_strategy": b'strategy = "no_such_strategy"\n',
    "bad_language": b'language = "xx-unknown"\n',
    "unknown_key": b"something_else = 1\n",
    "unparsable_without_dot": b'strategy = "x\n',
    "value_mentions_dot_text": b'strategy = "bad"\nserver_url = "https://dot_mode.example.test"\n',
    "comment_mentions_dot_text": b'# dot_mode is documented elsewhere\nstrategy = "bad"\n',
    "utf16_without_dot": 'strategy = "bad"\n'.encode("utf-16"),
}


@pytest.mark.parametrize("name", sorted(UNRELATED_CONFIG_ERRORS))
async def test_t064_unrelated_config_error_keeps_the_plain_upstream(tmp_path: Path, name: str) -> None:
    (tmp_path / "config.toml").write_bytes(UNRELATED_CONFIG_ERRORS[name])
    guard, _ = build(tmp_path, None)
    assert guard._pipeline.terminal is SpyUdp.instances[-1]
    assert SpyDot.instances == []


def test_t064_classifier_edge_cases(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    load = agent_module._load_startup
    assert load(tmp_path).dot_error is None  # a missing file is not an error
    path = tmp_path / "config.toml"
    path.write_bytes(b"# x\n" * 400_000)  # over 1 MiB: the end of the file is never looked at
    assert load(tmp_path).dot_error == "config_unreadable"
    path.write_bytes(b'strategy = "bad"\n')
    assert load(tmp_path).dot_error is None

    def refuse(*_args: Any, **_kwargs: Any) -> Any:
        raise PermissionError

    monkeypatch.setattr(Path, "open", refuse)
    assert load(tmp_path).dot_error == "config_unreadable"  # cannot read it, cannot classify it: fail closed


@pytest.mark.parametrize("name", ["valid", "rejected_without_dot", "rejected_with_dot", "unreadable_folder"])
async def test_t064_startup_reads_config_toml_exactly_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    """A file replaced between two reads must not mix versions: the NT6 host, the policy config and the DoT
    decision all come from ONE read."""
    path = tmp_path / "config.toml"
    if name == "unreadable_folder":
        path.mkdir()
    else:
        text = {
            "valid": PROVISIONED + 'dot_mode = "opportunistic"\n',
            "rejected_without_dot": b'strategy = "x\n',
            "rejected_with_dot": b'dot_mode = "x\n',
        }[name]
        path.write_bytes(text if isinstance(text, bytes) else text.encode())
    reads: list[str] = []
    real_open = Path.open

    def counting_open(self: Path, *args: Any, **kwargs: Any) -> Any:
        if self.name == "config.toml":
            reads.append(name)
        return real_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", counting_open)
    build(tmp_path, None)
    # One successful read. A file that cannot be read at all is tried three times (a brief lock must not fail DNS
    # closed), but those tries are never consumers: no second reader looks at the file afterwards.
    assert len(reads) == (3 if name == "unreadable_folder" else 1)


# Hidden settings in files that do not parse: the text itself is the only evidence.
MORE_HIDDEN_DOT_CONFIGS: dict[str, bytes] = {
    "table_header_with_unclosed_array": b'[dot]\nmode = ["strict"\n',
    "quoted_key_then_a_truncated_line": b'"dot_mode" = "strict"\nstrategy = "oops\n',
    "spaced_dotted_key_then_garbage": b'dot . mode = "strict"\nx = [\n',
    "escaped_key_in_an_unparsable_file": b'"d\\u006ft_mode" = "strict"\nbroken = [\n',
    "other_escape_in_a_quoted_key": b'"d\\x6ft_mode" = "strict"\nbroken = [\n',
    "escaped_table_header": b'["d\\u006ft"]\nmode = "strict"\nbroken = [\n',
    "dot_text_anywhere_in_an_unparsable_file": b'# the dotted setting\nstrategy = "x\n',
}


@pytest.mark.parametrize("name", sorted(MORE_HIDDEN_DOT_CONFIGS))
async def test_t064_unparsable_file_with_dot_text_or_an_escaped_key_fails_closed(tmp_path: Path, name: str) -> None:
    (tmp_path / "config.toml").write_bytes(MORE_HIDDEN_DOT_CONFIGS[name])
    guard, _ = build(tmp_path, None)
    assert isinstance(guard._pipeline.terminal, FailClosedUpstream)
    assert [instance.calls for instance in SpyUdp.instances] == [0]


@pytest.mark.parametrize(
    "text",
    [
        b"strategy = [\n",  # malformed, and nothing in it looks like DoT
        b'strategy = "a\\qb"\n',  # malformed escape, but it sits in a VALUE (after the "="), not in a key
        b'# nothing to see\nlanguage = "x\n',
    ],
)
async def test_t064_a_malformed_file_without_dot_text_keeps_the_plain_upstream(tmp_path: Path, text: bytes) -> None:
    (tmp_path / "config.toml").write_bytes(text)
    guard, _ = build(tmp_path, None)
    assert guard._pipeline.terminal is SpyUdp.instances[-1]


async def test_t064_policy_modules_keep_using_runtime_config_defaults(tmp_path: Path) -> None:
    (tmp_path / "config.toml").write_text(INVALID_DOT_CONFIGS["bad_mode"], encoding="utf-8")
    startup = agent_module._load_startup(tmp_path)
    assert startup.config.dot_mode == "off"  # the policy modules still get defaults, as before
    assert startup.dot_error == "config_bad_value"


# ---------------------------------------------------------------- 3. live resolver changes


async def test_t064_set_servers_empty_to_populated_and_a_to_b(tmp_path: Path) -> None:
    guard, module = build(tmp_path, 'dot_mode = "opportunistic"\n', upstreams=[])
    upstream = guard._pipeline.terminal
    assert isinstance(upstream, DotPolicyUpstream)
    assert upstream._servers == []
    module.upstream_setter([SERVER])  # the callback the adapter pass uses
    assert upstream._servers == [SERVER]
    module.upstream_setter([OTHER_SERVER])
    assert upstream._servers == [OTHER_SERVER]
    await asyncio.sleep(0)  # let the background "forget the old address" task finish


async def test_t064_set_upstreams_still_replaces_the_udp_list(tmp_path: Path) -> None:
    guard, module = build(tmp_path, None)
    upstream: Any = guard._pipeline.terminal
    module.upstream_setter([OTHER_SERVER])
    assert upstream.servers == [(OTHER_SERVER, 53)]


async def test_t064_set_upstreams_updates_the_nt6_fallback_of_a_fail_closed_upstream(tmp_path: Path) -> None:
    guard, module = build(tmp_path, INVALID_DOT_CONFIGS["bad_mode"])
    upstream: Any = guard._pipeline.terminal
    assert isinstance(upstream, FailClosedUpstream)
    assert upstream.nt6_fallback is SpyUdp.instances[-1]
    assert upstream.nt6_fallback.servers == [(SERVER, 53)]  # only NT6 names may use it
    module.upstream_setter([OTHER_SERVER])  # must not raise
    assert guard._pipeline.terminal is upstream
    assert upstream.nt6_fallback.servers == [(OTHER_SERVER, 53)]
    assert (await guard._pipeline.run(DNSRecord.question("x.test"))).header.rcode == RCODE.SERVFAIL


async def test_t064_fail_closed_nt6_fallback_rechecks_the_current_list(tmp_path: Path) -> None:
    guard, _ = build(tmp_path, INVALID_DOT_CONFIGS["bad_mode"])
    upstream: Any = guard._pipeline.terminal
    assert isinstance(upstream, FailClosedUpstream)
    assert upstream.nt6_fallback.recheck_servers is True  # a resolver that left the list gets no clear text
    off_guard, _ = build(tmp_path, 'dot_mode = "off"\n')  # overwrites the config of the first guard
    assert off_guard._pipeline.terminal.recheck_servers is False  # "off" is unchanged


async def test_t064_fail_closed_ordinary_name_gets_servfail_with_zero_udp_calls(tmp_path: Path) -> None:
    guard, _ = build(tmp_path, INVALID_DOT_CONFIGS["missing_pin"])
    reply = await guard._pipeline.run(DNSRecord.question("ordinary.test"))
    assert reply.header.rcode == RCODE.SERVFAIL
    assert [instance.calls for instance in SpyUdp.instances] == [0]  # the fallback exists but was not used


async def test_t064_fail_closed_nt6_name_is_answered_through_the_udp_fallback(tmp_path: Path) -> None:
    (tmp_path / "nt6_allowlist.json").write_text('{"domains": ["server.test"]}', encoding="utf-8")
    guard, _ = build(tmp_path, INVALID_DOT_CONFIGS["missing_pin"])
    reply = await guard._pipeline.run(DNSRecord.question("api.server.test"))
    assert reply.header.rcode == RCODE.NOERROR  # SpyUdp answers with an empty NOERROR reply
    assert SpyUdp.instances[-1].calls == 1
    other = await guard._pipeline.run(DNSRecord.question("ordinary.test"))
    assert other.header.rcode == RCODE.SERVFAIL
    assert SpyUdp.instances[-1].calls == 1


# ---------------------------------------------------------------- 4. stop closes the upstream


class ClosableUpstream:
    """An upstream with an async `aclose()` that writes into a shared event list."""

    def __init__(self, events: list[str], *, fail: bool = False) -> None:
        self.events = events
        self.fail = fail

    async def __call__(self, ctx: Ctx) -> DNSRecord:
        return ctx.req.reply()

    async def aclose(self) -> None:
        self.events.append("upstream")
        if self.fail:
            raise RuntimeError("upstream_close_failed")


def make_guard(tmp_path: Path, upstream: Any) -> DnsGuard:
    return DnsGuard(EventBus(), make_ctx(tmp_path), upstream=upstream, listen=((HOST, 0),))


def record_listener_close(monkeypatch: pytest.MonkeyPatch, events: list[str], *, fail: bool = False) -> None:
    original = DnsServer.aclose

    async def aclose(self: DnsServer) -> None:
        await original(self)  # the real socket is always released
        events.append("listener")
        if fail:
            raise RuntimeError("listener_close_failed")

    monkeypatch.setattr(DnsServer, "aclose", aclose)


async def test_t064_stop_closes_upstream_after_the_listeners_and_is_repeatable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    events: list[str] = []
    record_listener_close(monkeypatch, events)
    guard = make_guard(tmp_path, ClosableUpstream(events))
    await guard.start()
    assert "upstream" not in events  # a retried start closes listeners only, never the upstream
    events.clear()  # a port-0 start that had to retry closes its failed attempt; only stop() counts here
    await guard.stop()
    assert events == ["listener", "upstream"]
    await guard.stop()  # a repeat is harmless: no listener left, the upstream close is safe to repeat
    assert events == ["listener", "upstream", "upstream"]


async def test_t064_stop_still_closes_upstream_when_a_listener_close_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    events: list[str] = []
    record_listener_close(monkeypatch, events, fail=True)
    guard = make_guard(tmp_path, ClosableUpstream(events, fail=True))
    await guard.start()
    assert "upstream" not in events
    events.clear()  # as above: a retried start closes its failed attempt
    with pytest.raises(RuntimeError, match="listener_close_failed"):  # the FIRST error is the one reported
        await guard.stop()
    assert events == ["listener", "upstream"]


async def test_t064_stop_reports_an_upstream_close_error_when_listeners_were_fine(tmp_path: Path) -> None:
    guard = make_guard(tmp_path, ClosableUpstream([], fail=True))
    await guard.start()
    with pytest.raises(RuntimeError, match="upstream_close_failed"):
        await guard.stop()
    assert guard.endpoints() == []


async def test_t064_stop_works_with_an_upstream_that_has_no_aclose(tmp_path: Path) -> None:
    guard = make_guard(tmp_path, UdpUpstream([]))  # the real class: no aclose, must be left alone
    await guard.start()
    await guard.stop()
    await guard.stop()


class AbortableUpstream(ClosableUpstream):
    """Adds the synchronous `abort_all()` that `DnsGuard.stop()` calls when it is cancelled."""

    def __init__(self, events: list[str]) -> None:
        super().__init__(events)
        self.aborts = 0

    def abort_all(self) -> None:
        self.aborts += 1
        self.events.append("abort")


def hang_listener_close(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make the listener shutdown wait forever, so a test can cancel `stop()` while it waits."""

    async def aclose(self: DnsServer) -> None:
        self.close()  # the sockets themselves are released, only the waiting never ends
        await asyncio.sleep(10)

    monkeypatch.setattr(DnsServer, "aclose", aclose)


async def test_t064_cancelled_stop_aborts_the_upstream_synchronously(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    events: list[str] = []
    upstream = AbortableUpstream(events)
    guard = make_guard(tmp_path, upstream)
    await guard.start()
    hang_listener_close(monkeypatch)
    stopping = asyncio.create_task(guard.stop())
    await asyncio.sleep(0.05)  # stop() is now waiting for the listeners
    stopping.cancel()
    with pytest.raises(asyncio.CancelledError):  # the cancellation is still delivered to the caller
        await stopping
    assert upstream.aborts == 1  # no DoT socket is left open behind a cancelled shutdown
    assert guard.endpoints() == []


async def test_t064_cancelled_stop_works_with_an_upstream_that_cannot_abort(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    guard = make_guard(tmp_path, UdpUpstream([]))  # no abort_all: must simply be skipped
    await guard.start()
    hang_listener_close(monkeypatch)
    stopping = asyncio.create_task(guard.stop())
    await asyncio.sleep(0.05)
    stopping.cancel()
    with pytest.raises(asyncio.CancelledError):
        await stopping


async def test_t064_normal_stop_does_not_abort_the_upstream(tmp_path: Path) -> None:
    events: list[str] = []
    upstream = AbortableUpstream(events)
    guard = make_guard(tmp_path, upstream)
    await guard.start()
    await guard.stop()
    assert upstream.aborts == 0
    assert events == ["upstream"]


# ---------------------------------------------------------------- 5. health


async def test_t064_health_of_a_fail_closed_guard_is_ok_with_the_code_as_detail(tmp_path: Path) -> None:
    guard = make_guard(tmp_path, FailClosedUpstream("config_bad_value"))
    assert await guard.health() == HealthReport(False, "not_serving", "not_started")  # listener checks stay first
    await guard.start()  # listeners work, so the guard is healthy: the adapters get pointed at it
    try:
        report = await guard.health()
        assert report == HealthReport(True, "ok", "dot_config_invalid:config_bad_value")
        assert SERVER not in repr(report) and PIN_HEX not in repr(report)
    finally:
        await guard.stop()


async def test_t064_health_shows_the_last_dot_code_of_a_healthy_policy_upstream(tmp_path: Path) -> None:
    dot, udp = SpyDot(pins=(bytes(32),)), SpyUdp([])  # strict mode needs a DoT upstream that has pins
    policy = DotPolicyUpstream(
        dot=dot,
        udp=udp,
        servers=[SERVER],
        mode="strict",
        strict_server=SERVER,
        clock=make_ctx(tmp_path).clock,
    )
    guard = make_guard(tmp_path, policy)
    await guard.start()
    try:
        assert await guard.health() == HealthReport(True, "ok", "")  # no failure seen yet
        policy.last_code = "dot_pin_mismatch"
        report = await guard.health()
        assert report == HealthReport(True, "ok", "dot_pin_mismatch")
        assert SERVER not in repr(report) and PIN_HEX not in repr(report)
    finally:
        await guard.stop()


async def test_t064_health_keeps_its_own_checks_for_a_plain_upstream(tmp_path: Path) -> None:
    guard = make_guard(tmp_path, UdpUpstream([]))
    assert await guard.health() == HealthReport(False, "not_serving", "not_started")
    await guard.start()
    try:
        assert await guard.health() == HealthReport(True, "ok", "")
    finally:
        await guard.stop()


# ---------------------------------------------------------------- 6. a DoT typo must not discard the provisioned base


CHILD = "0192f0c4-7a1e-7c3b-9a55-1f2e3d4c5b6b"
DEVICE = "0192f0c4-7a1e-7c3b-9a55-1f2e3d4c5b6a"
# An https server needs a pinned CA file (absolute path) and SPKI pins (T-053); the file need not exist here.
_CA_FILE = (Path(__file__).resolve().parent / "ca.pem").as_posix()
_TLS = f'ca_file = "{_CA_FILE}"\nspki_pins = ["{"A" * 43}="]\n'
PROVISIONED = f'child_id = "{CHILD}"\ndevice_id = "{DEVICE}"\nserver_url = "https://ogk.example.test"\n' + _TLS
# An unparsable file cannot keep any setting, so it is not part of "only the DoT settings are bad".
PARSABLE_INVALID_DOT = sorted(name for name in INVALID_DOT_CONFIGS if name != "unparsable_toml")


def provision_keys(tmp_path: Path) -> None:
    """Write the pinned signing key file the installer would write (a throwaway key made for this test)."""
    public = Ed25519PrivateKey.generate().public_key()
    entry = {"kid": "test-key", "public_key": dump_public_key(public)}
    (tmp_path / "keys.json").write_text(json.dumps({"keys": [entry]}), encoding="utf-8")


def build_agent_parts(tmp_path: Path, config_text: str) -> tuple[PolicyEngine, DnsGuard]:
    """Build the production agent for a data folder and return its policy engine and DNS guard."""
    (tmp_path / "config.toml").write_text(config_text, encoding="utf-8")
    fake = FakeDnsConfigurator(upstreams=[SERVER])
    agent = agent_module.build_production_agent(platform="win32", dns_configurator=fake)
    engine = next(module for module in agent.modules if isinstance(module, PolicyEngine))
    guard = next(module for module in agent.modules if isinstance(module, DnsGuard))
    return engine, guard


@pytest.mark.parametrize("name", PARSABLE_INVALID_DOT)
async def test_t064_bad_dot_settings_keep_the_provisioned_child_and_fail_dns_closed(tmp_path: Path, name: str) -> None:
    provision_keys(tmp_path)
    engine, guard = build_agent_parts(tmp_path, PROVISIONED + INVALID_DOT_CONFIGS[name])
    assert engine._child_id == CHILD  # the child is still protected by its own signed policy
    assert engine._standalone is False
    assert engine._verifier is not None
    assert isinstance(guard._pipeline.terminal, FailClosedUpstream)
    assert (await guard._pipeline.run(DNSRecord.question("fails-closed.test"))).header.rcode == RCODE.SERVFAIL
    assert [instance.calls for instance in SpyUdp.instances] == [0]


async def test_t064_a_bad_base_key_still_gives_todays_defaults(tmp_path: Path) -> None:
    provision_keys(tmp_path)
    engine, guard = build_agent_parts(tmp_path, PROVISIONED + 'strategy = "Bad Value!"\n')
    assert engine._child_id is None  # the whole file is rejected, as before T-064
    assert engine._standalone is True
    assert guard._pipeline.terminal is SpyUdp.instances[-1]  # no DoT key: plain upstream


async def test_t064_a_bad_base_key_and_a_dot_key_fail_closed_with_defaults(tmp_path: Path) -> None:
    provision_keys(tmp_path)
    engine, guard = build_agent_parts(tmp_path, PROVISIONED + 'strategy = "Bad Value!"\ndot_mode = "sometimes"\n')
    assert engine._child_id is None
    assert isinstance(guard._pipeline.terminal, FailClosedUpstream)  # never clear text for a DoT-looking file


async def test_t064_runtime_config_and_dot_settings_agree_on_a_dot_only_error(tmp_path: Path) -> None:
    (tmp_path / "config.toml").write_text(PROVISIONED + 'dot_mode = "sometimes"\n', encoding="utf-8")
    startup = agent_module._load_startup(tmp_path)
    assert (startup.config.child_id, startup.config.server_url) == (CHILD, "https://ogk.example.test")
    assert startup.config.dot_mode == "off"
    assert startup.dot_error == "config_bad_value"
    assert startup.server_host == "ogk.example.test"  # one snapshot feeds the policy, the DoT choice and the host


# ---------------------------------------------------------------- 7. a roam must not leave stale cached answers


async def test_t064_strict_answer_cached_before_a_roam_is_not_served_after_the_pinned_server_vanishes(
    tmp_path: Path,
) -> None:
    guard, module = build(tmp_path, STRICT)
    guard.set_enforcing(True)  # the cache belongs to the enforcing path (the tray is present)
    first = await guard._pipeline.run(DNSRecord.question("cached.test"))
    assert first.header.rcode == RCODE.NOERROR  # answered over DoT and stored in the answer cache
    assert guard._cache.c  # really cached, so the next lines prove something
    again = await guard._pipeline.run(DNSRecord.question("cached.test"))
    assert again.header.rcode == RCODE.NOERROR  # served from the cache
    module.upstream_setter([OTHER_SERVER])  # the PC roamed: the pinned resolver is no longer an upstream
    after = await guard._pipeline.run(DNSRecord.question("cached.test"))
    assert after.header.rcode == RCODE.SERVFAIL  # strict mode: no pinned server, no answer, and not from cache
    await asyncio.sleep(0)  # let the background "forget the old address" task finish


async def test_t064_resolver_list_change_clears_the_cache_for_policy_and_fail_closed_upstreams(
    tmp_path: Path,
) -> None:
    for text in (STRICT, INVALID_DOT_CONFIGS["bad_mode"]):
        guard, module = build(tmp_path, text)
        before = guard._cache.generation
        module.upstream_setter([OTHER_SERVER])
        assert guard._cache.generation == before + 1
        await asyncio.sleep(0)


async def test_t064_guard_flush_cache_drops_answers_and_invalidates_fills_in_flight(tmp_path: Path) -> None:
    guard = make_guard(tmp_path, UdpUpstream([]))
    guard._cache.c[("x.test.", "A")] = (float("inf"), b"")
    generation = guard._cache.generation
    guard.flush_cache()
    assert guard._cache.c == {}
    assert guard._cache.generation == generation + 1


# ---------------------------------------------------------------- the OGK server host name is an NT6 name


async def _is_nt6(guard: DnsGuard, name: str) -> bool:
    """With an invalid DoT config only NT6 names reach the clear-text fallback, so a NOERROR answer proves NT6."""
    return (await guard._pipeline.run(DNSRecord.question(name))).header.rcode == RCODE.NOERROR


def _server_config(url: str) -> str:
    tls = _TLS if url.startswith("https://") else ""  # an https server needs its CA file and pins (T-053)
    return f'server_url = "{url}"\n' + tls + INVALID_DOT_CONFIGS["missing_pin"]


async def test_t064_configured_server_host_is_exempt_even_with_an_empty_allowlist(tmp_path: Path) -> None:
    guard, _ = build(tmp_path, _server_config("https://Ogk-Server.example:8443/api/v1"))
    assert await _is_nt6(guard, "ogk-server.example")  # lower-cased hostname only: no port, no path
    assert not await _is_nt6(guard, "api.ogk-server.example")  # EXACT host only: a sub-domain is another name
    assert not await _is_nt6(guard, "other.example")
    assert not await _is_nt6(guard, "ordinary.test")


async def test_t064_server_host_is_added_to_the_allowlist_file_not_instead_of_it(tmp_path: Path) -> None:
    (tmp_path / "nt6_allowlist.json").write_text('{"domains": ["help.test"]}', encoding="utf-8")
    guard, _ = build(tmp_path, _server_config("https://ogk-server.example"))
    assert await _is_nt6(guard, "help.test")
    assert await _is_nt6(guard, "ogk-server.example")


async def test_t064_an_ip_literal_server_url_adds_nothing(tmp_path: Path) -> None:
    guard, _ = build(tmp_path, _server_config("https://192.0.2.7:8443/api"))
    assert not await _is_nt6(guard, "192.0.2.7")
    assert not await _is_nt6(guard, "ordinary.test")


async def test_t064_a_missing_server_url_changes_nothing(tmp_path: Path) -> None:
    (tmp_path / "nt6_allowlist.json").write_text('{"domains": ["help.test"]}', encoding="utf-8")
    guard, _ = build(tmp_path, INVALID_DOT_CONFIGS["missing_pin"])
    assert await _is_nt6(guard, "help.test")
    assert not await _is_nt6(guard, "ogk-server.example")


async def test_t064_a_server_url_with_credentials_is_a_rejected_config_and_adds_nothing(tmp_path: Path) -> None:
    guard, _ = build(tmp_path, _server_config("https://user:secret@ogk-server.example/x"))
    assert not await _is_nt6(guard, "ogk-server.example")  # the config did not load, so nothing is added


async def test_t064_a_server_host_is_nt6_in_a_valid_strict_setup_too(tmp_path: Path) -> None:
    guard, _ = build(tmp_path, f'server_url = "https://ogk-server.example"\n{_TLS}{STRICT}')
    policy: Any = guard._pipeline.terminal
    assert isinstance(policy, DotPolicyUpstream)  # valid strict config: the policy is in use
    paths: list[str] = []

    async def nt6_path(ctx: Ctx) -> DNSRecord:
        paths.append("nt6")
        return ctx.req.reply()

    async def ordinary_path(ctx: Ctx) -> DNSRecord:
        paths.append("ordinary")
        return ctx.req.reply()

    policy._strict_nt6 = nt6_path
    policy._strict_dot = ordinary_path
    await guard._pipeline.run(DNSRecord.question("ogk-server.example"))
    await guard._pipeline.run(DNSRecord.question("ordinary.test"))
    assert paths == ["nt6", "ordinary"]  # strict mode gives only the server name the clear-text fallback path


async def test_t064_the_server_host_exception_does_not_drop_a_block_on_its_parent_domain(tmp_path: Path) -> None:
    from ogk_core.domain.domain_matcher import SuffixTrie

    provision_keys(tmp_path)
    text = f'child_id = "{CHILD}"\ndevice_id = "{DEVICE}"\nserver_url = "https://ogk.school.example"\n' + _TLS
    engine, guard = build_agent_parts(tmp_path, text + 'dot_mode = "opportunistic"\n')
    # The policy parser drops every rule that covers an exempt name, also a block on a PARENT such as
    # `school.example`. The server host must therefore stay out of what the parser receives.
    assert "ogk.school.example" not in engine._exempt_domains
    rules = SuffixTrie()
    rules.add("school.example", {"verdict": "block", "category": "games", "set_by": "Parent"})
    guard.apply_rules(rules)
    guard.set_enforcing(True)

    async def blocked(name: str) -> bool:
        reply = await guard._pipeline.run(DNSRecord.question(name))
        return [str(rr.rdata) for rr in reply.rr] == ["0.0.0.0"]

    assert not await blocked("ogk.school.example")  # the server name is reachable at lookup time
    assert await blocked("games.school.example")  # a sibling stays blocked
    assert await blocked("x.ogk.school.example")  # and so does a sub-domain of the server name
    assert await blocked("school.example")


# ---------------------------------------------------------------- the 30 s adapter pass must not flush every time


@pytest.mark.parametrize("config_text", [STRICT, INVALID_DOT_CONFIGS["bad_mode"]])
async def test_t064_same_resolver_list_does_not_flush_the_cache_but_a_change_does(
    tmp_path: Path, config_text: str
) -> None:
    guard, module = build(tmp_path, config_text)
    generation = guard._cache.generation
    module.upstream_setter([SERVER])  # the pass that runs every 30 s with the list it already has
    module.upstream_setter([SERVER])
    assert guard._cache.generation == generation  # answers stay cached
    module.upstream_setter([OTHER_SERVER])
    assert guard._cache.generation == generation + 1  # a real change flushes once
    module.upstream_setter([OTHER_SERVER])
    assert guard._cache.generation == generation + 1
    module.upstream_setter([OTHER_SERVER, SERVER])  # a new address
    module.upstream_setter([SERVER, OTHER_SERVER])  # the same set in another ORDER: the order decides who is asked
    assert guard._cache.generation == generation + 3
    await asyncio.sleep(0)


async def test_t064_resolver_list_spelling_differences_do_not_count_as_a_change(tmp_path: Path) -> None:
    guard, module = build(tmp_path, 'dot_mode = "opportunistic"\n', upstreams=["2001:db8::53"])
    generation = guard._cache.generation
    module.upstream_setter(["2001:DB8:0:0:0:0:0:53"])  # same address, written differently
    module.upstream_setter(["2001:db8::53", "2001:db8::53"])  # a repeated entry
    assert guard._cache.generation == generation


def test_t116_plain_dns_drops_cached_answers_when_the_resolvers_change() -> None:
    """An answer of the first, provisional resolver must not outlive the switch to a filtering one."""
    flushed: list[bool] = []
    set_upstreams = agent_module._upstream_setter(UdpUpstream([]), lambda: flushed.append(True))
    for servers in (["192.0.2.53"], ["192.0.2.53"], ["203.0.113.53"]):
        set_upstreams(servers)
    assert len(flushed) == 2
