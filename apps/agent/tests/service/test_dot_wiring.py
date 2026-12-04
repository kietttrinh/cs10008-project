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
from pathlib import Path
from typing import Any, ClassVar

import pytest
from dnslib import RCODE, DNSRecord
from ogk_agent.modules.base import HealthReport
from ogk_agent.modules.dns_config import DnsConfigModule
from ogk_agent.modules.dns_guard.dot_policy import DotPolicyUpstream, FailClosedUpstream
from ogk_agent.modules.dns_guard.module import DnsGuard
from ogk_agent.modules.dns_guard.pipeline import Ctx, DnsServer, UdpUpstream
from ogk_agent.platform.fake.dns_config import FakeDnsConfigurator
from ogk_agent.platform.fake.session import FakeSessionInfo
from ogk_agent.service import agent as agent_module
from ogk_agent.service.event_bus import EventBus
from structlog.testing import capture_logs

from apps.agent.tests.service.test_dns_guard_module import HOST, make_ctx

SERVER = "192.0.2.53"
OTHER_SERVER = "198.51.100.53"
PIN_HEX = "ab" * 32


# ---------------------------------------------------------------- fakes and helpers


class SpyUdp:
    """Stands in for `UdpUpstream`: records how it was built and used, never touches the network."""

    instances: ClassVar[list[SpyUdp]] = []

    def __init__(self, servers: list[tuple[str, int]]) -> None:
        self.servers = servers
        self.calls = 0
        SpyUdp.instances.append(self)

    async def __call__(self, ctx: Ctx) -> DNSRecord:
        self.calls += 1
        return ctx.req.reply()

    async def query_server(self, host: str, port: int, ctx: Ctx) -> DNSRecord | None:
        self.calls += 1
        return ctx.req.reply()


class SpyDot:
    """Stands in for `DotUpstream`: records the keyword arguments it was built with."""

    instances: ClassVar[list[SpyDot]] = []

    def __init__(self, **kwargs: Any) -> None:
        self.kwargs = kwargs
        self.closed = 0
        SpyDot.instances.append(self)

    async def query_server(self, host: str, port: int, query: DNSRecord) -> DNSRecord:
        return query.reply()

    async def forget_server(self, host: str, port: int) -> None:
        return None

    async def aclose(self) -> None:
        self.closed += 1


@pytest.fixture(autouse=True)
def service_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Same set-up as the production DNS tests, plus spies for both transports."""
    SpyUdp.instances = []
    SpyDot.instances = []
    monkeypatch.setattr(agent_module, "service_data_dir", lambda **_: tmp_path)
    monkeypatch.setattr(agent_module, "_production_session_info", lambda _platform: FakeSessionInfo(active=1))
    monkeypatch.setattr(agent_module, "configure_logging", lambda _path: None)
    monkeypatch.setattr(agent_module, "UdpUpstream", SpyUdp)
    monkeypatch.setattr(agent_module, "DotUpstream", SpyDot)


def build(tmp_path: Path, config_text: str | None, *, upstreams: list[str] | None = None) -> tuple[DnsGuard, Any]:
    """Write `config.toml` (when given), build the production agent and return (guard, dns_config module)."""
    if config_text is not None:
        (tmp_path / "config.toml").write_text(config_text, encoding="utf-8")
    fake = FakeDnsConfigurator(upstreams=[SERVER] if upstreams is None else upstreams)
    agent = agent_module.build_production_agent(platform="win32", dns_configurator=fake)
    guard, module = agent.modules[-2:]
    assert isinstance(guard, DnsGuard)
    assert isinstance(module, DnsConfigModule)
    return guard, module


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


async def test_t064_dot_marker_only_counts_when_the_file_is_readable(tmp_path: Path) -> None:
    # A folder named config.toml cannot be read: no `dot_` text is seen, so today's defaults apply.
    (tmp_path / "config.toml").mkdir()
    guard, _ = build(tmp_path, None)
    assert guard._pipeline.terminal is SpyUdp.instances[-1]


async def test_t064_policy_modules_keep_using_runtime_config_defaults(tmp_path: Path) -> None:
    (tmp_path / "config.toml").write_text(INVALID_DOT_CONFIGS["bad_mode"], encoding="utf-8")
    config, _strategy = agent_module._runtime_config(tmp_path)
    assert config.dot_mode == "off"  # the policy modules still get defaults, as before
    settings, code = agent_module._dot_settings(tmp_path)
    assert settings.dot_mode == "off"
    assert code == "config_bad_value"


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
    dot, udp = SpyDot(), SpyUdp([])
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
