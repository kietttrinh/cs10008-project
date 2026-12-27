"""Agent: the object the service runs, and `build_agent`, the composition root.

The composition root is the ONE place where the concrete objects are created and
plugged together (EventBus, clock, context, modules). Every other class receives its
dependencies through its constructor, so tests can hand it fakes.

Threading model: `run()` executes on the agent's own event-loop thread (started by
`ServiceHost`). `request_stop()` may be called from ANY thread (the Windows service
control handler runs on a different one), so it never touches asyncio objects
directly: it hands the work to the loop with `loop.call_soon_threadsafe`.

Owner: SV-Client · Task: T-013
"""

from __future__ import annotations

import asyncio
import codecs
import contextlib
import os
import subprocess
import sys
import threading
import time
import tomllib
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from importlib import import_module
from pathlib import Path
from typing import cast

import structlog
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from ogk_core.domain.clock import Clock, TrustedTime
from ogk_core.domain.offline import OfflinePolicyStrategy, get_strategy
from ogk_core.domain.policy import Policy

from ogk_agent.ipc.tray_changes import LogPicker
from ogk_agent.ipc.tray_conversation import RulesSource
from ogk_agent.modules.base import AgentContext, Module
from ogk_agent.modules.dns_config import (
    BACKUP_FILENAME,
    DnsBackup,
    DnsConfigModule,
    adapter_guids_of,
    select_upstreams,
    static_upstreams,
)
from ogk_agent.modules.dns_guard.dot_policy import DotPolicyUpstream, FailClosedUpstream, canonical_addresses
from ogk_agent.modules.dns_guard.dot_upstream import DotUpstream
from ogk_agent.modules.dns_guard.module import DnsGuard
from ogk_agent.modules.dns_guard.pipeline import UdpUpstream
from ogk_agent.modules.policy_engine import PolicyEngine
from ogk_agent.modules.policy_verifier import PolicyVerifier
from ogk_agent.modules.profile_resolver import ProfileResolver
from ogk_agent.modules.profile_scope import ProfileScope
from ogk_agent.modules.rule_changes import RuleChangeRecorder
from ogk_agent.modules.screen_time import ScreenTimeMeter
from ogk_agent.platform.ports import DohBlocker, SecretStore, SystemDnsConfigurator
from ogk_agent.platform.session_signals import SessionInfo
from ogk_agent.platform.system_clock import SystemClock
from ogk_agent.service.bus_messages import (
    ActiveProfileChanged,
    PolicyActivated,
    SessionChanged,
    TrayConnected,
    TrayLost,
)
from ogk_agent.service.config import AgentConfig, ConfigError, is_dot_like_key, parse_config_lenient
from ogk_agent.service.connected_wiring import MultiChildWiring, build_connected_modules
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.gate import EnforcementGate
from ogk_agent.service.logging_setup import configure_logging
from ogk_agent.service.paths import PROVISION_PENDING_FILENAME, service_data_dir
from ogk_agent.service.profile_wiring import (
    ChildDirectory,
    anonymous_files,
    block_publisher,
    last_profile_teardown,
    session_child,
)
from ogk_agent.service.resources import dev_tray_available, find_doh_endpoints, find_nt6_allowlist, server_url_host
from ogk_agent.service.status import StatusWriter
from ogk_agent.service.supervisor import Supervisor, SupervisorConfig
from ogk_agent.service.tray_wiring import PipeServerFactory, build_tray_modules, windows_pipe_server
from ogk_agent.store.pinned_keys import PinnedKeysError, load_pinned_keys
from ogk_agent.store.policy_cache import PolicyCache
from ogk_agent.store.rule_changes import RULE_CHANGES_FILENAME, RuleChangeStore
from ogk_agent.store.state_store import StateStore

log = structlog.get_logger()

# A module cannot be built before the bus and the context exist, so the composition
# root receives "how to build it" (a factory) instead of a finished module. A Module
# subclass whose constructor is (bus, ctx) is itself a valid factory.
ModuleFactory = Callable[[EventBus, AgentContext], Module]

_SHUTDOWN_MARGIN_S = 2.0  # for cancelling the watchers and closing the loop
_MIN_SHUTDOWN_S = 5.0


class Agent:
    """Runs the Supervisor over the modules until someone asks it to stop.

    `launched` is a `threading.Event` (not an asyncio one) because the thread that
    waits for it, the service host, is not the event-loop thread.

    Owner: SV-Client · Task: T-013
    """

    def __init__(
        self,
        bus: EventBus,
        ctx: AgentContext,
        modules: Sequence[Module],
        *,
        config: SupervisorConfig | None = None,
    ) -> None:
        self.bus = bus
        self.ctx = ctx
        self.modules = tuple(modules)
        self.launched = threading.Event()
        self._config = config if config is not None else SupervisorConfig()
        # The lock makes "is run() active, on which loop?" and "a stop was asked"
        # change together, so a stop request can never fall between the two.
        self._lock = threading.Lock()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._stop_event: asyncio.Event | None = None
        self._stop_requested = False

    async def run(self) -> None:
        """Supervise the modules until `request_stop()`; then stop them and return.

        Raises if the Supervisor ends by itself (it never should): an agent that
        silently supervises nothing would look healthy while doing nothing.
        """
        stop = self._attach_to_loop()
        try:
            if stop.is_set():  # the stop came before run(): start nothing
                return
            await self._supervise(stop)
        finally:
            self._detach_from_loop()

    async def _supervise(self, stop: asyncio.Event) -> None:
        supervisor = Supervisor(self.modules, self._config)
        supervising = asyncio.create_task(supervisor.run(), name="ogk-supervisor")
        stopping = asyncio.create_task(stop.wait(), name="ogk-stop-request")
        announcing = asyncio.create_task(self._announce_launch(supervisor), name="ogk-launched")
        tasks = (supervising, stopping, announcing)
        try:
            await asyncio.wait((supervising, stopping), return_when=asyncio.FIRST_COMPLETED)
        finally:
            try:
                # First silence the bus: handlers still busy with old events are cancelled
                # and finish their cleanup before any module they could touch is stopped.
                await self.bus.aclose()
            finally:
                # Cancelling the Supervisor is its normal shutdown path: it stops the
                # modules in reverse start order before the task ends.
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
        if not stopping.done() or stopping.cancelled():
            supervising.result()  # re-raises the Supervisor's own error, if any
            raise RuntimeError("supervisor_ended")

    def shutdown_budget(self) -> float:
        """Seconds a clean stop may take: the Supervisor stops the modules one after
        the other, each for up to `stop_timeout`, plus 2 s of margin (at least 5 s).

        The service host waits this long before giving up on the agent's thread.
        """
        return max(_MIN_SHUTDOWN_S, len(self.modules) * self._config.stop_timeout + _SHUTDOWN_MARGIN_S)

    async def _announce_launch(self, supervisor: Supervisor) -> None:
        await supervisor.launched.wait()
        self.launched.set()

    def request_stop(self) -> None:
        """Ask the agent to stop. Safe from any thread, returns at once, never raises.

        Before `run()` starts, the request is remembered and `run()` returns at once.
        After the loop has closed it does nothing.
        """
        with self._lock:
            self._stop_requested = True
            loop, stop = self._loop, self._stop_event
            if loop is None or stop is None:
                return
            # `call_soon_threadsafe` raises RuntimeError if the loop has just closed.
            # Checking `is_closed()` first would be a race; catching it is not.
            with contextlib.suppress(RuntimeError):
                loop.call_soon_threadsafe(stop.set)

    def publish_threadsafe(self, event: object) -> bool:
        """Publish an event on the bus from ANY thread (the SCM control handler).

        `EventBus.publish_nowait` must run on the loop thread, so this only schedules
        it there with `loop.call_soon_threadsafe` and returns at once. False means the
        event was dropped: `run()` has not started yet or the loop is closed. If the
        loop is alive but the bus is already closed, `publish_nowait` ignores it later.
        Never raises (same pattern as `request_stop`).
        """
        with self._lock:
            loop = self._loop
            if loop is None:
                return False
            try:
                loop.call_soon_threadsafe(self.bus.publish_nowait, event)
            except RuntimeError:  # the loop has just closed
                return False
            return True

    def _attach_to_loop(self) -> asyncio.Event:
        stop = asyncio.Event()
        with self._lock:
            if self._loop is not None:
                raise RuntimeError("agent_already_running")
            self._loop = asyncio.get_running_loop()
            self._stop_event = stop
            if self._stop_requested:
                stop.set()
        return stop

    def _detach_from_loop(self) -> None:
        with self._lock:
            self._loop = None
            self._stop_event = None


def build_agent(
    *,
    data_dir: Path,
    clock: Clock | None = None,
    modules: Sequence[ModuleFactory] = (),
) -> Agent:
    """Composition root: create the bus, the context and the modules of one agent.

    NT1 gate: the default module list is EMPTY. No module that filters DNS or blocks
    apps is started until later tasks add the tray-readiness checks (T-015, T-021),
    so a service running without its visible tray never enforces anything.

    Owner: SV-Client · Task: T-013
    """
    real_clock: Clock = clock if clock is not None else SystemClock()
    bus, ctx = _build_context(data_dir, real_clock)
    return Agent(bus, ctx, [make(bus, ctx) for make in modules])


def _build_context(data_dir: Path, clock: Clock) -> tuple[EventBus, AgentContext]:
    return EventBus(), AgentContext(clock=clock, trusted_time=TrustedTime(clock), data_dir=data_dir)


def build_production_agent(
    *,
    dev_tray: bool = False,
    platform: str | None = None,
    dns_configurator: SystemDnsConfigurator | None = None,
    pipe_server: PipeServerFactory = windows_pipe_server,
    secret_store: SecretStore | None = None,
    doh_blocker: DohBlocker | None = None,
) -> Agent:
    """Start local request intake before the production tray and command modules."""
    platform = sys.platform if platform is None else platform
    stand_in = dev_tray and dev_tray_available()
    bus, ctx, gate, sessions = _production_context(platform, stand_in)
    startup, exempt_domains = _load_startup(ctx.data_dir), tuple(sorted(find_nt6_allowlist(ctx.data_dir)))
    config, keys = startup.config, _pinned_keys(ctx.data_dir)
    directory = ChildDirectory(ctx.data_dir, config.child_id, sessions, keys)
    modules, meter, engine, identity_current, resolver = _build_policy_modules(
        bus, ctx, gate, sessions, exempt_domains, platform, startup, keys, directory
    )
    guard = dns_config = None
    if platform == "win32":
        guard, dns_config = _build_dns_modules(bus, ctx, gate, exempt_domains, dns_configurator, startup, directory)
        modules.extend((guard, dns_config))
    removal = None
    if resolver is not None:
        blocker = doh_blocker if doh_blocker is not None else _doh_blocker(platform, ctx.data_dir)
        teardown = last_profile_teardown(dns_config, blocker)
        removal = _child_wiring(directory, engine, meter, resolver, identity_current, teardown)
    early, connected = build_connected_modules(
        bus,
        ctx,
        config,
        platform=platform,
        keys=keys,
        meter=meter,
        engine=engine,
        gate=gate,
        secrets=secret_store,
        dns_guard=guard,
        sessions=sessions,
        multi=removal if directory.shared() else None,
        removal=removal,
        rule_history=next(module for module in modules if isinstance(module, RuleChangeRecorder)),
    )
    if stand_in:
        early.insert(0, _make_dev_tray(bus, ctx, sessions, platform))
    elif platform == "win32":
        at_console = _child_at_console(meter, identity_current) if directory.paired else None
        log_source: RuleChangeStore | LogPicker = RuleChangeStore(ctx.data_dir / RULE_CHANGES_FILENAME)
        if at_console is not None and resolver is not None:
            confirmed = _confirmed_child(directory, at_console, _settled_child(directory, resolver))
            log_source = _child_log(directory, confirmed)
            rules = _parent_rules(lambda session: engine.policy_of(child) if (child := confirmed(session)) else None)
        else:
            rules = _parent_rules(lambda _session: engine.active_policy)
        modules.extend(
            _windows_tray(bus, ctx, gate, sessions, meter, config, pipe_server, log_source, at_console, rules)
        )
    return Agent(bus, ctx, [*early, *modules, *connected])


def _child_wiring(
    directory: ChildDirectory,
    engine: PolicyEngine,
    meter: ScreenTimeMeter,
    resolver: ProfileResolver,
    identity_current: Callable[[], bool],
    teardown: Callable[[], Awaitable[None]],
) -> MultiChildWiring:
    """What the connected modules need to serve, and to remove, the children of a paired PC."""
    return MultiChildWiring(
        engine=engine,
        meter=meter,
        profiles=directory.profiles,
        tombstone=directory.tombstone,
        refresh_profile=resolver.refresh,
        on_last_profile_removed=teardown,
        bound_children=directory.strict_bound,
        accepts=directory.accepts,
        mark_erased=directory.mark_erased,
        identity_current=identity_current,
        session_child=session_child(directory, resolver),
        settling=lambda: resolver.busy or not identity_current(),
        legacy_child=directory.config_child,
    )


def _production_context(platform: str, stand_in: bool) -> tuple[EventBus, AgentContext, EnforcementGate, SessionInfo]:
    data_dir = service_data_dir(platform=platform)
    if (data_dir / PROVISION_PENDING_FILENAME).exists():
        raise RuntimeError("provision_incomplete")
    configure_logging(data_dir)
    sessions = _production_session_info(platform)
    if stand_in:
        sessions = _demo_sessions(sessions)
    bus, ctx = _build_context(data_dir, SystemClock())
    gate = EnforcementGate(session_info=sessions)
    gate.attach(bus)  # Subscribers must see the current tray gate when a signal arrives.
    return bus, ctx, gate, sessions


def _windows_tray(
    bus: EventBus,
    ctx: AgentContext,
    gate: EnforcementGate,
    sessions: SessionInfo,
    meter: ScreenTimeMeter,
    config: AgentConfig,
    pipe_server: PipeServerFactory,
    log_source: RuleChangeStore | LogPicker,
    child_at_console: Callable[[], str | None] | None,
    rules: RulesSource,
) -> list[Module]:
    return build_tray_modules(
        bus,
        ctx,
        gate,
        sessions=sessions,
        status=meter.snapshot,
        today=meter.today_rows,
        changes=(log_source, _policy_active(meter)),
        rules=rules,
        lock_mode=config.lock_mode,
        server=pipe_server(),
        child_at_console=child_at_console,
    )


def _child_at_console(meter: ScreenTimeMeter, identity_current: Callable[[], bool]) -> Callable[[], str | None]:
    """The child a tray report belongs to: none for a parent or while unresolved."""
    return lambda: meter.active_child if identity_current() else None


def _settled_child(directory: ChildDirectory, resolver: ProfileResolver) -> Callable[[int], str | None]:
    """The child of a session, but nobody while the account is looked up again.

    A new binding starts a lookup, and the previous answer stays published until it ends. Without
    this check the account that has just lost a child could still read that child's rules (T-115).
    """
    child_of = session_child(directory, resolver)
    return lambda session_id: None if resolver.busy else child_of(session_id)


def _confirmed_child(
    directory: ChildDirectory,
    child_at_console: Callable[[], str | None],
    child_of_session: Callable[[int], str | None],
) -> Callable[[int], str | None]:
    """The child who may see their own rules in this session; none for a parent or while unresolved (T-084).

    On a shared PC the session that asks must itself be confirmed as that child: the console can
    change between two questions, and one child must not see another child's rules.
    """

    def confirmed(session_id: int) -> str | None:
        child = child_at_console()
        if child is None or not (directory.legacy() or child_of_session(session_id) == child):
            return None
        return child

    return confirmed


def _child_log(directory: ChildDirectory, confirmed: Callable[[int], str | None]) -> LogPicker:
    """The rule-change log of the confirmed child of a session (T-098)."""

    def pick(session_id: int) -> tuple[str, RuleChangeStore] | None:
        child = confirmed(session_id)
        return None if child is None else (child, directory.rule_store(child))

    return pick


def _parent_rules(policy_for: RulesSource) -> RulesSource:
    """Only rules a parent set: version 0 is the built-in default, so it is not shown (T-115)."""

    def rules(session_id: int) -> Policy | None:
        policy = policy_for(session_id)
        return policy if policy is not None and policy.version > 0 else None

    return rules


def _policy_active(meter: ScreenTimeMeter) -> Callable[[], bool]:
    """Say whether a policy is active. A missing rule-change log is only "empty" while none is (T-098)."""

    def active() -> bool:
        version = meter.snapshot()["policy_version"]
        return type(version) is int and version > 0

    return active


def _demo_sessions(sessions: SessionInfo) -> SessionInfo:
    """Demo only (Remote Desktop): with the switch set, this session counts as the console."""
    if os.environ.get("OGK_DEV_ANY_SESSION") != "1":
        return sessions
    wrapped: SessionInfo = import_module("ogk_agent.service.dev_tray").CurrentSessionAsConsole(sessions)
    print("DEV: OGK_DEV_ANY_SESSION is set, this session is treated as the console session", flush=True)
    return wrapped


def _build_policy_modules(
    bus: EventBus,
    ctx: AgentContext,
    gate: EnforcementGate,
    sessions: SessionInfo,
    exempt_domains: Sequence[str],
    platform: str,
    startup: _Startup,
    keys: dict[str, Ed25519PublicKey],
    directory: ChildDirectory,
) -> tuple[list[Module], ScreenTimeMeter, PolicyEngine, Callable[[], bool], ProfileResolver | None]:
    """Build the modules that hold one child's rules and counters.

    Order rule on a switch (T-084): bus handlers run in subscription order, so everything
    that applies rules (meter, app guard, rule log, then DNS, recording and tray, built
    later) drops the old child before the engine announces the new child's policy. The
    engine therefore subscribes to the switch after them, and the resolver starts last.
    """
    engine = _policy_engine(bus, ctx, startup, exempt_domains, keys, directory)
    resolver = ProfileResolver(bus, ctx, sessions=directory, profiles=directory) if directory.paired else None
    identity_current = directory.identity_check(resolver) if resolver is not None else _no_profiles
    gate.set_identity_check(identity_current)
    meter = _meter(bus, ctx, gate, sessions, startup.config, engine, directory, identity_current)
    engine.set_child_filter(directory.accepts)
    meter.set_child_filter(directory.accepts)
    # Start the meter before the engine so it receives the cached policy.
    modules: list[Module] = [meter]
    app_guard = _app_guard_module(bus, ctx, gate, sessions, platform)
    if app_guard is not None:
        modules.append(app_guard)
    modules.extend((_rule_recorder(bus, ctx, directory, engine), engine))
    if resolver is not None:
        modules.append(resolver)
    return modules, meter, engine, identity_current, resolver


def _no_profiles() -> bool:
    """A PC that was never paired has one anonymous profile, always current."""
    return True


def _policy_engine(
    bus: EventBus,
    ctx: AgentContext,
    startup: _Startup,
    exempt_domains: Sequence[str],
    keys: dict[str, Ed25519PublicKey],
    directory: ChildDirectory,
) -> PolicyEngine:
    def verifier_for(child_id: str) -> PolicyVerifier | None:
        return PolicyVerifier(keys, child_id) if keys else None

    def slot_for(child_id: str) -> tuple[PolicyVerifier | None, PolicyCache]:
        return verifier_for(child_id), directory.storage(child_id).policy

    config = startup.config
    child = directory.initial_child()
    if child is not None:
        cache: PolicyCache | None = directory.storage(child).policy
    else:
        cache = None if directory.paired else anonymous_files(ctx.data_dir)[0]
    probe = config.child_id
    return PolicyEngine(
        bus,
        ctx,
        verifier=verifier_for(probe) if probe and child is not None else None,
        child_id=child,
        cache=cache,
        slot_for=slot_for,
        children=directory.bound(),
        strategy=startup.strategy,
        standalone=config.standalone,
        exempt_domains=exempt_domains,  # Exact server exemptions apply in DNS, not to whole policy rule suffixes.
        fallback_block_suffixes=(),  # TODO(T-034): Load the fallback category catalog.
    )


def _meter(
    bus: EventBus,
    ctx: AgentContext,
    gate: EnforcementGate,
    sessions: SessionInfo,
    config: AgentConfig,
    engine: PolicyEngine,
    directory: ChildDirectory,
    identity_current: Callable[[], bool],
) -> ScreenTimeMeter:
    child = directory.initial_child()
    if child is not None:
        store: StateStore | None = directory.state_store(child)
    else:
        store = None if directory.paired else anonymous_files(ctx.data_dir)[1]
    return ScreenTimeMeter(
        bus,
        ctx,
        gate=gate,
        store=store,
        store_for=directory.state_store,
        child_id=child,
        policy_of=engine.policy_of,
        identity_current=identity_current,
        effective_rules=engine.effective_rules,
        standalone=config.standalone,
        session_info=sessions,
        status_writer=StatusWriter(ctx.data_dir / "status.json"),
    )


def _rule_recorder(
    bus: EventBus, ctx: AgentContext, directory: ChildDirectory, engine: PolicyEngine
) -> RuleChangeRecorder:
    """Keep the same history writer for policies, commands and the removal fence.

    Owner: SV-Client · Task: T-075
    """
    if not directory.paired:
        return RuleChangeRecorder(bus, ctx, store=anonymous_files(ctx.data_dir)[2])
    return RuleChangeRecorder(
        bus, ctx, store_for=directory.rule_store, accepts=directory.accepts, policy_of=engine.policy_of
    )


def _build_dns_modules(
    bus: EventBus,
    ctx: AgentContext,
    gate: EnforcementGate,
    exempt_domains: Sequence[str],
    configurator: SystemDnsConfigurator | None,
    startup: _Startup,
    directory: ChildDirectory | None = None,
) -> tuple[DnsGuard, DnsConfigModule]:
    if configurator is None:
        from ogk_agent.platform.windows.dns_config import WindowsDnsConfigurator

        configurator = WindowsDnsConfigurator()
    backup = DnsBackup(ctx.data_dir / BACKUP_FILENAME)
    try:
        # Same order as the adapter pass: hand-set DNS first, so a restart never falls back to DHCP.
        adapters = configurator.adapters()
        static = static_upstreams(backup.load() or [], adapters, adapter_guids_of(configurator))
        servers = select_upstreams(configurator, static=static)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        # The first adapter pass can retry discovery. Until then, forwarding returns SERVFAIL.
        log.warning("dns_upstream_discovery_failed")
        servers = []
    upstream = _dns_upstream(ctx, (startup.dot_config, startup.dot_error), servers)

    doh_hosts = [endpoint.host for endpoint in find_doh_endpoints(ctx.data_dir)]
    exact_hosts = [startup.server_host] if startup.server_host else []  # the OGK server: this exact name only
    guard = DnsGuard(
        bus,
        ctx,
        upstream=upstream,
        allowlist=exempt_domains,
        exact_hosts=exact_hosts,
        doh_hosts=doh_hosts,
        on_block=block_publisher(bus, lambda: guard.attribution),
        flush_resolver=configurator.flush,
    )
    _bind_dns_gate(bus, gate, guard)
    set_upstreams = _upstream_setter(upstream, guard.flush_cache, servers)
    dns_config = DnsConfigModule(
        bus,
        ctx,
        configurator=configurator,
        backup=backup,
        guard_health=guard.health,
        upstream_setter=set_upstreams,
        nobody_bound=None if directory is None else directory.nobody_bound,
    )
    return guard, dns_config


def _dns_upstream(
    ctx: AgentContext, dot_config: tuple[AgentConfig, str | None], servers: list[str]
) -> UdpUpstream | DotPolicyUpstream | FailClosedUpstream:
    """Choose how DNS queries leave the PC: fail closed, plain UDP, or DNS-over-TLS (T-064).

    `dot_config` is (the validated config, the DoT error code or None). Order matters: an invalid DoT setting
    is checked FIRST so that a typo in a strict pin can never end up as plain clear-text DNS.
    """
    config, dot_error = dot_config
    if dot_error is not None:
        log.error("dot_config_invalid")  # the fixed code only: no key, value, address or pin
        # Ordinary names get SERVFAIL; only NT6 names (the OGK server, emergency help) use plain UDP.
        # recheck_servers: after a roam the fallback must not send clear text to a resolver that left the list.
        fallback = UdpUpstream([(server, 53) for server in servers], recheck_servers=True)
        return FailClosedUpstream(dot_error, fallback)
    if config.dot_mode == "off":
        return UdpUpstream([(server, 53) for server in servers])  # exactly as before T-064
    strict = config.dot_mode == "strict"
    return DotPolicyUpstream(
        dot=DotUpstream(clock=ctx.clock, pins=config.dot_pins if strict else ()),
        udp=UdpUpstream([]),  # the policy tells it which address to ask, so its own list stays empty
        servers=servers,
        mode="strict" if strict else "opportunistic",
        strict_server=config.dot_server if strict else None,
        clock=ctx.clock,
    )


def _upstream_setter(
    upstream: UdpUpstream | DotPolicyUpstream | FailClosedUpstream,
    flush_cache: Callable[[], None],
    initial_servers: Sequence[str] = (),
) -> Callable[[list[str]], None]:
    """Build the callback the adapter pass uses to hand over a new resolver list.

    `flush_cache` clears the guard's answer cache. It runs for the DoT policy and the fail-closed upstream, whose
    answers depend on WHICH resolvers exist: after a roam, an answer cached through the old pinned resolver must
    not be served in place of the SERVFAIL that strict mode owes the client. It runs only when the list really
    changed: the adapter pass repeats every 30 seconds with the list it already has, and flushing each time would
    empty the cache for no reason. "Changed" compares the canonical, ordered lists (the order decides who is asked).
    """
    current = canonical_addresses(initial_servers)

    def changed(servers: list[str]) -> bool:
        nonlocal current
        new = canonical_addresses(servers)
        was, current = current, new
        return new != was

    def set_upstreams(servers: list[str]) -> None:
        if isinstance(upstream, FailClosedUpstream):
            # Ordinary names get SERVFAIL whatever the list is; only the NT6 fallback needs the new list.
            fallback = upstream.nt6_fallback
            if fallback is not None:
                fallback.servers = [(server, 53) for server in servers]
            if changed(servers):
                flush_cache()
            return
        if isinstance(upstream, DotPolicyUpstream):
            upstream.set_servers(servers)  # also retires the DoT state of an address that disappeared
            if changed(servers):
                flush_cache()
            return
        # Replace the list so a query in progress can finish walking its old list.
        upstream.servers = [(server, 53) for server in servers]

    return set_upstreams


def _bind_dns_gate(bus: EventBus, gate: EnforcementGate, guard: DnsGuard) -> None:
    """Follow the same tray and session signals as the shared gate."""
    policy_active = False
    scope = ProfileScope()
    guard.set_enforcing(False)

    async def sync(event: object) -> None:
        nonlocal policy_active
        if isinstance(event, ActiveProfileChanged):
            if scope.switch(event):
                policy_active = False  # wait for the new child's rules
        elif isinstance(event, PolicyActivated) and scope.accepts(event.policy.child_id):
            scope.learn(event.policy.child_id)
            policy_active = True
        guard.set_enforcing(gate.is_open and policy_active)

    # The gate and guard register first, so the state and saved trie are ready here.
    for event_type in (TrayConnected, TrayLost, SessionChanged, PolicyActivated, ActiveProfileChanged):
        bus.subscribe(event_type, sync)


def _app_guard_module(
    bus: EventBus, ctx: AgentContext, gate: EnforcementGate, sessions: SessionInfo, platform: str
) -> Module | None:
    """AppGuard needs Windows process APIs, so other systems run without it.

    WMI (event driven) is tried first; if it fails, the Supervisor restarts the module and the
    factory hands out the polling monitor (see `AppGuard.start`). The session lookup is what lets
    AppGuard end only the child's own processes. If the Windows folder cannot be found, the
    system-file protection would be empty, so AppGuard is not built at all (and says why).
    """
    if platform != "win32":
        return None
    from ogk_agent.modules.app_guard import AppGuard, FileHasher, SystemPathGuard
    from ogk_agent.platform.polling_monitor import PollingProcessMonitor
    from ogk_agent.platform.ports import ProcessMonitor
    from ogk_agent.platform.windows.file_owner import read_file_owner_sid
    from ogk_agent.platform.windows.process_monitor import WmiProcessMonitor

    def monitor_for(kind: str) -> ProcessMonitor:
        return WmiProcessMonitor() if kind == "wmi" else PollingProcessMonitor()

    try:
        path_guard = SystemPathGuard(owner_of=read_file_owner_sid if sys.platform == "win32" else None)
    except ValueError as error:
        log.warning("app_guard_unavailable", code=str(error))  # "system_root_unknown", no path
        return None
    return AppGuard(
        bus,
        ctx,
        monitor_factory=monitor_for,
        hasher=FileHasher(),
        gate=gate,
        path_guard=path_guard,
        session_info=sessions,
    )


@dataclass(frozen=True, slots=True)
class _Startup:
    """Everything the service takes from `config.toml`, derived from ONE read of the file.

    Why one read: the NT6 server host, the policy settings and the DoT decision used to come from three separate
    reads, so a file replaced in between could mix two versions (for example the new server host with the old DoT
    mode). One snapshot cannot disagree with itself.

    - `config`: what the policy modules use (the lenient result, or the defaults when the file was rejected or its
      strategy is unknown);
    - `dot_config` and `dot_error`: what the DNS upstream uses; a code means "fail closed" (never clear text);
    - `server_host`: the validated host name of `server_url` (only when the file loaded), else None.

    Owner: SV-Client · Task: T-064
    """

    config: AgentConfig
    strategy: OfflinePolicyStrategy
    dot_config: AgentConfig
    dot_error: str | None
    server_host: str | None


# The classifier reads at most this much of a rejected config file. A real file is a few hundred bytes.
_CLASSIFY_LIMIT = 1 << 20  # 1 MiB


def _defaults_startup(dot_error: str | None) -> _Startup:
    defaults = AgentConfig()
    return _Startup(defaults, get_strategy(defaults.strategy), defaults, dot_error, None)


def _read_config_once(path: Path) -> tuple[bytes | None, bool]:
    """Read the file once: (bytes, True); (None, True) when it does not exist; (None, False) when it cannot be read.

    At most `_CLASSIFY_LIMIT` + 1 bytes are read: more than the loader's own limit, so a rejected big file can still
    be classified, and a file over this limit is recognised as "too big to classify" by its length.
    """
    try:
        with path.open("rb") as handle:
            return handle.read(_CLASSIFY_LIMIT + 1), True
    except FileNotFoundError:
        return None, True
    except OSError:
        return None, False


_CONFIG_READ_TRIES = 3  # the whole read, not the retries: three tries in total
_CONFIG_READ_PAUSE = 0.3  # seconds between two tries


def _pause(seconds: float) -> None:
    """The real wait between two read attempts (a module function so a test can replace it)."""
    time.sleep(seconds)


def _read_config_with_retry(path: Path, sleep: Callable[[float], None]) -> tuple[bytes | None, bool]:
    """`_read_config_once`, tried up to `_CONFIG_READ_TRIES` times when the file cannot be read.

    Why: a read error is often brief on Windows (an antivirus scan holds the file, the installer is still writing
    it, a sharing violation). Failing DNS closed for that would cut every such install off the network. Only after
    every try failed is the file "unreadable". A missing file is not an error and is never retried.
    """
    for attempt in range(_CONFIG_READ_TRIES):
        raw, readable = _read_config_once(path)
        if readable:
            return raw, True
        if attempt < _CONFIG_READ_TRIES - 1:
            sleep(_CONFIG_READ_PAUSE)  # no pause after the last try: there is nothing left to wait for
    return None, False


def _load_startup(data_dir: Path, *, sleep: Callable[[float], None] | None = None) -> _Startup:
    """Read `config.toml` ONCE and derive the policy settings, the DoT decision and the OGK server host from it.

    The DoT decision keeps today's two cases, so that a typo in a strict pin can never silently give clear text:
    - the file parsed and only the DoT keys are bad (or a DoT-looking key is mistyped): `parse_config_lenient` says
      so with its second value, and the base settings (child, server, strategy) are kept;
    - the file was rejected as a whole (unreadable, not TOML, a base error, an unknown key): then we cannot know
      what the parent meant for DoT, so `_config_may_hold_dot_settings` looks at the raw bytes, and a file that may
      hold DoT settings fails closed. Every other config error keeps today's behaviour (defaults).

    Known consequence (accepted): a file with valid DoT settings AND a bad base value (for example a bad
    `strategy`) also fails closed, because the whole file is rejected.

    A read error is tried up to three times with a short pause (`sleep` is injectable so tests do not wait)
    before the file counts as unreadable; see `_read_config_with_retry`.

    Owner: SV-Client · Task: T-064
    """
    raw, readable = _read_config_with_retry(data_dir / "config.toml", sleep if sleep is not None else _pause)
    if raw is None:
        if readable:
            return _defaults_startup(None)  # no file at all: today's behaviour, defaults and plain DNS
        log.warning("config_load_failed", code="config_unreadable")
        return _defaults_startup("config_unreadable")  # cannot read it, cannot classify it: fail closed
    try:
        config, dot_error = parse_config_lenient(raw)
    except ConfigError as exc:
        return _rejected_startup(exc.code, raw)
    except ValueError:
        return _rejected_startup("config_bad_value", raw)
    if dot_error is not None:
        log.warning("config_load_failed", code=dot_error)  # the DoT keys were reset, the rest is kept
    host = server_url_host(config.server_url)
    try:
        return _Startup(config, get_strategy(config.strategy), config, dot_error, host)
    except ValueError:
        log.warning("config_load_failed", code="config_bad_value")  # an unknown strategy name: policy defaults
        defaults = AgentConfig()
        return _Startup(defaults, get_strategy(defaults.strategy), config, dot_error, host)


def _rejected_startup(code: str, raw: bytes) -> _Startup:
    """The whole file was rejected: defaults for everything, and fail closed only if it may have held DoT settings."""
    log.warning("config_load_failed", code=code)
    return _defaults_startup(code if _config_may_hold_dot_settings(raw) else None)


def _decode_config_text(raw: bytes) -> tuple[str, bool]:
    """Turn the file's bytes into text; the flag is True when the decoding was exact (UTF-8 or UTF-16 with a BOM).

    A Windows editor or a PowerShell `>` redirect may save the file as UTF-16, which the real loader rejects, so we
    must still be able to read it here. Latin-1 never fails: it is the last resort and is NOT exact.
    """
    try:
        return raw.decode("utf-8-sig"), True  # utf-8-sig also drops a UTF-8 byte-order mark
    except UnicodeDecodeError:
        pass
    if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        try:
            return raw.decode("utf-16"), True
        except UnicodeDecodeError:
            pass
    return raw.decode("latin-1"), False


def _has_dot_like_key(data: dict[str, object]) -> bool:
    """True if any key, at any table level (also inside arrays of tables), looks like a DoT setting."""
    pending: list[object] = [data]  # a list instead of recursion: a deeply nested file cannot overflow the stack
    while pending:
        node = pending.pop()
        if isinstance(node, dict):
            if any(is_dot_like_key(key) for key in node):
                return True
            pending.extend(node.values())
        elif isinstance(node, list):
            pending.extend(node)
    return False


def _text_mentions_dot(text: str) -> bool:
    """Last-resort search in the raw text of a file that is not valid TOML (or not cleanly decoded).

    We cannot see the keys, so we are strict: the text "dot" ANYWHERE (any case, `[dot]` headers, `dot . mode`,
    `"dot_mode"`), or a backslash escape inside a quoted key or table header (`"d\\u006ft_mode"`: TOML would turn
    it into `dot_mode`, and the letters "dot" are not in the file). NUL characters are removed first, so UTF-16
    text without a byte-order mark (every other byte is NUL) is found too.

    A malformed file whose text has no "dot" and no escaped key keeps the plain upstream, as before T-064.
    """
    plain = text.replace("\x00", "")
    if "dot" in plain.casefold():
        return True
    # An escape in a VALUE (after the "=") says nothing about the key; look only at what stands before the first "=".
    return any("\\" in line.split("=", 1)[0] and '"' in line.split("=", 1)[0] for line in plain.splitlines())


def _config_may_hold_dot_settings(raw: bytes) -> bool:
    """Used ONLY after the loader rejected the file: could these bytes have held DoT settings? (True = fail closed.)

    Why not a simple text search: the real loader rejects many files that still carry the parent's intent, so
    the question must be answered more carefully:
    - a different text encoding (UTF-16), a mistyped or upper-case key, a TOML escape inside a key name;
    - settings that sit beyond the loader's 64 KB limit (up to 1 MiB is read; a longer file cannot be ruled out).
    When the text parses as TOML we look at the KEYS only, so a value or comment that merely mentions "dot_mode"
    does not count. When it does not parse, `_text_mentions_dot` is deliberately broad.

    Owner: SV-Client · Task: T-064
    """
    if len(raw) > _CLASSIFY_LIMIT:
        return True  # the rest of the file was not read, so it cannot be ruled out
    text, exact = _decode_config_text(raw)
    if exact:
        try:
            data = tomllib.loads(text)
        except (ValueError, RecursionError):  # not valid TOML: fall through to the text search
            pass
        else:
            return _has_dot_like_key(data)
    return _text_mentions_dot(text)


def _pinned_keys(data_dir: Path) -> dict[str, Ed25519PublicKey]:
    """Read the same signing keys for policy and command verification."""
    try:
        return load_pinned_keys(data_dir / "keys.json")
    except (PinnedKeysError, RecursionError):
        log.warning("pinned_keys_load_failed", code="pinned_keys_unavailable")
        return {}


def _doh_blocker(platform: str, data_dir: Path) -> DohBlocker | None:
    """The firewall and browser-policy blocker the last removal has to undo (Windows only)."""
    if platform != "win32":
        return None
    from ogk_agent.platform.windows.firewall import WindowsDohBlocker

    return WindowsDohBlocker(data_dir=data_dir)


def _production_session_info(platform: str) -> SessionInfo:
    """Load Windows APIs only on the OS that supplies them."""
    if platform == "win32":
        from ogk_agent.platform.windows.session import WtsSessionInfo

        return WtsSessionInfo()
    from ogk_agent.platform.fake.session import FakeSessionInfo

    return FakeSessionInfo(active=None)


def _make_dev_tray(bus: EventBus, ctx: AgentContext, sessions: SessionInfo, platform: str) -> Module:
    """Keep the lock adapter outside the regular service startup path."""
    # A runtime import keeps the stand-in out of the frozen service import graph.
    tray_module = import_module("ogk_agent.service.dev_tray")

    if platform == "win32":
        from ogk_agent.platform.windows.lock import WindowsLocker

        locker = WindowsLocker()
        tray = tray_module.DevTrayStandIn(
            bus,
            sessions,
            locker,
            activity=locker.sample_activity,
            max_locks=tray_module.max_locks_from_environment(),
        )
        return cast(Module, tray_module.DevTrayModule(bus, ctx, tray))
    from ogk_agent.platform.fake.lock import FakeLocker

    tray = tray_module.DevTrayStandIn(bus, sessions, FakeLocker(), max_locks=tray_module.max_locks_from_environment())
    return cast(Module, tray_module.DevTrayModule(bus, ctx, tray))
