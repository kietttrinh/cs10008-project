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
import contextlib
import os
import subprocess
import sys
import threading
from collections.abc import Callable, Sequence
from importlib import import_module
from pathlib import Path
from typing import cast

import structlog
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from ogk_core.domain.clock import Clock, TrustedTime
from ogk_core.domain.offline import OfflinePolicyStrategy, get_strategy

from ogk_agent.modules.base import AgentContext, Module
from ogk_agent.modules.dns_config import (
    BACKUP_FILENAME,
    DnsBackup,
    DnsConfigModule,
    select_upstreams,
    static_upstreams,
)
from ogk_agent.modules.dns_guard.module import DnsGuard
from ogk_agent.modules.dns_guard.pipeline import UdpUpstream
from ogk_agent.modules.event_recorder import make_dns_block_publisher
from ogk_agent.modules.policy_engine import PolicyEngine
from ogk_agent.modules.policy_verifier import PolicyVerifier
from ogk_agent.modules.rule_changes import RuleChangeRecorder
from ogk_agent.modules.screen_time import ScreenTimeMeter
from ogk_agent.platform.ports import SecretStore, SystemDnsConfigurator
from ogk_agent.platform.session_signals import SessionInfo
from ogk_agent.platform.system_clock import SystemClock
from ogk_agent.service.bus_messages import PolicyActivated, SessionChanged, TrayConnected, TrayLost
from ogk_agent.service.config import AgentConfig, ConfigError, load_config
from ogk_agent.service.connected_wiring import build_connected_modules
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.gate import EnforcementGate
from ogk_agent.service.logging_setup import configure_logging
from ogk_agent.service.paths import service_data_dir
from ogk_agent.service.resources import dev_tray_available, find_doh_endpoints, find_nt6_allowlist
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
) -> Agent:
    """Build the production modules around one bus and enforcement gate."""
    platform = sys.platform if platform is None else platform
    data_dir = service_data_dir(platform=platform)
    configure_logging(data_dir)
    exempt_domains = tuple(sorted(find_nt6_allowlist(data_dir)))
    sessions = _production_session_info(platform)
    stand_in = dev_tray and dev_tray_available()
    if stand_in:
        sessions = _demo_sessions(sessions)
    gate = EnforcementGate(session_info=sessions)

    bus, ctx = _build_context(data_dir, SystemClock())
    gate.attach(bus)  # first subscriber: the gate is up to date before any module reacts
    config, strategy = _runtime_config(data_dir)
    keys = _pinned_keys(data_dir)
    verifier = PolicyVerifier(keys, config.child_id) if config.child_id and keys else None
    modules, meter, engine = _build_policy_modules(
        bus, ctx, gate, sessions, exempt_domains, platform, (config, strategy), verifier
    )
    early, connected = build_connected_modules(
        bus, ctx, config, platform=platform, keys=keys, meter=meter, engine=engine, gate=gate, secrets=secret_store
    )
    if platform == "win32":
        modules.extend(_build_dns_modules(bus, ctx, gate, exempt_domains, dns_configurator))
    if stand_in:
        early.insert(0, _make_dev_tray(bus, ctx, sessions, platform))
    elif platform == "win32":
        modules += build_tray_modules(
            bus,
            ctx,
            gate,
            sessions=sessions,
            status=meter.snapshot,
            today=meter.today_rows,
            lock_mode=config.lock_mode,
            server=pipe_server(),
        )
    return Agent(bus, ctx, [*early, *modules, *connected])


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
    runtime: tuple[AgentConfig, OfflinePolicyStrategy],
    verifier: PolicyVerifier | None,
) -> tuple[list[Module], ScreenTimeMeter, PolicyEngine]:
    data_dir, (config, strategy) = ctx.data_dir, runtime
    engine = PolicyEngine(
        bus,
        ctx,
        verifier=verifier,
        child_id=config.child_id,
        cache=PolicyCache(data_dir / "policy.json"),
        strategy=strategy,
        standalone=config.standalone,
        exempt_domains=exempt_domains,
        fallback_block_suffixes=(),  # TODO(T-034): Load the fallback category catalog.
    )
    meter = ScreenTimeMeter(
        bus,
        ctx,
        gate=gate,
        store=StateStore(data_dir / "state.json"),
        effective_rules=engine.effective_rules,
        standalone=config.standalone,
        session_info=sessions,
        status_writer=StatusWriter(data_dir / "status.json"),
    )
    # Start the meter before the engine so it receives the cached policy.
    modules: list[Module] = [meter]
    app_guard = _app_guard_module(bus, ctx, gate, sessions, platform)
    if app_guard is not None:
        modules.append(app_guard)
    recorder = RuleChangeRecorder(bus, ctx, store=RuleChangeStore(data_dir / RULE_CHANGES_FILENAME))
    modules.extend((recorder, engine))
    return modules, meter, engine


def _build_dns_modules(
    bus: EventBus,
    ctx: AgentContext,
    gate: EnforcementGate,
    exempt_domains: Sequence[str],
    configurator: SystemDnsConfigurator | None,
) -> tuple[DnsGuard, DnsConfigModule]:
    if configurator is None:
        from ogk_agent.platform.windows.dns_config import WindowsDnsConfigurator

        configurator = WindowsDnsConfigurator()
    backup = DnsBackup(ctx.data_dir / BACKUP_FILENAME)
    try:
        # Same order as the adapter pass: hand-set DNS first, so a restart never falls back to DHCP.
        static = static_upstreams(backup.load() or [], configurator.adapters())
        servers = select_upstreams(configurator, static=static)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        # The first adapter pass can retry discovery. Until then, forwarding returns SERVFAIL.
        log.warning("dns_upstream_discovery_failed")
        servers = []
    upstream = UdpUpstream([(server, 53) for server in servers])

    def set_upstreams(servers: list[str]) -> None:
        # Replace the list so a query in progress can finish walking its old list.
        upstream.servers = [(server, 53) for server in servers]

    doh_hosts = [endpoint.host for endpoint in find_doh_endpoints(ctx.data_dir)]
    guard = DnsGuard(
        bus,
        ctx,
        upstream=upstream,
        allowlist=exempt_domains,
        doh_hosts=doh_hosts,
        on_block=make_dns_block_publisher(bus),
    )
    _bind_dns_gate(bus, gate, guard)
    dns_config = DnsConfigModule(
        bus,
        ctx,
        configurator=configurator,
        backup=backup,
        guard_health=guard.health,
        upstream_setter=set_upstreams,
    )
    return guard, dns_config


def _bind_dns_gate(bus: EventBus, gate: EnforcementGate, guard: DnsGuard) -> None:
    """Follow the same tray and session signals as the shared gate."""
    policy_active = False
    guard.set_enforcing(False)

    async def sync(event: object) -> None:
        nonlocal policy_active
        if isinstance(event, PolicyActivated):
            policy_active = True
        guard.set_enforcing(gate.is_open and policy_active)

    # The gate and guard register first, so the state and saved trie are ready here.
    for event_type in (TrayConnected, TrayLost, SessionChanged, PolicyActivated):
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


def _runtime_config(data_dir: Path) -> tuple[AgentConfig, OfflinePolicyStrategy]:
    """Use the same safe defaults for invalid settings and unknown strategies."""
    try:
        config = load_config(data_dir / "config.toml")
        return config, get_strategy(config.strategy)
    except ConfigError as exc:
        log.warning("config_load_failed", code=exc.code)
    except ValueError:
        log.warning("config_load_failed", code="config_bad_value")
    defaults = AgentConfig()
    return defaults, get_strategy(defaults.strategy)


def _pinned_keys(data_dir: Path) -> dict[str, Ed25519PublicKey]:
    """Read the same signing keys for policy and command verification."""
    try:
        return load_pinned_keys(data_dir / "keys.json")
    except (PinnedKeysError, RecursionError):
        log.warning("pinned_keys_load_failed", code="pinned_keys_unavailable")
        return {}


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
