"""Compose event recording, authenticated sync, and verified commands.

Owner: SV-Client · Task: T-053
"""

from __future__ import annotations

import asyncio
import json
import sqlite3
import ssl
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from functools import partial
from importlib import import_module
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any, Protocol, cast
from urllib.parse import urlsplit
from uuid import UUID

import httpx
import structlog
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from ogk_core.domain.screen_time import Phase

from ogk_agent.modules.base import AgentContext, HealthReport, Module
from ogk_agent.modules.child_requests import ChildRequestService, Decision
from ogk_agent.modules.command_body import CommandBody
from ogk_agent.modules.command_channel import ChannelEndpoint, CommandChannel
from ogk_agent.modules.command_intake import Acknowledge, AckResult, CommandIntake
from ogk_agent.modules.command_registry import (
    Command,
    CommandNotApplied,
    CommandRegistry,
    DeprovisionCommand,
    GrantMinutesCommand,
    RequestDecidedCommand,
    ScopedLockCommand,
    bus_registry,
)
from ogk_agent.modules.command_verifier import CommandVerifier
from ogk_agent.modules.deprovision import Deprovisioner
from ogk_agent.modules.dns_guard.module import DnsGuard
from ogk_agent.modules.domain_query_usage import DomainQueryUsage
from ogk_agent.modules.event_recorder import EventRecorder
from ogk_agent.modules.policy_engine import PolicyEngine
from ogk_agent.modules.reporting_gate import ReportingGate
from ogk_agent.modules.rule_changes import RuleChangeRecorder
from ogk_agent.modules.screen_time import ScreenTimeMeter
from ogk_agent.modules.sync_client import HeartbeatStatus, SyncClient
from ogk_agent.platform.fake.secrets import FakeSecretStore
from ogk_agent.platform.ports import SecretStore
from ogk_agent.platform.session_signals import SessionInfo
from ogk_agent.service.bus_messages import CommandReceived
from ogk_agent.service.config import AgentConfig, ConfigError
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.gate import EnforcementGate
from ogk_agent.service.profile_requests import ProfileHooks, ProfileRequests
from ogk_agent.service.sync_api import InvalidResponse, SyncApi
from ogk_agent.service.sync_tls import make_client, make_tls_context
from ogk_agent.store.deprovision import DeprovisionStore
from ogk_agent.store.outbox import Outbox
from ogk_agent.store.profiles import ProfileStore
from ogk_agent.store.request_store import RequestStore
from ogk_agent.store.seen_commands import SeenCommands
from ogk_agent.store.tokens import TokenStore

log = structlog.get_logger()

_COMMAND_DRAIN_S = 0.5  # the same wait as the command channel gives its commands at shutdown
_RESUME_WAIT_S = 8.0  # under the Supervisor's start timeout


class MultiChildEngine(Protocol):
    """Protocol for Package C's multi-child `PolicyEngine`.

    Owner: SV-Client · Task: T-084
    """

    active_policy: Any

    @property
    def active_child(self) -> str | None: ...

    def children(self) -> frozenset[str]: ...

    def policy_versions(self) -> dict[str, int]: ...

    def add_child(self, child_id: str) -> None: ...

    async def remove_child(self, child_id: str) -> None: ...

    def flags(self) -> frozenset[str]: ...


class MultiChildMeter(Protocol):
    """Protocol for Package C's multi-child `ScreenTimeMeter`.

    Owner: SV-Client · Task: T-084
    """

    @property
    def active_child(self) -> str | None: ...

    async def grant_minutes(self, child_id: str, cmd_id: str, minutes: int) -> int: ...

    async def unlock_child(self, child_id: str, minutes: int) -> int | None: ...

    def clear_usage(self, child_id: str | None = None) -> None: ...

    def forget_child(self, child_id: str) -> None: ...

    def snapshot(self) -> Mapping[str, object]: ...

    def budget_usage(self) -> Mapping[str, int]: ...

    def set_usage_sink(self, sink: Any) -> None: ...


@dataclass(frozen=True, slots=True)
class MultiChildWiring:
    """Small integration object that enables multi-profile wiring without breaking single-child mode.

    Owner: SV-Client · Task: T-084
    """

    engine: MultiChildEngine
    meter: MultiChildMeter
    profiles: ProfileStore
    tombstone: DeprovisionStore
    refresh_profile: Callable[[], None] | None = None
    on_last_profile_removed: Callable[[], Awaitable[None]] | None = None
    bound_children: Callable[[], frozenset[str]] | None = None  # default: everyone in profiles.json
    accepts: Callable[[str], bool] | None = None  # False while (or after) a child is removed
    mark_erased: Callable[[str], None] | None = None
    identity_current: Callable[[], bool] | None = None
    session_child: Callable[[int], str | None] | None = None
    settling: Callable[[], bool] | None = None  # True while it is being found out who is at the PC
    legacy_child: str | None = None

    def bound(self) -> frozenset[str]:
        return (self.bound_children or self.profiles.children)()


class ConnectedResources(Module):
    """Open resources on the agent thread and close them after their users stop.

    Owner: SV-Client · Task: T-053
    """

    name = "connected_resources"

    def __init__(
        self,
        bus: EventBus,
        ctx: AgentContext,
        *,
        platform: str,
        outbox: Outbox | None,
        deprovisioner: Deprovisioner | None = None,
    ) -> None:
        super().__init__(bus, ctx)
        self.platform, self._outbox = platform, outbox
        self._deprovisioner = deprovisioner
        self._resume: asyncio.Task[None] | None = None
        self._acl_code: str | None = None
        self.client: httpx.AsyncClient | None = None
        self.api: SyncApi | None = None

    async def start(self) -> None:
        if self.platform == "win32":
            from ogk_agent.platform.windows.secrets import check_secrets_folder_acl

            self._acl_code = check_secrets_folder_acl(self.ctx.data_dir / "secrets")
            if self._acl_code is not None:
                log.warning("secrets_health", code=self._acl_code)
        if self._outbox is not None:
            try:
                self._outbox.open()
            except (sqlite3.Error, OSError):
                # Local enforcement can start while later writes retry opening the queue.
                log.warning("outbox_open_failed", code="outbox_unavailable")
        if self._deprovisioner is not None:
            # Waited for before enforcement starts, but a slow Windows clean-up must not exceed
            # the Supervisor's start timeout; it then finishes on its own.
            self._resume = asyncio.create_task(self._resume_removals(self._deprovisioner))
            await asyncio.wait({self._resume}, timeout=_RESUME_WAIT_S)

    async def _resume_removals(self, deprovisioner: Deprovisioner) -> None:
        try:
            await deprovisioner.resume_pending()
        except Exception as error:  # the tombstone stays: the next delivery or start retries
            log.warning("deprovision_resume_failed", error_type=type(error).__name__)

    async def stop(self) -> None:
        if self._resume is not None:
            self._resume.cancel()
            await asyncio.gather(self._resume, return_exceptions=True)
        try:
            if self.api is not None:
                await self.api.wait_for_refresh()
        finally:
            try:
                if self.client is not None:
                    await self.client.aclose()
            finally:
                if self._outbox is not None:
                    self._outbox.close()

    async def health(self) -> HealthReport:
        # Restarting the agent's clients cannot repair folder permissions.
        return HealthReport(ok=True, code=self._acl_code or "ok")


def command_url(config: AgentConfig) -> str:
    """Use the same server origin as sync, with the command endpoint's fixed path."""
    parts = urlsplit(config.server_url or "")
    if parts.scheme == "https":
        return f"wss://{parts.netloc}/api/v1/ws/agent"
    if parts.scheme == "http" and config.allow_insecure_dev and parts.hostname in {"127.0.0.1", "localhost", "::1"}:
        return f"ws://{parts.netloc}/api/v1/ws/agent"
    raise ConfigError("config_bad_value")


def make_transport(config: AgentConfig, agent_version: str) -> tuple[httpx.AsyncClient, ssl.SSLContext | None]:
    """Create the HTTP client and the WebSocket context, each with its own pin-checking context.

    Two contexts, because the WebSocket upgrade needs HTTP/1.1 while the HTTP client may use HTTP/2.
    Both check the same pins in the handshake, before any request or token is written.
    """
    client = make_client(config, agent_version)
    context = make_tls_context(config) if command_url(config).startswith("wss:") else None
    if context is not None:
        context.set_alpn_protocols(["http/1.1"])
    return client, context


def _secret_store(folder: Path, platform: str) -> SecretStore:
    if platform == "win32":
        from ogk_agent.platform.windows.secrets import DpapiSecretStore

        return DpapiSecretStore(folder)
    try:
        # The development file store is available only from a source checkout.
        module = import_module("devkit.provision")
    except ImportError:
        return FakeSecretStore()
    return cast(SecretStore, module.DevFileSecretStore(folder))


def _agent_version() -> str:
    try:
        return version("ogk-agent")
    except PackageNotFoundError:
        return "0.1.0"


def build_connected_modules(
    bus: EventBus,
    ctx: AgentContext,
    config: AgentConfig,
    *,
    platform: str,
    keys: dict[str, Ed25519PublicKey],
    meter: ScreenTimeMeter,
    engine: PolicyEngine,
    gate: EnforcementGate,
    secrets: SecretStore | None,
    dns_guard: DnsGuard | None = None,
    sessions: SessionInfo | None = None,
    multi: MultiChildWiring | None = None,
    removal: MultiChildWiring | None = None,
    rule_history: RuleChangeRecorder | None = None,
) -> tuple[list[Module], list[Module]]:
    """Start resources first, then requests and recording, before policy, tray, and network commands.

    `multi` is set on a shared PC. `removal` is set on every paired PC, so that a one-child PC
    can be deprovisioned too.

    Owner: SV-Client · Task: T-100, T-084
    """
    device_id, child_id = config.device_id, config.child_id
    removal = removal or multi
    if not device_id or (not child_id and multi is None):
        return _unbound_modules(bus, ctx, child_id, platform, multi, removal), []
    outbox = Outbox(ctx.data_dir / "outbox.sqlite3", clock=ctx.clock.monotonic, open_immediately=False)
    resources = ConnectedResources(bus, ctx, platform=platform, outbox=outbox)
    recorder = _make_recorder(bus, ctx, outbox, config, meter, multi, removal)
    identity = removal.identity_current if removal is not None else None
    domain_usage = _wire_domain_usage(dns_guard, recorder, sessions, identity) if dns_guard is not None else None
    early: list[Module] = [resources, recorder, *([domain_usage] if domain_usage is not None else [])]
    agent_version = _agent_version()
    tls_context = _connect_api(resources, config, keys, secrets, agent_version)
    api = resources.api
    requests = _child_requests(bus, ctx, child_id, api, multi, removal)
    early.append(requests)
    deprovisioner = _make_deprovisioner(ctx, outbox, requests, removal, domain_usage, rule_history)
    resources._deprovisioner = deprovisioner
    if api is None:
        return early, []
    intake = _make_intake(
        config, keys, api, gate, engine, outbox, meter, requests, domain_usage, multi, deprovisioner, rule_history
    )
    channel = _make_channel(bus, ctx, config, tls_context, agent_version, api, intake)
    sync = _make_sync(bus, ctx, outbox, api, device_id, agent_version, meter, engine, channel, intake, multi)
    return early, [sync, channel, *_profile_requests(bus, ctx, api, device_id, multi, sync)]


def _profile_requests(
    bus: EventBus,
    ctx: AgentContext,
    api: SyncApi,
    device_id: str,
    multi: MultiChildWiring | None,
    sync: SyncClient,
) -> list[Module]:
    """Let an Administrator add a child while the service runs (`setup add-child`), on a PC paired by code.

    Owner: SV-Client · Task: T-109
    """

    if multi is None:
        return []

    def refresh() -> None:
        if multi.refresh_profile is not None:
            multi.refresh_profile()
        sync.request_policy_refresh()

    hooks = ProfileHooks(
        add_child=multi.engine.add_child,
        removal_pending=multi.tombstone.list,
        refresh=refresh,
        expect_more=sync.expect_more_children,
    )
    return [ProfileRequests(bus, ctx, api=api, device_id=device_id, profiles=multi.profiles, hooks=hooks)]


def _make_recorder(
    bus: EventBus,
    ctx: AgentContext,
    outbox: Outbox,
    config: AgentConfig,
    meter: ScreenTimeMeter,
    multi: MultiChildWiring | None,
    removal: MultiChildWiring | None,
) -> EventRecorder:
    """On a shared PC the recorder has no child of its own: each event names one."""
    recorder = EventRecorder(
        bus,
        ctx,
        outbox,
        device_id=config.device_id,
        child_id=None if multi is not None else config.child_id,
        accepts=removal.accepts if removal is not None else None,
    )
    meter.set_usage_sink(recorder.record_usage)  # closed hourly buckets become `app_stop` rows (T-103)
    return recorder


def _make_deprovisioner(
    ctx: AgentContext,
    outbox: Outbox,
    requests: ChildRequestService,
    multi: MultiChildWiring | None,
    domain_usage: DomainQueryUsage | None,
    rule_history: RuleChangeRecorder | None,
) -> Deprovisioner | None:
    if multi is None:
        return None
    return Deprovisioner(
        data_dir=ctx.data_dir,
        profiles=multi.profiles,
        tombstone=multi.tombstone,
        outbox=outbox,
        engine=multi.engine,
        meter=multi.meter,
        clear_requests=requests.clear,
        now=ctx.trusted_time.now,
        refresh_profile=multi.refresh_profile,
        on_last_profile_removed=multi.on_last_profile_removed,
        mark_erased=multi.mark_erased,
        discard_usage=domain_usage.discard if domain_usage is not None else None,
        legacy_child=multi.legacy_child,
        tray_session_of=requests.session_of,
        wait_for_rule_write=rule_history.wait_for_write if rule_history is not None else None,
    )


def _unbound_modules(
    bus: EventBus,
    ctx: AgentContext,
    child_id: str | None,
    platform: str,
    multi: MultiChildWiring | None = None,
    removal: MultiChildWiring | None = None,
) -> list[Module]:
    """Answer local requests and keep the Windows secrets-folder health check.

    Owner: SV-Client · Task: T-100
    """
    modules: list[Module] = []
    if platform == "win32":
        modules.append(ConnectedResources(bus, ctx, platform=platform, outbox=None))
    modules.append(_child_requests(bus, ctx, child_id, api=None, multi=multi, removal=removal))
    return modules


def _child_requests(
    bus: EventBus,
    ctx: AgentContext,
    child_id: str | None,
    api: SyncApi | None,
    multi: MultiChildWiring | None = None,
    removal: MultiChildWiring | None = None,
) -> ChildRequestService:
    """Keep the request handler available even when the PC cannot send requests.

    Owner: SV-Client · Task: T-100, T-084
    """
    accepts = removal.accepts if removal is not None else None
    store = RequestStore(ctx.data_dir / "requests.json")
    if multi is not None:
        return ChildRequestService(
            bus,
            ctx,
            store,
            child_id=None,
            bound_children=multi.bound,
            accepts=accepts,
            session_child=multi.session_child,
            active_child=lambda: multi.engine.active_child,
            api=api,
        )
    return ChildRequestService(bus, ctx, store, child_id=child_id, accepts=accepts, api=api)


def _connect_api(
    resources: ConnectedResources,
    config: AgentConfig,
    keys: dict[str, Ed25519PublicKey],
    secrets: SecretStore | None,
    agent_version: str,
) -> ssl.SSLContext | None:
    """Let sync, commands and child requests share the same authenticated client.

    Owner: SV-Client · Task: T-100
    """
    if not config.server_url or not keys:
        return None
    try:
        client, tls_context = make_transport(config, agent_version)
    except (ConfigError, OSError, httpx.InvalidURL):
        log.warning("sync_setup_failed", code="sync_tls_unavailable")
        return None
    store = secrets if secrets is not None else _secret_store(resources.ctx.data_dir / "secrets", resources.platform)
    resources.client, resources.api = client, SyncApi(client, TokenStore(store))
    return tls_context


def _wire_domain_usage(
    guard: DnsGuard,
    recorder: EventRecorder,
    sessions: SessionInfo | None,
    identity_current: Callable[[], bool] | None = None,
) -> DomainQueryUsage:
    # Reverse shutdown stops DNS first, then flushes the tally while the outbox is still open.
    bus, ctx = recorder.bus, recorder.ctx
    gate = ReportingGate(bus, ctx.clock.monotonic, session_info=sessions, identity_current=identity_current)
    usage = DomainQueryUsage(bus, ctx, gate, recorder.record_domain_usage)
    guard.set_query_observer(usage.observe, usage.admit)
    return usage


def _make_intake(
    config: AgentConfig,
    keys: dict[str, Ed25519PublicKey],
    api: SyncApi,
    gate: EnforcementGate,
    engine: PolicyEngine,
    outbox: Outbox,
    meter: ScreenTimeMeter,
    requests: ChildRequestService,
    domain_usage: DomainQueryUsage | None,
    multi: MultiChildWiring | None = None,
    deprovisioner: Deprovisioner | None = None,
    rule_history: RuleChangeRecorder | None = None,
) -> CommandIntake:
    """Connect verified commands to the modules they affect.

    Owner: SV-Client · Task: T-100, T-084
    """
    assert config.device_id is not None  # Only an enrolled PC receives commands.
    registry = _command_registry(meter, requests, outbox, domain_usage, multi, deprovisioner)
    seen = SeenCommands(requests.ctx.data_dir / "seen_commands.json", requests.ctx.trusted_time.now)
    verifier = CommandVerifier(
        keys,
        device_id=config.device_id,
        trusted_time=requests.ctx.trusted_time,
        seen=seen,
        knows_kind=registry.knows,
        child_id=config.child_id if multi is None else None,
        bound_children=multi.bound if multi is not None else None,
    )
    return CommandIntake(
        verifier=verifier,
        seen=seen,
        registry=registry,
        acknowledge=_acknowledger(api),
        refusal=partial(_refusal, gate, engine),
        refusal_for_command=partial(_multi_refusal, gate, multi) if multi is not None else None,
        on_not_applied=requests.mark_not_applied,
        belongs_to=requests.belongs_to if multi is not None else None,
        on_applied=rule_history.record_command if rule_history is not None else None,
    )


def _refusal(gate: EnforcementGate, engine: PolicyEngine, kind: str) -> str | None:
    """Allow housekeeping and request decisions while the tray is away.

    Owner: SV-Client · Task: T-100
    """
    if kind in ("refresh_policy", "purge", "request_decided", "deprovision"):
        return None
    if not gate.is_open:
        return "gate_closed"
    return "no_policy" if engine.active_policy is None else None


def _multi_refusal(gate: EnforcementGate, multi: MultiChildWiring, command: CommandBody) -> str | None:
    """A command for a child who is away needs no tray; one for the child at the PC does.

    Minutes that arrive while a child signs out or in are kept: a refusal would close his request
    for good. The meter leaves a child first and meets him first, so it says who is there.

    Owner: SV-Client · Task: T-084
    """
    if command.kind in ("refresh_policy", "purge", "request_decided", "deprovision"):
        return None
    if command.kind == "add_minutes":
        settling = multi.settling is not None and multi.settling()
        if settling or command.child_id != multi.meter.active_child:
            return None
    elif command.kind in ("lock", "unlock") and command.child_id != multi.engine.active_child:
        return None
    if not gate.is_open:
        return "gate_closed"
    return "no_policy" if multi.engine.active_policy is None else None


def _command_registry(
    meter: ScreenTimeMeter,
    requests: ChildRequestService,
    outbox: Outbox,
    domain_usage: DomainQueryUsage | None,
    multi: MultiChildWiring | None = None,
    deprovisioner: Deprovisioner | None = None,
) -> CommandRegistry:
    """Give the registry the handlers that must finish before an acknowledgement.

    Owner: SV-Client · Task: T-100, T-084
    """
    bus = requests.bus
    if multi is not None:
        return _multi_command_registry(bus, meter, requests, outbox, domain_usage, multi, deprovisioner)
    removal_commands = [] if deprovisioner is None else [DeprovisionCommand(deprovisioner.deprovision)]

    async def clear_local_data() -> None:
        outbox.clear()  # If clearing fails, leave the ledgers in place.
        if domain_usage is not None:
            domain_usage.discard()
        meter.clear_usage()
        await requests.clear()  # last: nothing may run between the three steps above

    async def grant(_child_id: str, cmd_id: str, minutes: int) -> int:
        return await meter.apply_request_minutes(cmd_id, minutes)

    direct = [*_request_commands(requests, grant, announce_on=bus), *_lock_commands(bus, meter), *removal_commands]
    return bus_registry(bus, clear_outbox=clear_local_data, direct=direct)


def _multi_command_registry(
    bus: EventBus,
    meter: ScreenTimeMeter,
    requests: ChildRequestService,
    outbox: Outbox,
    domain_usage: DomainQueryUsage | None,
    multi: MultiChildWiring,
    deprovisioner: Deprovisioner | None,
) -> CommandRegistry:
    """Build the command registry for several children (scoped purge, grant_minutes, lock/unlock, deprovision).

    Owner: SV-Client · Task: T-084
    """

    async def clear_child_data(child_id: str | None) -> None:
        if child_id is None:
            raise CommandNotApplied("wrong_child")
        if domain_usage is not None:
            domain_usage.discard(child_id)
        outbox.clear_child(child_id)
        multi.meter.clear_usage(child_id)
        await requests.clear(child_id)

    direct: list[Command] = [
        *_request_commands(requests, multi.meter.grant_minutes),
        *_lock_commands(bus, meter, multi),
    ]
    if deprovisioner is not None:
        direct.append(DeprovisionCommand(deprovisioner.deprovision))
    return bus_registry(bus, clear_outbox=clear_child_data, direct=direct)


def _lock_commands(
    bus: EventBus, meter: ScreenTimeMeter, multi: MultiChildWiring | None = None
) -> tuple[ScopedLockCommand, ScopedLockCommand]:
    """Use the active meter or the away child's saved ledger, depending on who is at the PC.

    Owner: SV-Client · Task: T-075
    """
    active_child = None if multi is None else lambda: multi.engine.active_child
    absent = None if multi is None else multi.meter.unlock_child

    async def apply(event: CommandReceived) -> int | None:
        return await meter.apply_lock_command(event)

    return (
        ScopedLockCommand("lock", bus, active_child=active_child, apply=apply),
        ScopedLockCommand("unlock", bus, active_child=active_child, absent=absent, apply=apply),
    )


def _request_commands(
    requests: ChildRequestService,
    grant: Callable[[str, str, int], Awaitable[int]],
    *,
    announce_on: EventBus | None = None,
) -> tuple[RequestDecidedCommand, GrantMinutesCommand]:
    """Credit the ledger and save the request decision before reporting the granted minutes.

    Owner: SV-Client · Task: T-075
    """

    async def decide(eid: str, decision: Decision, reason_code: str) -> None:
        await requests.decide(eid, decision, reason_code=reason_code)

    one_grant = asyncio.Lock()  # Only one grant for a request may pass the checks below.

    async def grant_minutes(child_id: str, cmd_id: str, minutes: int, eid: str | None) -> int:
        async with one_grant:
            if eid is not None and not requests.belongs_to(eid, child_id):
                raise CommandNotApplied("wrong_child")
            if eid is not None and not requests.accepts_minutes(eid):
                raise CommandNotApplied("not_applied")
            granted = await grant(child_id, cmd_id, minutes)
            if granted <= 0:
                if eid is not None:
                    await requests.mark_not_applied(eid)
                raise CommandNotApplied("not_applied")
            if eid is not None:
                await requests.decide(eid, "approved", minutes=granted)
            elif announce_on is not None:
                await announce_on.publish(
                    CommandReceived(
                        cmd_id, "add_minutes", {"minutes": minutes}, child_id=child_id, already_applied=True
                    )
                )
            return granted

    return RequestDecidedCommand(decide, requests.belongs_to), GrantMinutesCommand(grant_minutes)


def _acknowledger(api: SyncApi) -> Acknowledge:
    """Use the authenticated client for the command acknowledgement.

    Owner: SV-Client · Task: T-100
    """

    async def acknowledge(cmd_id: str, result: AckResult, code: str) -> None:
        body = json.dumps({"result": result, "code": code}).encode("utf-8")
        status, _ = await api.request("POST", f"/commands/{cmd_id}/ack", limit=2048, content=body)
        if not 200 <= status < 300:
            raise InvalidResponse("command_ack_status")

    return acknowledge


def _make_channel(
    bus: EventBus,
    ctx: AgentContext,
    config: AgentConfig,
    tls_context: ssl.SSLContext | None,
    agent_version: str,
    api: SyncApi,
    intake: CommandIntake,
) -> CommandChannel:
    async def access() -> str:
        return (await api.access()).value

    endpoint = ChannelEndpoint(command_url(config), tls_context, access, agent_version)
    return CommandChannel(bus, ctx, intake=intake, endpoint=endpoint)


def _heartbeat_status(
    meter: ScreenTimeMeter, engine: PolicyEngine, multi: MultiChildWiring | None = None
) -> HeartbeatStatus:
    snapshot = meter.snapshot()
    active = multi.engine.active_child if multi is not None else None
    if multi is not None and multi.identity_current is not None and not multi.identity_current():
        active = None  # whose numbers these are is not confirmed yet
    # With nobody to count for, no tray is being waited for.
    visible = snapshot["gate_open"] or (multi is not None and active is None)
    flags = frozenset(cast(list[str], snapshot["flags"])) | engine.flags()
    if not visible:
        flags |= {"tray_unavailable"}
    if multi is not None:
        if active is None:
            versions = multi.engine.policy_versions()
            return HeartbeatStatus(Phase.IDLE.value, 0, {}, 0, flags, policy_versions=versions)
        versions = multi.engine.policy_versions()
        active_ver = versions.get(active, 0)
        return HeartbeatStatus(
            cast(str, snapshot["phase"]) if visible else "SUSPENDED_NO_UI",
            min(86_400, cast(int, snapshot["used_sec"])),
            meter.budget_usage(),
            active_ver,
            flags,
            active_child_id=active,
            policy_versions=versions,
        )
    return HeartbeatStatus(
        cast(str, snapshot["phase"]) if visible else "SUSPENDED_NO_UI",
        min(86_400, cast(int, snapshot["used_sec"])),
        meter.budget_usage(),
        cast(int, snapshot["policy_version"]),
        flags,
    )


def _make_sync(
    bus: EventBus,
    ctx: AgentContext,
    outbox: Outbox,
    api: SyncApi,
    device_id: str,
    agent_version: str,
    meter: ScreenTimeMeter,
    engine: PolicyEngine,
    channel: CommandChannel,
    intake: CommandIntake,
    multi: MultiChildWiring | None = None,
) -> SyncClient:
    sync = SyncClient(
        bus,
        ctx,
        api,
        outbox,
        device_id=UUID(device_id),
        agent_version=agent_version,
        status=lambda: _heartbeat_status(meter, engine, multi),
        command_down=lambda: not channel.is_connected,
        handle_command=intake.handle,
        finish_commands=partial(intake.drain, _COMMAND_DRAIN_S),
    )

    async def refresh(event: CommandReceived) -> None:
        if event.kind == "refresh_policy":
            sync.request_policy_refresh()

    bus.subscribe(CommandReceived, refresh)
    return sync
