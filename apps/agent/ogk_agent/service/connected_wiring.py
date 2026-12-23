"""Compose event recording, authenticated sync, and verified commands.

Owner: SV-Client · Task: T-053
"""

from __future__ import annotations

import json
import sqlite3
import ssl
from importlib import import_module
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import cast
from urllib.parse import urlsplit
from uuid import UUID

import httpx
import structlog
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from ogk_agent.modules.base import AgentContext, HealthReport, Module
from ogk_agent.modules.command_channel import ChannelEndpoint, CommandChannel
from ogk_agent.modules.command_intake import AckResult, CommandIntake
from ogk_agent.modules.command_registry import bus_registry
from ogk_agent.modules.command_verifier import CommandVerifier
from ogk_agent.modules.dns_guard.module import DnsGuard
from ogk_agent.modules.domain_query_usage import DomainQueryUsage
from ogk_agent.modules.event_recorder import EventRecorder
from ogk_agent.modules.policy_engine import PolicyEngine
from ogk_agent.modules.reporting_gate import ReportingGate
from ogk_agent.modules.screen_time import ScreenTimeMeter
from ogk_agent.modules.sync_client import HeartbeatStatus, SyncClient
from ogk_agent.platform.fake.secrets import FakeSecretStore
from ogk_agent.platform.ports import SecretStore
from ogk_agent.platform.session_signals import SessionInfo
from ogk_agent.service.bus_messages import CommandReceived
from ogk_agent.service.config import AgentConfig, ConfigError
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.gate import EnforcementGate
from ogk_agent.service.sync_api import InvalidResponse, SyncApi
from ogk_agent.service.sync_tls import make_client, make_tls_context
from ogk_agent.store.outbox import Outbox
from ogk_agent.store.seen_commands import SeenCommands
from ogk_agent.store.tokens import TokenStore

log = structlog.get_logger()


class ConnectedResources(Module):
    """Open resources on the agent thread and close them after their users stop.

    Owner: SV-Client · Task: T-053
    """

    name = "connected_resources"

    def __init__(self, bus: EventBus, ctx: AgentContext, *, platform: str, outbox: Outbox | None) -> None:
        super().__init__(bus, ctx)
        self._platform, self._outbox = platform, outbox
        self._acl_code: str | None = None
        self.client: httpx.AsyncClient | None = None
        self.api: SyncApi | None = None

    async def start(self) -> None:
        if self._platform == "win32":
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

    async def stop(self) -> None:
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
) -> tuple[list[Module], list[Module]]:
    """Place the recorder before policy activation and network users after enforcement."""
    device_id, child_id = config.device_id, config.child_id
    if not device_id or not child_id:
        return ([ConnectedResources(bus, ctx, platform=platform, outbox=None)] if platform == "win32" else []), []
    outbox = Outbox(ctx.data_dir / "outbox.sqlite3", clock=ctx.clock.monotonic, open_immediately=False)
    resources = ConnectedResources(bus, ctx, platform=platform, outbox=outbox)
    recorder = EventRecorder(bus, ctx, outbox, device_id=device_id, child_id=child_id)
    meter.set_usage_sink(recorder.record_usage)  # closed hourly buckets become `app_stop` rows (T-103)
    domain_usage = _wire_domain_usage(dns_guard, recorder, sessions) if dns_guard is not None else None
    early: list[Module] = [resources, recorder, *([domain_usage] if domain_usage is not None else [])]
    if not config.server_url or not keys:
        return early, []
    agent_version = _agent_version()
    try:
        client, tls_context = make_transport(config, agent_version)
    except (ConfigError, OSError, httpx.InvalidURL):
        log.warning("sync_setup_failed", code="sync_tls_unavailable")
        return early, []
    store = secrets if secrets is not None else _secret_store(ctx.data_dir / "secrets", platform)
    api = SyncApi(client, TokenStore(store))
    resources.client, resources.api = client, api
    intake = _make_intake(
        bus, ctx, device_id, keys, api, gate, engine, outbox, meter=meter, child_id=child_id, domain_usage=domain_usage
    )
    channel = _make_channel(bus, ctx, config, tls_context, agent_version, api, intake)
    sync = _make_sync(bus, ctx, outbox, api, device_id, agent_version, meter, engine, channel, intake)
    return early, [sync, channel]  # Reverse shutdown stops commands before they can reach a stopped sync client.


def _wire_domain_usage(guard: DnsGuard, recorder: EventRecorder, sessions: SessionInfo | None) -> DomainQueryUsage:
    # Reverse shutdown stops DNS first, then flushes the tally while the outbox is still open.
    bus, ctx = recorder.bus, recorder.ctx
    gate = ReportingGate(bus, ctx.clock.monotonic, session_info=sessions)
    usage = DomainQueryUsage(bus, ctx, gate, recorder.record_domain_usage)
    guard.set_query_observer(usage.observe, usage.admit)
    return usage


def _make_intake(
    bus: EventBus,
    ctx: AgentContext,
    device_id: str,
    keys: dict[str, Ed25519PublicKey],
    api: SyncApi,
    gate: EnforcementGate,
    engine: PolicyEngine,
    outbox: Outbox,
    *,
    meter: ScreenTimeMeter,
    child_id: str | None = None,
    domain_usage: DomainQueryUsage | None = None,
) -> CommandIntake:
    def clear_local_data() -> None:
        outbox.clear()  # If clearing fails, leave the ledgers in place.
        if domain_usage is not None:
            domain_usage.discard()
        meter.clear_usage()

    registry = bus_registry(bus, clear_outbox=clear_local_data)
    seen = SeenCommands(ctx.data_dir / "seen_commands.json", ctx.trusted_time.now)
    verifier = CommandVerifier(
        keys,
        device_id=device_id,
        trusted_time=ctx.trusted_time,
        seen=seen,
        knows_kind=registry.knows,
        child_id=child_id,
    )

    def refusal(kind: str) -> str | None:
        if kind in ("refresh_policy", "purge"):  # These commands must also work before enforcement starts.
            return None
        if not gate.is_open:
            return "gate_closed"
        return "no_policy" if engine.active_policy is None else None

    async def acknowledge(cmd_id: str, result: AckResult, code: str) -> None:
        body = json.dumps({"result": result, "code": code}).encode("utf-8")
        status, _ = await api.request("POST", f"/commands/{cmd_id}/ack", limit=2048, content=body)
        if not 200 <= status < 300:
            raise InvalidResponse("command_ack_status")

    return CommandIntake(verifier=verifier, seen=seen, registry=registry, acknowledge=acknowledge, refusal=refusal)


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


def _heartbeat_status(meter: ScreenTimeMeter, engine: PolicyEngine) -> HeartbeatStatus:
    snapshot = meter.snapshot()
    visible = snapshot["gate_open"]
    flags = frozenset(cast(list[str], snapshot["flags"])) | engine.flags()
    if not visible:
        flags |= {"tray_unavailable"}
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
) -> SyncClient:
    sync = SyncClient(
        bus,
        ctx,
        api,
        outbox,
        device_id=UUID(device_id),
        agent_version=agent_version,
        status=lambda: _heartbeat_status(meter, engine),
        command_down=lambda: not channel.is_connected,
        handle_command=intake.handle,
    )

    async def refresh(event: CommandReceived) -> None:
        if event.kind == "refresh_policy":
            sync.request_policy_refresh()

    bus.subscribe(CommandReceived, refresh)
    return sync
