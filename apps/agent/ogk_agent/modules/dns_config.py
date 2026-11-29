"""Keep Windows adapters on the local DNS proxy and preserve their original settings.

Owner: SV-Client · Task: T-031
"""

from __future__ import annotations

import asyncio
import ipaddress
import os
import socket
from collections.abc import Awaitable, Callable, Iterable, Sequence
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Literal

import psutil
import structlog
from pydantic import BaseModel, ConfigDict, TypeAdapter, ValidationError

from ogk_agent.modules.base import AgentContext, HealthReport, Module
from ogk_agent.platform.ports import AdapterDns, SystemDnsConfigurator
from ogk_agent.service.event_bus import EventBus
from ogk_agent.store.atomic import replace_with_retry

log = structlog.get_logger()
BACKUP_FILENAME = "dns_backup.json"
_LOOPBACK = {"ipv4": ("127.0.0.1",), "ipv6": ("::1",)}


class DnsBackupError(ValueError):
    """A saved copy could not be read safely, so leave it for inspection."""


class _SavedAdapter(BaseModel):
    """Keep only the fields needed to restore an adapter, even if it is now down."""

    model_config = ConfigDict(extra="forbid", strict=True)

    index: int
    alias: str
    family: Literal["ipv4", "ipv6"]
    dhcp: bool
    servers: tuple[str, ...]


_BACKUP_FORMAT = TypeAdapter(list[_SavedAdapter])


class DnsBackup:
    """Publish the whole backup at once so restore can never read a partial file."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def save_if_absent(self, adapters: Sequence[AdapterDns]) -> None:
        """Keep the first snapshot, including when another writer wins the race."""
        if self.load() is not None:
            return
        saved = [
            _SavedAdapter(index=a.index, alias=a.alias, family=a.family, dhcp=a.dhcp, servers=a.servers)
            for a in adapters
        ]
        with TemporaryDirectory(prefix=".dns-backup-", dir=self.path.parent) as directory:
            staging = Path(directory) / "staging"
            ready = Path(directory) / "ready"
            with staging.open("wb") as file:
                file.write(_BACKUP_FORMAT.dump_json(saved))
                file.flush()
                os.fsync(file.fileno())
            replace_with_retry(staging, ready)
            # A hard link publishes the finished file only if the destination is still free.
            try:
                self.path.hardlink_to(ready)
            except FileExistsError:
                self.load()

    def load(self) -> list[_SavedAdapter] | None:
        """Treat a missing file as no backup and report malformed or unreadable data."""
        try:
            data = self.path.read_bytes()
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise DnsBackupError("dns_backup_unreadable") from exc
        try:
            return _BACKUP_FORMAT.validate_json(data)
        except ValidationError as exc:
            raise DnsBackupError("dns_backup_corrupt") from exc


def restore_adapters(configurator: SystemDnsConfigurator, backup: DnsBackup) -> int:
    """Restore saved families that still exist, keeping the backup for future runs."""
    saved = backup.load()
    if saved is None:
        return 0
    current = {(a.index, a.alias, a.family) for a in configurator.adapters()}
    restored = 0
    skipped = 0
    try:
        for entry in saved:
            # An index can be reused for a different adapter after removal.
            if (entry.index, entry.alias, entry.family) not in current:
                skipped += 1
                continue
            if entry.dhcp or not entry.servers:
                # "Nothing configured" (an empty list set by hand, typical for a VPN adapter) is
                # restored by a reset too: setting an empty list is not possible, and skipping it
                # would leave the adapter on loopback with no guard behind it (seen on Windows 10).
                configurator.reset_to_dhcp(entry.index, entry.family)
            else:
                configurator.set_servers(entry.index, entry.family, entry.servers)
            restored += 1
    finally:
        configurator.flush()
    if skipped:
        log.info("dns_restore_skipped", count=skipped)
    return restored


def _local_addresses() -> list[str]:
    """Read every interface because a resolver on any local address could loop back."""
    return [
        address.address
        for addresses in psutil.net_if_addrs().values()
        for address in addresses
        if address.family in (socket.AF_INET, socket.AF_INET6)
    ]


def _ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Compare IPv6 addresses without a zone ID and unwrap mapped IPv4 addresses."""
    address = ipaddress.ip_address(value.partition("%")[0])
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def _remote_addresses(values: Iterable[str], own_addresses: Iterable[str]) -> list[str]:
    seen = {_ip(value) for value in own_addresses}
    servers = []
    for value in values:
        try:
            address = _ip(value)
        except ValueError:
            continue
        if address not in seen and not address.is_loopback and not address.is_unspecified:
            servers.append(value)
            seen.add(address)
    return servers


def select_upstreams(configurator: SystemDnsConfigurator, own_addresses: Iterable[str] | None = None) -> list[str]:
    """Prefer DHCP and use the same safety checks on the gateway fallback."""
    local = list(own_addresses) if own_addresses is not None else _local_addresses()
    return _remote_addresses(configurator.dhcp_upstreams(), local) or _remote_addresses(
        configurator.default_gateways(), local
    )


class DnsConfigModule(Module):
    """Recheck live adapter settings because new adapters may appear at any time."""

    name = "dns_config"

    def __init__(
        self,
        bus: EventBus,
        ctx: AgentContext,
        *,
        configurator: SystemDnsConfigurator,
        backup: DnsBackup,
        guard_health: Callable[[], Awaitable[HealthReport]],
        interval_sec: float = 30.0,
        upstream_setter: Callable[[list[str]], None],
        wait_interval: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        super().__init__(bus, ctx)
        self.configurator = configurator
        self.backup = backup
        self.guard_health = guard_health
        self.upstream_setter = upstream_setter
        self._interval_sec = interval_sec
        self._wait_interval = wait_interval
        self._loop_task: asyncio.Task[None] | None = None
        self._write_task: asyncio.Task[None] | None = None

    async def start(self) -> None:
        """Run the first check now so adapter setup need not wait a full interval."""
        if self._loop_task is not None:
            raise RuntimeError("dns_config_already_started")
        await self.reconcile_once()
        self._loop_task = asyncio.create_task(self._run(), name="dns-config")

    async def _run(self) -> None:
        while True:
            await self._wait_interval(self._interval_sec)
            await self.reconcile_once()

    async def stop(self) -> None:
        """Stop checking without restoring DNS, so a stopped guard fails closed."""
        if self._loop_task is not None:
            self._loop_task.cancel()
            await asyncio.gather(self._loop_task, return_exceptions=True)
            self._loop_task = None
        await self._wait_for_write()

    async def health(self) -> HealthReport:
        """Report drift so callers can see when an up adapter escaped loopback."""
        if self._loop_task is not None and self._loop_task.done():
            if not self._loop_task.cancelled():
                error = self._loop_task.exception()
                if isinstance(error, DnsBackupError):
                    return HealthReport(False, str(error))
            return HealthReport(False, "dns_config_failed")
        adapters = await asyncio.to_thread(self.configurator.adapters)
        if self._changes(adapters):
            return HealthReport(False, "adapter_drift")
        return HealthReport(True)

    async def reconcile_once(self) -> None:
        """Back up settings before any write and check the guard again after reading them."""
        await self._wait_for_write()
        if not (await self.guard_health()).ok:
            return
        try:
            changes, servers = await asyncio.to_thread(self._prepare)
        except DnsBackupError as exc:
            log.error("dns_backup_failed", code=str(exc))
            raise
        if not (await self.guard_health()).ok:
            return
        if changes:
            # Cancellation stops the next pass but cannot interrupt an OS write already in progress.
            self._write_task = asyncio.create_task(asyncio.to_thread(self._apply, changes))
            await self._wait_for_write()
        self.upstream_setter(servers)
        log.info("dns_upstreams", count=len(servers))

    async def _wait_for_write(self) -> None:
        """Let an in-flight write finish before another pass changes the same adapters."""
        write = self._write_task
        if write is not None:
            try:
                await asyncio.shield(write)
            finally:
                if write.done() and self._write_task is write:
                    self._write_task = None

    @staticmethod
    def _changes(adapters: Sequence[AdapterDns]) -> list[AdapterDns]:
        return [a for a in adapters if a.up and a.servers != _LOOPBACK[a.family]]

    def _prepare(self) -> tuple[list[AdapterDns], list[str]]:
        adapters = self.configurator.adapters()
        changes = self._changes(adapters)
        if changes:
            self.backup.save_if_absent(adapters)
        else:
            self.backup.load()
        return changes, select_upstreams(self.configurator)

    def _apply(self, changes: Sequence[AdapterDns]) -> None:
        changed = False
        try:
            for adapter in changes:
                self.configurator.set_servers(adapter.index, adapter.family, _LOOPBACK[adapter.family])
                changed = True
        finally:
            if changed:
                self.configurator.flush()

    def restore(self) -> int:
        """Use the same restore rules as the CLI when the service is stopped."""
        return restore_adapters(self.configurator, self.backup)
