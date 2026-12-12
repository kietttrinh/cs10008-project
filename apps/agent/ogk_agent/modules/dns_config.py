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


def _ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Compare IPv6 addresses without a zone ID and unwrap mapped IPv4 addresses."""
    address = ipaddress.ip_address(value.partition("%")[0])
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def _is_loopback(value: str) -> bool:
    """Say whether a server is our own proxy address (127.x, ::1); unreadable text is not."""
    try:
        return _ip(value).is_loopback
    except ValueError:
        return False


def _original_of(adapter: AdapterDns) -> _SavedAdapter:
    """Describe what restore must give back, never loopback.

    Loopback is what OGK itself writes. If it ever ended up in the backup, a restore would
    copy it back and leave the machine pointing at a proxy that is not running. An adapter
    that shows only loopback is therefore stored as "back to DHCP", which a reset can always
    do. Real servers listed next to a loopback one are kept.
    """
    real = tuple(server for server in adapter.servers if not _is_loopback(server))
    only_loopback = bool(adapter.servers) and not real
    return _SavedAdapter(
        index=adapter.index,
        alias=adapter.alias,
        family=adapter.family,
        dhcp=adapter.dhcp or only_loopback,
        servers=real,
    )


class DnsBackup:
    """Publish the whole backup at once so restore can never read a partial file."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def save_if_absent(self, adapters: Sequence[AdapterDns]) -> None:
        """Keep the first snapshot, including when another writer wins the race."""
        if self.load() is not None:
            return
        saved = [_original_of(adapter) for adapter in adapters]
        with TemporaryDirectory(prefix=".dns-backup-", dir=self.path.parent) as directory:
            ready = self._stage(saved, Path(directory))
            # A hard link publishes the finished file only if the destination is still free.
            try:
                self.path.hardlink_to(ready)
            except FileExistsError:
                self.load()

    def add_missing(self, adapters: Sequence[AdapterDns]) -> int:
        """Append adapters that appeared after the first snapshot; return how many were added.

        An adapter plugged in later (USB network card, VPN) is about to be pointed at loopback
        like the others, so its original settings must be saved first, or "restore" would
        skip it and leave it on loopback. Entries already in the file are never changed: the
        first snapshot is the truth about the machine before OGK touched it. Only one writer
        (the DNS module) calls this, so a plain atomic replace is enough here.
        """
        saved = self.load() or []
        known = {(entry.index, entry.alias, entry.family) for entry in saved}
        added = [
            _original_of(adapter) for adapter in adapters if (adapter.index, adapter.alias, adapter.family) not in known
        ]
        if not added:
            return 0
        with TemporaryDirectory(prefix=".dns-backup-", dir=self.path.parent) as directory:
            replace_with_retry(self._stage([*saved, *added], Path(directory)), self.path)
        return len(added)

    @staticmethod
    def _stage(saved: Sequence[_SavedAdapter], directory: Path) -> Path:
        """Write the whole file somewhere private first, so readers never see half of it."""
        staging = directory / "staging"
        ready = directory / "ready"
        with staging.open("wb") as file:
            file.write(_BACKUP_FORMAT.dump_json(list(saved)))
            file.flush()
            os.fsync(file.fileno())
        replace_with_retry(staging, ready)
        return ready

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
            # A saved loopback address (an older build or a damaged file) is never copied back.
            usable = tuple(server for server in entry.servers if not _is_loopback(server))
            if entry.dhcp or not usable:
                # "Nothing configured" (an empty list set by hand, typical for a VPN adapter) is
                # restored by a reset too: setting an empty list is not possible, and skipping it
                # would leave the adapter on loopback with no guard behind it (seen on Windows 10).
                configurator.reset_to_dhcp(entry.index, entry.family)
            else:
                configurator.set_servers(entry.index, entry.family, usable)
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


def _usable_static(server: str) -> bool:
    """A hand-set server that can be reached from here without guessing a network link.

    An IPv4 literal has no zone. An IPv6 link-local address (fe80::/10) is only meaningful
    together with its zone (`fe80::53%12`); without it the query could leave on the wrong link.
    """
    address_text, _, zone = server.partition("%")
    try:
        address = ipaddress.ip_address(address_text)
    except ValueError:
        return False
    if zone and isinstance(address, ipaddress.IPv4Address):
        return False
    return not (isinstance(address, ipaddress.IPv6Address) and address.is_link_local and not zone)


def static_upstreams(saved: Sequence[_SavedAdapter], adapters: Sequence[AdapterDns]) -> list[str]:
    """Servers that someone typed by hand on an adapter that is up: live settings first, then the backup.

    Why: a school, an office or a parent who chose a filtering DNS (for example a family DNS
    service) sets the servers by hand. DHCP then gives none, and the gateway often does not
    answer DNS, so using only DHCP and the gateway would leave the whole PC without DNS.
    The live settings come first because they are the newest: the backup is written once, so a
    resolver that the parent typed later would otherwise be ignored. Our own loopback is skipped.
    """
    up = {(a.index, a.alias, a.family) for a in adapters if a.up}
    live = [server for a in adapters if a.up and not a.dhcp for server in a.servers]
    remembered = [
        server
        for entry in saved
        if not entry.dhcp and (entry.index, entry.alias, entry.family) in up
        for server in entry.servers
    ]
    return [server for server in (*live, *remembered) if not _is_loopback(server) and _usable_static(server)]


def select_upstreams(
    configurator: SystemDnsConfigurator,
    own_addresses: Iterable[str] | None = None,
    static: Iterable[str] = (),
) -> list[str]:
    """Use the hand-set servers first, then DHCP, then the gateway, each with the same safety checks."""
    local = list(own_addresses) if own_addresses is not None else _local_addresses()
    return (
        _remote_addresses(static, local)
        or _remote_addresses(configurator.dhcp_upstreams(), local)
        or _remote_addresses(configurator.default_gateways(), local)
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
        # What the last pass learned. `health()` only reads this: asking Windows for the adapters
        # is a PowerShell call of several seconds, far more than the Supervisor's health timeout.
        self._drift = False
        self._first_pass = asyncio.Event()

    async def start(self) -> None:
        """Start the loop and return at once; the first pass runs in the background.

        On Windows the first pass takes several seconds (one PowerShell call per question).
        Waiting for it here would make every service start that much slower and could exceed the
        Supervisor's start timeout.
        """
        if self._loop_task is not None:
            raise RuntimeError("dns_config_already_started")
        self._loop_task = asyncio.create_task(self._run(), name="dns-config")

    async def wait_first_pass(self) -> None:
        """Wait until the first adapter pass has finished (tests and diagnostics)."""
        await self._first_pass.wait()

    async def _run(self) -> None:
        while True:
            try:
                await self.reconcile_once()
            except DnsBackupError:
                raise  # an unsafe backup file must stay visible in health: do not keep changing adapters
            except Exception:
                # One failed pass (a PowerShell hiccup, an adapter vanishing) must not end the loop.
                self._drift = True
                log.warning("dns_reconcile_failed")
            self._first_pass.set()
            await self._wait_interval(self._interval_sec)

    async def stop(self) -> None:
        """Stop checking without restoring DNS, so a stopped guard fails closed."""
        if self._loop_task is not None:
            self._loop_task.cancel()
            await asyncio.gather(self._loop_task, return_exceptions=True)
            self._loop_task = None
        await self._wait_for_write()

    async def health(self) -> HealthReport:
        """Report what the last pass found, without touching the operating system."""
        if self._loop_task is not None and self._loop_task.done():
            if not self._loop_task.cancelled():
                error = self._loop_task.exception()
                if isinstance(error, DnsBackupError):
                    return HealthReport(False, str(error))
            return HealthReport(False, "dns_config_failed")
        return HealthReport(False, "adapter_drift") if self._drift else HealthReport(True)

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
        self._drift = False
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
            # Also covers an adapter that appeared after the first snapshot (VPN, USB card).
            self.backup.add_missing(changes)
        saved = self.backup.load() or []
        return changes, select_upstreams(self.configurator, static=static_upstreams(saved, adapters))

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
