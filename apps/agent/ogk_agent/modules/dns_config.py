"""Keep Windows adapters on the local DNS proxy and preserve their original settings.

Owner: SV-Client · Tasks: T-031, T-060, T-116
"""

from __future__ import annotations

import asyncio
import ipaddress
import os
import socket
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Literal, NamedTuple, Protocol, runtime_checkable

import psutil
import structlog
from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError

from ogk_agent.modules.base import AgentContext, HealthReport, Module
from ogk_agent.platform.ports import AdapterDns, ConnectedDns, SystemDnsConfigurator
from ogk_agent.service.event_bus import EventBus
from ogk_agent.store.atomic import replace_with_retry

log = structlog.get_logger()
BACKUP_FILENAME = "dns_backup.json"
QUICK_RETRY_S = 2.0  # right after boot the network may have no address yet: ask the Registry again
QUICK_WATCH_S = 5.0  # afterwards: how soon a new or returning network is noticed (the full read takes far longer)
_LOOPBACK = {"ipv4": ("127.0.0.1",), "ipv6": ("::1",)}
# What Windows lists as the IPv6 resolvers of an adapter that has none configured (deprecated site-local addresses).
_WINDOWS_DEFAULT_V6 = frozenset(
    ipaddress.ip_address(text) for text in ("fec0:0:0:ffff::1", "fec0:0:0:ffff::2", "fec0:0:0:ffff::3")
)


class DnsBackupError(ValueError):
    """A saved copy could not be read safely, so leave it for inspection."""


class _SavedAdapter(BaseModel):
    """Keep only the fields needed to restore an adapter, even if it is now down.

    `interface_guid` (T-060) is the Windows adapter GUID, which survives a rename and a new interface
    index. It is optional: a backup written by an older build has none and still loads.

    `pointed` (T-060) says OGK pointed this adapter at the loopback proxy. Restore writes only `pointed` entries
    and the uninstall gate counts an unmatched entry only when it is `pointed`, so an adapter OGK never touched
    (hidden, pseudo, disconnected) can neither be overwritten nor block the uninstall. A backup from an older
    build has no field and loads as `True`: the safe default is "OGK may have pointed it".
    """

    model_config = ConfigDict(extra="forbid", strict=True)

    index: int
    alias: str
    family: Literal["ipv4", "ipv6"]
    dhcp: bool
    servers: tuple[str, ...]
    interface_guid: str | None = Field(default=None, max_length=64)
    pointed: bool = True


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


def _is_placeholder(value: str) -> bool:
    """Our own loopback, or a Windows default IPv6 resolver: shown by the OS, never a server somebody typed."""
    try:
        address = _ip(value)
    except ValueError:
        return False
    return address.is_loopback or address in _WINDOWS_DEFAULT_V6


def is_ogk_loopback(adapter: AdapterDns) -> bool:
    """True when the adapter's servers are exactly what OGK writes for its family: `127.0.0.1` or `::1`.

    Any other loopback address (`127.0.0.53`), or a loopback next to a real server, is somebody else's setting.
    A zone suffix (`::1%12`) is ignored.

    Owner: SV-Client · Task: T-060
    """
    wanted = _LOOPBACK[adapter.family]
    try:
        return len(adapter.servers) == len(wanted) and all(
            _ip(server) == _ip(expected) for server, expected in zip(adapter.servers, wanted, strict=True)
        )
    except ValueError:
        return False


@runtime_checkable
class SupportsAdapterGuids(Protocol):
    """A configurator that can name its adapters by GUID (the Windows one and the fake can).

    Kept apart from `SystemDnsConfigurator` so an older configurator still works: it just has no GUIDs, and
    the backup then matches adapters by (index, name, family) as before.
    """

    def adapter_guids(self) -> dict[int, str]:
        """Interface index to GUID, as of the latest `adapters()` call."""


@runtime_checkable
class SupportsQuickDns(Protocol):
    """A configurator that can name the resolvers of the connected adapters at once (the Windows one).

    Owner: SV-Client · Task: T-116
    """

    def connected_dns(self, own_addresses: Sequence[str]) -> list[ConnectedDns]:
        """The connected adapters: those that hold one of `own_addresses`."""


def adapter_guids_of(configurator: object) -> dict[int, str]:
    """Interface index to normalised GUID, or {} when the configurator cannot tell."""
    if not isinstance(configurator, SupportsAdapterGuids):
        return {}
    return {
        index: normalized
        for index, guid in configurator.adapter_guids().items()
        if isinstance(guid, str) and (normalized := normalize_guid(guid))
    }


def normalize_guid(guid: str) -> str:
    """Lower-case and drop the braces, so `{ABC}` from PowerShell and `abc` from a file compare equal."""
    return guid.strip().strip("{}").lower()


def _normalize_guid_map(guids: Mapping[int, str] | None) -> dict[int, str]:
    """Normalize an optional index->GUID mapping, dropping empty or non-string entries."""
    if not guids:
        return {}
    return {
        index: normalized
        for index, guid in guids.items()
        if isinstance(guid, str) and (normalized := normalize_guid(guid))
    }


def _original_of(adapter: AdapterDns, guid: str | None = None) -> _SavedAdapter:
    """Describe what restore must give back, never loopback.

    Loopback is what OGK itself writes. If it ever ended up in the backup, a restore would
    copy it back and leave the machine pointing at a proxy that is not running. An adapter
    that shows only loopback is therefore stored as "back to DHCP", which a reset can always
    do. Real servers listed next to a loopback one are kept. The Windows default IPv6 resolvers
    (`fec0:0:0:ffff::1` to `::3`) are what the OS shows when nothing is configured, so they count
    as "no static servers" in the same way.

    A new entry starts as not `pointed`, except an adapter found on OGK's exact loopback setting (a lost or
    older backup): OGK evidently pointed it, so restore must be allowed to give it back.
    """
    real = tuple(server for server in adapter.servers if not _is_placeholder(server))
    only_placeholders = bool(adapter.servers) and not real
    normalized_guid = normalize_guid(guid) if isinstance(guid, str) else ""
    return _SavedAdapter(
        index=adapter.index,
        alias=adapter.alias,
        family=adapter.family,
        dhcp=adapter.dhcp or only_placeholders,
        servers=real,
        interface_guid=normalized_guid or None,
        pointed=is_ogk_loopback(adapter),
    )


def _same_adapter(entry: _SavedAdapter, adapter: AdapterDns, guid: str | None) -> bool:
    """Is this live adapter the one the backup entry describes?

    When the backup entry recorded a GUID, a matching current GUID is required: if the current
    enumeration has no GUID for that adapter, never fall back to index or alias. For legacy
    backups without a GUID, the old (index, name, family) key decides.
    """
    if entry.family != adapter.family:
        return False
    if entry.interface_guid is not None:
        if not isinstance(guid, str) or not normalize_guid(guid):
            return False
        return normalize_guid(entry.interface_guid) == normalize_guid(guid)
    return (entry.index, entry.alias) == (adapter.index, adapter.alias)


def backup_matches_adapter(saved: Sequence[_SavedAdapter], adapter: AdapterDns, guid: str | None) -> bool:
    """Return True when a saved entry that OGK pointed at loopback matches `adapter` (by GUID or legacy key).

    An entry OGK never pointed does not count: restore skips it, so an adapter that someone else set to loopback
    would never be given back and the uninstall would stop at `loopback_remains`.

    Owner: SV-Client · Task: T-060
    """
    return any(entry.pointed and _same_adapter(entry, adapter, guid) for entry in saved)


class DnsBackup:
    """Publish the whole backup at once so restore can never read a partial file."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def save_if_absent(self, adapters: Sequence[AdapterDns], guids: Mapping[int, str] | None = None) -> None:
        """Keep the first snapshot, including when another writer wins the race.

        Every adapter is recorded, disconnected ones too: an unplugged card keeps its static DNS, and the
        restore at uninstall must be able to give it back later (T-060).
        """
        if self.load() is not None:
            return
        known = _normalize_guid_map(guids)
        saved = [_original_of(adapter, known.get(adapter.index)) for adapter in adapters]
        with TemporaryDirectory(prefix=".dns-backup-", dir=self.path.parent) as directory:
            ready = self._stage(saved, Path(directory))
            # A hard link publishes the finished file only if the destination is still free.
            try:
                self.path.hardlink_to(ready)
            except FileExistsError:
                self.load()

    def add_missing(self, adapters: Sequence[AdapterDns], guids: Mapping[int, str] | None = None) -> int:
        """Append adapters that appeared after the first snapshot; return how many were added.

        An adapter plugged in later (USB network card, VPN) is about to be pointed at loopback
        like the others, so its original settings must be saved first, or "restore" would
        skip it and leave it on loopback. Entries already in the file are never changed: the
        first snapshot is the truth about the machine before OGK touched it. Only one writer
        (the DNS module) calls this, so a plain atomic replace is enough here.
        """
        saved = self.load() or []
        known = _normalize_guid_map(guids)
        added = [
            _original_of(adapter, known.get(adapter.index))
            for adapter in adapters
            if not any(_same_adapter(entry, adapter, known.get(adapter.index)) for entry in saved)
        ]
        if not added:
            return 0
        with TemporaryDirectory(prefix=".dns-backup-", dir=self.path.parent) as directory:
            replace_with_retry(self._stage([*saved, *added], Path(directory)), self.path)
        return len(added)

    def mark_pointed(self, adapters: Sequence[AdapterDns], guids: Mapping[int, str] | None = None) -> int:
        """Record that OGK is about to point these adapters at loopback; return how many entries changed.

        Call this BEFORE the write: if the process dies right after the adapter was changed, the entry must
        already say `pointed`, or a restore would skip an adapter that is on loopback. Marking an adapter that
        is then not written is harmless (restore only sets its saved original again). Only the flag changes,
        never `servers` or `dhcp`, and once true it stays true.
        """
        saved = self.load() or []
        known = _normalize_guid_map(guids)
        marked = [
            entry.model_copy(update={"pointed": True})
            if not entry.pointed and any(_same_adapter(entry, a, known.get(a.index)) for a in adapters)
            else entry
            for entry in saved
        ]
        changed = sum(1 for before, after in zip(saved, marked, strict=True) if before.pointed != after.pointed)
        if changed:
            with TemporaryDirectory(prefix=".dns-backup-", dir=self.path.parent) as directory:
                replace_with_retry(self._stage(marked, Path(directory)), self.path)
        return changed

    @staticmethod
    def _stage(saved: Sequence[_SavedAdapter], directory: Path) -> Path:
        """Write the whole file somewhere private first, so readers never see half of it."""
        staging = directory / "staging"
        ready = directory / "ready"
        with staging.open("wb") as file:
            # exclude_none keeps an entry without a GUID byte-identical to the format of older builds.
            file.write(_BACKUP_FORMAT.dump_json(list(saved), exclude_none=True))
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


class RestoreReport(NamedTuple):
    """What a restore did: families set back, and saved entries that matched no adapter (kept, not deleted)."""

    restored: int
    unmatched: int


def restore_adapters(configurator: SystemDnsConfigurator, backup: DnsBackup) -> int:
    """Restore saved families that still exist, keeping the backup for future runs."""
    return restore_adapters_report(configurator, backup).restored


def restore_adapters_report(configurator: SystemDnsConfigurator, backup: DnsBackup) -> RestoreReport:
    """Like `restore_adapters`, but also say how many saved entries found no adapter.

    An unmatched entry is never deleted: the adapter may be unplugged or disabled right now, and a later
    restore (or the uninstaller's check) must still be able to see it. Matching is by adapter GUID first,
    so a renamed or renumbered adapter is found, and it covers disconnected adapters. Only entries that OGK
    pointed at loopback (`pointed`) are written back or counted as unmatched.

    Owner: SV-Client · Task: T-060
    """
    saved = backup.load()
    if saved is None:
        return RestoreReport(0, 0)
    current = configurator.adapters()
    guids = adapter_guids_of(configurator)
    restored = 0
    unmatched = 0
    first_error: Exception | None = None
    try:
        for entry in saved:
            target = next((a for a in current if _same_adapter(entry, a, guids.get(a.index))), None)
            if target is None:
                # Counts only when OGK pointed the adapter (DHCP or static alike): it may still be on loopback.
                if entry.pointed:
                    unmatched += 1
                continue
            if not entry.pointed:
                continue  # OGK never wrote to this adapter: leave whatever it has now untouched
            try:
                _restore_entry(configurator, entry, target)
            except Exception as exc:
                # One broken or virtual adapter must not leave the adapters after it on loopback: the caller may
                # have stopped the service already. Try every entry, then report the first failure.
                log.warning("dns_restore_entry_failed", error_type=type(exc).__name__)
                first_error = first_error or exc
                continue
            restored += 1
    finally:
        configurator.flush()
    if unmatched:
        log.info("dns_restore_skipped", count=unmatched)
    if first_error is not None:
        raise first_error  # the deletion gate and the retry loop must still see the failure
    return RestoreReport(restored, unmatched)


def _restore_entry(configurator: SystemDnsConfigurator, entry: _SavedAdapter, target: AdapterDns) -> None:
    """Give one adapter family back its saved settings, using the adapter's CURRENT index."""
    # A saved loopback address or Windows default resolver (an older build or a damaged file) is never copied back.
    usable = tuple(server for server in entry.servers if not _is_placeholder(server))
    if entry.dhcp or not usable:
        # "Nothing configured" (an empty list set by hand, typical for a VPN adapter) is
        # restored by a reset too: setting an empty list is not possible, and skipping it
        # would leave the adapter on loopback with no guard behind it (seen on Windows 10).
        configurator.reset_to_dhcp(target.index, entry.family)
    else:
        configurator.set_servers(target.index, entry.family, usable)


def _local_addresses() -> list[str]:
    """Read every interface because a resolver on any local address could loop back."""
    return [
        address.address
        for addresses in psutil.net_if_addrs().values()
        for address in addresses
        if address.family in (socket.AF_INET, socket.AF_INET6)
    ]


def _connected_addresses() -> list[str]:
    """Addresses of the interfaces that are up: Windows still lists the fixed address of an unplugged card."""
    up = {name for name, stats in psutil.net_if_stats().items() if stats.isup}
    return [
        address.address
        for name, addresses in psutil.net_if_addrs().items()
        if name in up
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


def static_upstreams(
    saved: Sequence[_SavedAdapter],
    adapters: Sequence[AdapterDns],
    guids: Mapping[int, str] | None = None,
) -> list[str]:
    """Servers that someone typed by hand on an adapter that is up: live settings first, then the backup.

    Why: a school, an office or a parent who chose a filtering DNS (for example a family DNS
    service) sets the servers by hand. DHCP then gives none, and the gateway often does not
    answer DNS, so using only DHCP and the gateway would leave the whole PC without DNS.
    The live settings come first because they are the newest: the backup is written once, so a
    resolver that the parent typed later would otherwise be ignored. Our own loopback is skipped.
    """
    known = _normalize_guid_map(guids)
    up = [a for a in adapters if a.up]
    live = [server for a in adapters if a.up and not a.dhcp for server in a.servers]
    remembered = [
        server
        for entry in saved
        if not entry.dhcp and any(_same_adapter(entry, a, known.get(a.index)) for a in up)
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


def quick_upstreams(
    configurator: object, saved: Sequence[_SavedAdapter], own_addresses: Sequence[str] | None = None
) -> list[str]:
    """Resolvers to use until the full read has finished, or [] to wait for it.

    Same order as `select_upstreams`: typed by hand first, then DHCP. OGK has replaced a hand-typed server by its
    own address on the adapter, so the backup holds it. If one of those belongs to an adapter that cannot be
    recognised here, wait: a parent who chose a filtering DNS must never get the router's DNS instead.

    Owner: SV-Client · Task: T-116
    """
    if not isinstance(configurator, SupportsQuickDns):
        return []
    local = list(own_addresses) if own_addresses is not None else _local_addresses()
    connected = configurator.connected_dns(own_addresses if own_addresses is not None else _connected_addresses())
    static = [server for adapter in connected for server in adapter.static]
    guids = {normalize_guid(adapter.guid) for adapter in connected}
    for entry in saved:
        typed = [server for server in entry.servers if not entry.dhcp and not _is_placeholder(server)]
        if typed and normalize_guid(entry.interface_guid or "") not in guids:
            return []
        static.extend(typed)
    static = [server for server in static if _usable_static(server)]
    dhcp = [server for adapter in connected for server in adapter.dhcp]
    return _remote_addresses(static, local) or _remote_addresses(dhcp, local)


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
        nobody_bound: Callable[[], bool] | None = None,
    ) -> None:
        super().__init__(bus, ctx)
        self._nobody_bound = nobody_bound  # True: the last child was removed, leave the adapters alone
        self._changing = asyncio.Lock()  # a pass and a release must not write at the same time
        self.configurator = configurator
        self.backup = backup
        self.guard_health = guard_health
        self.upstream_setter = upstream_setter
        self._interval_sec = interval_sec
        self._wait_interval = wait_interval
        self._loop_task: asyncio.Task[None] | None = None
        self._quick_task: asyncio.Task[None] | None = None
        self._write_task: asyncio.Task[None] | None = None
        # What the last pass learned. `health()` only reads this: asking Windows for the adapters
        # is a PowerShell call of several seconds, far more than the Supervisor's health timeout.
        self._drift = False
        self._first_pass = asyncio.Event()
        self._upstreams_known = False  # the guard starts with no resolver to forward to (T-116)
        self._handed: list[str] = []  # what the guard forwards to now
        self._full_reads = 0  # lets the quick read see that a full read ended while it was running
        self._quick_answers = 0  # lets a full read see that the quick read helped out while it was running
        self._recheck = asyncio.Event()  # the network looks different: do the next full read now

    async def start(self) -> None:
        """Start the loop and return at once; the first pass runs in the background.

        On Windows the first pass takes several seconds (one PowerShell call per question).
        Waiting for it here would make every service start that much slower and could exceed the
        Supervisor's start timeout.
        """
        if self._loop_task is not None:
            raise RuntimeError("dns_config_already_started")
        self._loop_task = asyncio.create_task(self._run(), name="dns-config")
        if isinstance(self.configurator, SupportsQuickDns):
            self._quick_task = asyncio.create_task(self._watch_quick(), name="dns-config-quick")

    async def _watch_quick(self) -> None:
        """Keep the guard able to forward between two full reads, which are slow and far apart (T-116).

        After a restart the adapters still point at the guard, so until it knows a resolver no name on the PC
        resolves. The same happens when the network drops for a moment. This hands over resolvers only while the
        guard has none, and changes nothing on the PC. When the answer changes (another network), it only asks for
        a full read at once: that one also knows which servers a parent typed by hand.
        """
        last: list[str] = []
        while True:
            full_reads = self._full_reads
            try:
                servers = await asyncio.to_thread(self._read_quick)
            except OSError:  # a key can vanish while Windows brings the network up: ask again
                servers = []
            except Exception as exc:
                if not isinstance(exc.__cause__, OSError):  # an unsafe backup file, which the full read reports
                    log.warning("dns_quick_upstreams_failed")
                    return
                servers = []  # the backup is being replaced or scanned right now: ask again
            if servers and last and servers != last:
                self._recheck.set()
            last = servers or last
            # A full read that ended meanwhile is newer than this answer, even when it found nothing.
            if servers and not self._handed and full_reads == self._full_reads:
                self._quick_answers += 1
                self._hand_over(servers)
                log.info("dns_quick_upstreams", count=len(servers))
            await asyncio.sleep(QUICK_WATCH_S if self._handed else QUICK_RETRY_S)

    def _read_quick(self) -> list[str]:
        return quick_upstreams(self.configurator, self.backup.load() or [])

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
            await self._wait_for_next_pass()

    async def _wait_for_next_pass(self) -> None:
        """Wait for the interval, or less when the quick read has seen another network."""
        waits = [
            asyncio.ensure_future(self._wait_interval(self._interval_sec)),
            asyncio.ensure_future(self._recheck.wait()),
        ]
        try:
            await asyncio.wait(waits, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for wait in waits:
                wait.cancel()
            await asyncio.gather(*waits, return_exceptions=True)
        self._recheck.clear()

    async def stop(self) -> None:
        """Stop checking without restoring DNS, so a stopped guard fails closed."""
        tasks = [task for task in (self._quick_task, self._loop_task) if task is not None]
        for task in tasks:  # both before the first await, or the loop could start a new write meanwhile
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        self._quick_task = self._loop_task = None
        await self._wait_for_write()

    async def health(self) -> HealthReport:
        """Report what the last pass found, without touching the operating system.

        A failed pass is reported but does not count as a broken module: the loop tries again by itself. If it did
        count, the Supervisor would restart the module, still see the old result long before the new, slow pass
        could end, and stop it again, for hours (T-116).
        """
        if self._loop_task is not None and self._loop_task.done():
            if not self._loop_task.cancelled():
                error = self._loop_task.exception()
                if isinstance(error, DnsBackupError):
                    return HealthReport(False, str(error))
            return HealthReport(False, "dns_config_failed")
        return HealthReport(True, "adapter_drift") if self._drift else HealthReport(True)

    async def reconcile_once(self) -> None:
        """Back up settings before any write and check the guard again after reading them."""
        if not self._upstreams_known and self._nobody_bound is not None and self._nobody_bound():
            # An adapter can still point at the guard until the last removal has been undone, so it
            # must be able to forward. Read outside the lock: `release` must not wait for this.
            try:
                quick_answers = self._quick_answers
                self._use_upstreams(await asyncio.to_thread(self.read_upstreams), quick_answers)
            except Exception:  # nothing is written here, so a failed read only means: ask again next pass
                log.warning("dns_upstream_discovery_failed")
        async with self._changing:
            if self._nobody_bound is not None and self._nobody_bound():
                self._drift = False
                return
            await self._reconcile()

    async def release[T](self, restore: Callable[[], T]) -> T:
        """Put the adapters back with `restore`, after any write already in flight.

        Owner: SV-Client · Task: T-084
        """
        async with self._changing:
            await self._wait_for_write()
            return await asyncio.to_thread(restore)

    async def _reconcile(self) -> None:
        await self._wait_for_write()
        if not (await self.guard_health()).ok:
            return
        quick_answers = self._quick_answers
        try:
            changes, servers = await asyncio.to_thread(self._prepare)
        except DnsBackupError as exc:
            log.error("dns_backup_failed", code=str(exc))
            raise
        # Before any write: once an adapter points at the guard, the guard must know where to forward (T-116).
        self._use_upstreams(servers, quick_answers)
        if not (await self.guard_health()).ok:
            return
        if changes:
            # Cancellation stops the next pass but cannot interrupt an OS write already in progress.
            self._write_task = asyncio.create_task(asyncio.to_thread(self._apply, changes))
            await self._wait_for_write()
        self._drift = False

    def _hand_over(self, servers: list[str]) -> None:
        self._handed = servers
        self.upstream_setter(servers)

    def _use_upstreams(self, servers: list[str], quick_answers: int) -> None:
        """Hand over what a full read found. `quick_answers` is the count from before that read began."""
        self._full_reads += 1
        self._upstreams_known = bool(servers)  # none found (no network yet): ask again next pass
        if servers or quick_answers == self._quick_answers:
            self._hand_over(servers)
        # Otherwise the read began while the network was away, and the quick read has found it since: keep that.
        log.info("dns_upstreams", count=len(servers))

    def read_upstreams(self) -> list[str]:
        """Find the resolvers to forward to without changing anything. Slow on Windows: call it in a thread.

        Owner: SV-Client · Task: T-116
        """
        adapters = self.configurator.adapters()
        static = static_upstreams(self.backup.load() or [], adapters, adapter_guids_of(self.configurator))
        return select_upstreams(self.configurator, static=static)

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
        guids = adapter_guids_of(self.configurator)
        changes = self._changes(adapters)
        if changes:
            self.backup.save_if_absent(adapters, guids)
        saved = self.backup.load() or []
        if saved:
            # Also covers an adapter that appeared after the first snapshot (VPN, USB card, or one that is
            # unplugged right now, even when nothing else needs a change): its original settings are saved
            # before anything is written to it.
            self.backup.add_missing(adapters, guids)
        if changes:
            # Before any write: a crash after the write must still leave these adapters restorable.
            self.backup.mark_pointed(changes, guids)
        saved = self.backup.load() or []
        return changes, select_upstreams(self.configurator, static=static_upstreams(saved, adapters, guids))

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
