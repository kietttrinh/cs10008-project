"""Start-up of a shared PC: which children it knows, their files, and who is at the console.

Three kinds of PC:

- never paired (no `child_id` in config.toml, no profiles.json): one anonymous profile in
  the old root files, no resolver, as before;
- paired before shared PCs (`child_id`, no profiles.json): that child counts for whoever
  is at the console, until profiles.json appears;
- shared (profiles.json exists, even with no binding left): the child is the one bound to
  the console account, and nobody is counted until that is known.

The file's existence decides, not its content: after the last child was removed the old
`child_id` in config.toml must not come back to life.

A child whose removal has started (tombstone) is no longer bound, for every reader, and
stays refused for the rest of this run so a late event cannot write a row for him.

Owner: SV-Client · Task: T-084
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import replace
from functools import partial
from pathlib import Path
from typing import cast

import structlog
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from ogk_agent.modules.dns_config import DnsConfigModule
from ogk_agent.modules.dns_guard.pipeline import Verdict
from ogk_agent.modules.event_recorder import make_dns_block_publisher
from ogk_agent.modules.policy_verifier import PolicyVerifier, Verified
from ogk_agent.modules.profile_resolver import ProfileResolver
from ogk_agent.platform.ports import DohBlocker
from ogk_agent.platform.session_signals import SessionInfo
from ogk_agent.service.bus_messages import DomainBlocked
from ogk_agent.service.dns_tools import dns_restore_report, doh_restore
from ogk_agent.service.event_bus import EventBus
from ogk_agent.store.child_storage import ChildStorage, child_storage, migrate_storage
from ogk_agent.store.deprovision import DeprovisionStore, DeprovisionStoreCorrupt, DeprovisionStoreUnreadable
from ogk_agent.store.policy_cache import PolicyCache, PolicyCacheCorrupt
from ogk_agent.store.profiles import ProfileStore, ProfileStoreCorrupt
from ogk_agent.store.rule_changes import RULE_CHANGES_FILENAME, RuleChangeStore
from ogk_agent.store.state_store import StateStore

# Stands for "whoever is at the console" while there is one child and no account binding.
_ANY_ACCOUNT = "S-1-5-0"
log = structlog.get_logger()


class ChildDirectory:
    """What the service knows about the children of this PC, read from disk when asked.

    Owner: SV-Client · Task: T-084
    """

    def __init__(
        self,
        data_dir: Path,
        config_child: str | None,
        sessions: SessionInfo,
        keys: Mapping[str, Ed25519PublicKey] | None = None,
    ) -> None:
        self._keys = dict(keys or {})  # to judge a policy file signed again into the root
        self._data_dir = data_dir
        self._config_child = config_child
        self._sessions = sessions
        self._path = data_dir / "profiles.json"
        self.profiles = ProfileStore(self._path)
        self.tombstone = DeprovisionStore(data_dir / "deprovision.json")
        self._erased: set[str] = set()
        self._pending: frozenset[str] = frozenset()
        self._storage: dict[str, ChildStorage] = {}

    @property
    def config_child(self) -> str | None:
        """The child named in config.toml: the owner of the old root files."""
        return self._config_child

    @property
    def paired(self) -> bool:
        return self._config_child is not None or self._path.exists()

    def legacy(self) -> bool:
        """One child from config.toml and no account binding yet."""
        return self._config_child is not None and not self._path.exists()

    def shared(self) -> bool:
        """profiles.json exists: the connected modules must serve several children."""
        return self._path.exists()

    def initial_child(self) -> str | None:
        """The child that counts before the resolver has answered."""
        child = self._config_child if self.legacy() else None
        return None if child is None or self.refused(child) else child

    def pending_removal(self) -> frozenset[str]:
        """Children in the tombstone. A damaged file is deleted: the server sends the command again.

        A file that only cannot be read is kept, and the last answer stands until it can.
        """
        try:
            self._pending = frozenset(self.tombstone.list())
        except DeprovisionStoreUnreadable:
            pass
        except DeprovisionStoreCorrupt:
            self.tombstone.clear()
            self._pending = frozenset()
        return self._pending

    def mark_erased(self, child_id: str) -> None:
        """Refuse this child until he is bound again, and forget where his files were."""
        self._erased.add(child_id)
        self._storage.pop(child_id, None)

    def refused(self, child_id: str) -> bool:
        """Whether nothing may be stored, applied or sent for this child."""
        if child_id in self.pending_removal():
            return True
        if child_id not in self._erased:
            return False
        try:
            if child_id in self.profiles.children():
                self._erased.discard(child_id)  # bound again
                return False
        except ProfileStoreCorrupt:
            pass
        return True

    def accepts(self, child_id: str) -> bool:
        return not self.refused(child_id)

    def strict_bound(self) -> frozenset[str]:
        """The bound children of profiles.json; raises when the map cannot be read."""
        return self.profiles.children() - self.pending_removal()

    def nobody_bound(self) -> bool:
        """The last profile was removed: the PC must not filter or point DNS at itself."""
        if not self._path.exists():
            return False
        try:
            return not self.profiles.children() - self.pending_removal()
        except ProfileStoreCorrupt:
            return False

    def bound(self) -> frozenset[str]:
        """Children whose rules this PC must keep up to date.

        A damaged map names nobody; the config child is still served, and the resolver
        reports "unresolved" rather than "parent".
        """
        own = frozenset({self._config_child} if self._config_child else ())
        removed = self.pending_removal()
        if not self._path.exists():
            return own - removed
        try:
            return self.profiles.children() - removed
        except ProfileStoreCorrupt:
            return frozenset()  # a damaged map must not bring back the config child

    def storage(self, child_id: str) -> ChildStorage:
        """The child's files; the first call moves the old single-child files of the config child."""
        found = self._storage.get(child_id)
        if found is None:
            found = self._storage[child_id] = self._open(child_id)
        return found

    def rule_store(self, child_id: str) -> RuleChangeStore:
        return RuleChangeStore(self.storage(child_id).rule_changes)

    def state_store(self, child_id: str) -> StateStore:
        return StateStore(self.storage(child_id).state)

    def _open(self, child_id: str) -> ChildStorage:
        # Another child must never inherit the files left by the config child.
        own = child_id == self._config_child
        if not own:
            return child_storage(self._data_dir, child_id)
        return migrate_storage(self._data_dir, child_id, partial(self._newer_policy, child_id))

    def _newer_policy(self, child_id: str, root: Path, copy: Path, floor: int) -> bool:
        """Whether the root file is a signed policy above both the saved copy and the floor."""
        verifier = PolicyVerifier(self._keys, child_id)

        def version(path: Path) -> int:
            try:
                envelope = PolicyCache(path).load()
            except PolicyCacheCorrupt:
                return 0
            result = None if envelope is None else verifier.check(envelope, 0)
            return result.body["version"] if isinstance(result, Verified) else 0

        found = version(root)
        return found >= max(floor, 1) and found > version(copy)

    # -- SessionInfo and ProfileLookup, for the resolver -----------------------------

    def active_console_session(self) -> int | None:
        return self._sessions.active_console_session()

    def logged_on_console_session(self) -> int | None:
        return self._sessions.logged_on_console_session()

    def session_of_pid(self, pid: int) -> int | None:
        return self._sessions.session_of_pid(pid)

    def user_session_count(self) -> int:
        return self._sessions.user_session_count()

    def active_console_sid(self) -> str | None:
        return _ANY_ACCOUNT if self.legacy() else self._sessions.active_console_sid()

    def child_of(self, sid: str) -> str | None:
        if sid == _ANY_ACCOUNT:
            if not self.legacy():  # bound while we were asking: unknown, never "the parent"
                raise LookupError("profile_map_changed")
            child = self._config_child
        else:
            child = self.profiles.child_of(sid)
        return None if child is None or self.refused(child) else child

    def identity_check(self, resolver: ProfileResolver) -> Callable[[], bool]:
        """True while the published child is the one of the current console session."""

        def current() -> bool:
            return self.legacy() or resolver.confirms(self._sessions.active_console_session())

        return current


class _StampedBus:
    """Add whose rules were in force to a block notice before it is queued."""

    def __init__(self, bus: EventBus, attribution: Callable[[], tuple[str | None, str | None]]) -> None:
        self._bus, self._attribution = bus, attribution

    def publish_nowait(self, event: DomainBlocked) -> None:
        child_id, policy_id = self._attribution()
        self._bus.publish_nowait(replace(event, child_id=child_id, policy_id=policy_id))


def block_publisher(
    bus: EventBus, attribution: Callable[[], tuple[str | None, str | None]]
) -> Callable[[str, Verdict], None]:
    """The DNS block notice, with the child and policy the guard was applying.

    Owner: SV-Client · Task: T-084
    """
    return make_dns_block_publisher(cast(EventBus, _StampedBus(bus, attribution)))


def session_child(directory: ChildDirectory, resolver: ProfileResolver) -> Callable[[int], str | None]:
    """The child of a tray session, only once the account of that session was looked up.

    Owner: SV-Client · Task: T-084
    """

    def child(session: int) -> str | None:
        found = resolver.active_child if resolver.confirms(session) and resolver.resolved else None
        return found if found is not None and directory.accepts(found) else None

    return child


def last_profile_teardown(dns: DnsConfigModule | None, blocker: DohBlocker | None) -> Callable[[], Awaitable[None]]:
    """Undo what OGK changed in Windows when nobody is left to protect (T-084 §3.10).

    Any failure raises, so the removal is not reported `done` and the next delivery retries.
    A saved adapter that no longer exists is only logged: waiting for it would block for ever.

    Owner: SV-Client · Task: T-084
    """

    async def restore_blocker() -> None:
        if blocker is not None:
            await asyncio.to_thread(doh_restore, blocker)  # raises while OGK rules cannot be removed
            if left := blocker.unrestored_policies:  # changed by someone else: left alone, as setup does
                log.warning("browser_policies_not_restored", count=len(left))

    async def teardown() -> None:
        try:
            if dns is not None:
                report = await dns.release(lambda: dns_restore_report(dns.configurator, dns.backup))
                if report.unmatched:
                    log.warning("dns_backup_unmatched", count=report.unmatched)
        finally:
            await restore_blocker()  # the firewall and browsers do not wait for the adapters

    return teardown


def anonymous_files(data_dir: Path) -> tuple[PolicyCache, StateStore, RuleChangeStore]:
    """The root files of a PC that was never paired.

    Owner: SV-Client · Task: T-084
    """
    return (
        PolicyCache(data_dir / "policy.json"),
        StateStore(data_dir / "state.json"),
        RuleChangeStore(data_dir / RULE_CHANGES_FILENAME),
    )
