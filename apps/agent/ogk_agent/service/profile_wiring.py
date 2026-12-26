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

Owner: SV-Client · Task: T-084
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import cast

from ogk_agent.modules.dns_guard.pipeline import Verdict
from ogk_agent.modules.event_recorder import make_dns_block_publisher
from ogk_agent.modules.profile_resolver import ProfileResolver
from ogk_agent.platform.session_signals import SessionInfo
from ogk_agent.service.bus_messages import DomainBlocked
from ogk_agent.service.event_bus import EventBus
from ogk_agent.store.child_storage import ChildStorage, child_storage, migrate_storage
from ogk_agent.store.policy_cache import PolicyCache
from ogk_agent.store.profiles import ProfileStore, ProfileStoreCorrupt
from ogk_agent.store.rule_changes import RULE_CHANGES_FILENAME, RuleChangeStore
from ogk_agent.store.state_store import StateStore

# Stands for "whoever is at the console" while there is one child and no account binding.
_ANY_ACCOUNT = "S-1-5-0"


class ChildDirectory:
    """What the service knows about the children of this PC, read from disk when asked.

    Owner: SV-Client · Task: T-084
    """

    def __init__(self, data_dir: Path, config_child: str | None, sessions: SessionInfo) -> None:
        self._data_dir = data_dir
        self._config_child = config_child
        self._sessions = sessions
        self._path = data_dir / "profiles.json"
        self._profiles = ProfileStore(self._path)
        self._storage: dict[str, ChildStorage] = {}

    @property
    def paired(self) -> bool:
        return self._config_child is not None or self._path.exists()

    def legacy(self) -> bool:
        """One child from config.toml and no account binding yet."""
        return self._config_child is not None and not self._path.exists()

    def initial_child(self) -> str | None:
        """The child that counts before the resolver has answered."""
        return self._config_child if self.legacy() else None

    def bound(self) -> frozenset[str]:
        """Children whose rules this PC must keep up to date.

        A damaged map names nobody; the config child is still served, and the resolver
        reports "unresolved" rather than "parent".
        """
        own = frozenset({self._config_child} if self._config_child else ())
        if not self._path.exists():
            return own
        try:
            return self._profiles.children()
        except ProfileStoreCorrupt:
            return own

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
        return migrate_storage(self._data_dir, child_id) if own else child_storage(self._data_dir, child_id)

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
            return self._config_child
        return self._profiles.child_of(sid)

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


def anonymous_files(data_dir: Path) -> tuple[PolicyCache, StateStore, RuleChangeStore]:
    """The root files of a PC that was never paired.

    Owner: SV-Client · Task: T-084
    """
    return (
        PolicyCache(data_dir / "policy.json"),
        StateStore(data_dir / "state.json"),
        RuleChangeStore(data_dir / RULE_CHANGES_FILENAME),
    )
