"""Crash-safe per-child deprovisioning driven by verified `deprovision` commands (T-084 §3.10).

Order of operations:
1. Write the child ID into `deprovision.json` (tombstone) atomically; from here nothing is
   accepted for that child.
2. Stop using the child in the policy engine and screen-time meter.
3. Delete per-child files (policy, floor, state, rule log), outbox rows, requests, and SID mapping.
4. Refresh the active profile resolver; if no bound child remains, run the last-profile hook.
5. Clear the child ID from `deprovision.json`.

A crash between any two steps leaves the tombstone on disk so `resume_pending()` finishes
cleaning up at the next startup before enforcement or sync starts.

Owner: SV-Client · Task: T-084
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from datetime import datetime
from pathlib import Path
from typing import Protocol

import structlog

from ogk_agent.store.child_paths import ChildPaths, validate_child_id
from ogk_agent.store.deprovision import DeprovisionScope, DeprovisionStore
from ogk_agent.store.outbox import Outbox
from ogk_agent.store.profiles import ProfileStore, ProfileStoreCorrupt
from ogk_agent.store.rule_changes import RULE_CHANGES_FILENAME

log = structlog.get_logger()


def delete_child_files(data_dir: Path, child_id: str, *, legacy_child: str | None) -> None:
    """Delete one child's rules, counters and log. `legacy_child` is who the old root files belong to.

    Owner: SV-Client · Task: T-084
    """
    paths = ChildPaths.for_child(data_dir, child_id)
    targets = [paths.policy, paths.floor, paths.state, paths.rule_changes]
    if child_id == legacy_child:  # left in the root if their migration failed
        names = ("policy.json", "policy.floor", "state.json", RULE_CHANGES_FILENAME)
        targets += [data_dir / name for name in names]
    for target in targets:
        target.unlink(missing_ok=True)
        # An interrupted save leaves a temporary copy of the same data beside it.
        for pattern in (f"{target.name}.*.tmp", f".{target.name}-*.tmp"):
            for leftover in target.parent.glob(pattern):
                leftover.unlink(missing_ok=True)


class DeprovisionEngine(Protocol):
    """Minimal PolicyEngine interface needed during child removal.

    Owner: SV-Client · Task: T-084
    """

    def children(self) -> frozenset[str]: ...

    async def remove_child(self, child_id: str) -> None: ...


class DeprovisionMeter(Protocol):
    """Minimal ScreenTimeMeter interface needed during child removal.

    Owner: SV-Client · Task: T-084
    """

    def forget_child(self, child_id: str) -> None: ...


class Deprovisioner:
    """Erase one child's local data atomically with tombstone crash recovery.

    Owner: SV-Client · Task: T-084
    """

    def __init__(
        self,
        *,
        data_dir: Path,
        profiles: ProfileStore,
        tombstone: DeprovisionStore,
        outbox: Outbox,
        engine: DeprovisionEngine,
        meter: DeprovisionMeter,
        clear_requests: Callable[..., Awaitable[None]],
        now: Callable[[], datetime],
        refresh_profile: Callable[[], None] | None = None,
        on_last_profile_removed: Callable[[], Awaitable[None]] | None = None,
        mark_erased: Callable[[str], None] | None = None,
        discard_usage: Callable[[str], None] | None = None,
        legacy_child: str | None = None,
        tray_session_of: Callable[[str], int | None] | None = None,
        wait_for_rule_write: Callable[[], Awaitable[None]] | None = None,
    ) -> None:
        self._data_dir = data_dir
        self._profiles = profiles
        self._tombstone = tombstone
        self._outbox = outbox
        self._engine = engine
        self._meter = meter
        self._clear_requests = clear_requests
        self._now = now
        self._refresh_profile = refresh_profile
        self._on_last_profile_removed = on_last_profile_removed
        self._mark_erased = mark_erased
        self._discard_usage = discard_usage
        self._legacy_child = legacy_child  # the child of the old root files, from config.toml
        self._wait_for_rule_write = wait_for_rule_write
        self._tray_session_of = tray_session_of  # asked before the child stops being accepted
        self._trays: dict[str, int] = {}  # kept until the removal succeeds: a retry cannot ask again
        self._lock = asyncio.Lock()

    async def deprovision(self, child_id: str) -> None:
        """Remove `child_id` from this PC; idempotent if the child is already gone."""
        cid = validate_child_id(child_id)
        async with self._lock:
            pending = set(self._tombstone.list())
            known = cid in self._engine.children()
            self._remember_tray(cid)
            # Written before the map is read: a damaged map must not stop the refusal.
            self._add_tombstone(cid, "profile")
            try:
                bound = self._profiles.children()
            except ProfileStoreCorrupt:
                bound = None  # erase anyway; `unbind` then fails and the removal is retried
            if bound is not None:
                if cid not in bound and cid not in pending and not known:
                    await self._finish_if_nobody_is_left()
                    self._tombstone.clear(cid)
                    log.info("deprovision_already_gone")
                    return
                if not bound - {cid}:
                    self._add_tombstone(cid, "device")
            await self._wipe_child(cid, self._trays.get(cid))
            self._trays.pop(cid, None)

    def _remember_tray(self, child_id: str) -> None:
        session = None if self._tray_session_of is None else self._tray_session_of(child_id)
        if session is not None:
            self._trays[child_id] = session

    def _add_tombstone(self, child_id: str, scope: DeprovisionScope) -> None:
        self._tombstone.add(child_id, scope=scope, started_at=self._now())

    async def _finish_if_nobody_is_left(self) -> None:
        """Idempotent, so it runs again after a crash or a lost tombstone left Windows changed."""
        if not self._profiles.children() and not self._engine.children():
            if self._on_last_profile_removed is not None:
                await self._on_last_profile_removed()

    async def resume_pending(self) -> None:
        """Finish any deprovisions left in `deprovision.json` after a crash or reboot."""
        async with self._lock:
            for cid in self._tombstone.list():
                await self._wipe_child(cid)

    async def _wipe_child(self, child_id: str, session: int | None = None) -> None:
        if self._mark_erased is not None:
            self._mark_erased(child_id)
        # The meter first: the engine announces "nobody", and the meter would save who leaves.
        self._meter.forget_child(child_id)
        await self._engine.remove_child(child_id)
        if self._discard_usage is not None:
            self._discard_usage(child_id)  # before the outbox: no row may be written after it
        if self._wait_for_rule_write is not None:
            # The tombstone prevents new writes. Let any earlier write finish before deletion.
            await self._wait_for_rule_write()
        delete_child_files(self._data_dir, child_id, legacy_child=self._legacy_child)
        self._outbox.clear_child(child_id)
        if session is None:
            await self._clear_requests(child_id)
        else:
            await self._clear_requests(child_id, session)
        self._profiles.unbind(child_id)
        # A one-child PC has no map: a stray removal must not create one, or its child loses his rules.
        nobody_left = not self._engine.children()
        if nobody_left:
            self._profiles.ensure_exists()
        if self._refresh_profile is not None:
            self._refresh_profile()
        if nobody_left and not self._profiles.children() and self._on_last_profile_removed is not None:
            await self._on_last_profile_removed()
        self._tombstone.clear(child_id)
        log.info("deprovision_completed")
