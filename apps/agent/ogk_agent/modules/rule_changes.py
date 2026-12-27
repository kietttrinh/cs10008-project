"""Record changes when a verified policy becomes active, including at startup.

One log per child of a shared PC (T-084): their versions are unrelated, so one shared log
would drop Minh's updates after An's v10 and compare one child's rules with the other's.

Owner: SV-Client · Task: T-075, T-084
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable

import structlog
from ogk_core.domain.policy import Policy
from ogk_core.domain.rule_diff import RuleChange, RuleChangeCode, RuleChangeView, RulesSnapshot, diff_rules

from ogk_agent.modules.base import AgentContext, Module
from ogk_agent.service.bus_messages import PolicyActivated
from ogk_agent.service.event_bus import EventBus
from ogk_agent.store.rule_changes import MAX_ITEMS, RuleChangeStore

log = structlog.get_logger()


class RuleChangeRecorder(Module):
    """Keep the local history in sync with the latest signed policy.

    Owner: SV-Client · Task: T-075
    """

    name = "rule_changes"

    def __init__(
        self,
        bus: EventBus,
        ctx: AgentContext,
        *,
        store: RuleChangeStore | None = None,
        store_for: Callable[[str], RuleChangeStore] | None = None,
    ) -> None:
        super().__init__(bus, ctx)
        # `store` serves a PC that was never paired; `store_for` gives each child his own log.
        self._store, self._store_for = store, store_for
        self._lock = asyncio.Lock()
        # The engine also publishes when it starts with a cached policy.
        bus.subscribe(PolicyActivated, self._activated)

    async def start(self) -> None:
        """Leave the listener registered so cached policy activation can reach it.

        Owner: SV-Client · Task: T-075
        """

    async def stop(self) -> None:
        """Wait for an in-progress commit before the service exits.

        Owner: SV-Client · Task: T-075
        """
        async with self._lock:
            pass

    def read(self, child_id: str | None, limit: int = MAX_ITEMS) -> tuple[RuleChangeView, ...]:
        """One child's log. A tray must get the log of the child of its own session only.

        Owner: SV-Client · Task: T-084
        """
        store = self._store_of(child_id)
        return () if store is None else store.read(limit)

    def _store_of(self, child_id: str | None) -> RuleChangeStore | None:
        if self._store_for is None:
            return self._store
        return self._store_for(child_id) if child_id else self._store

    async def _activated(self, event: PolicyActivated) -> None:
        if event.policy.version == 0:
            return
        async with self._lock:
            worker = asyncio.create_task(asyncio.to_thread(self._record, event.policy))
            # Cancelling the caller cannot stop the thread. Keep the lock until the write ends.
            cancelled = False
            while not worker.done():
                try:
                    await asyncio.shield(worker)
                except asyncio.CancelledError:
                    cancelled = True
            worker.result()
            if cancelled:
                raise asyncio.CancelledError

    def _record(self, policy: Policy) -> None:
        try:
            store = self._store_of(policy.child_id)
            if store is None:
                return
            state = store.load()
            if state is not None and policy.version <= state.processed_version:
                return
            snapshot = RulesSnapshot.from_policy(policy)
            if state is None:
                items = (
                    RuleChange(
                        version=policy.version,
                        ts=policy.issued_at.isoformat(),
                        actor_display=policy.set_by_display,
                        action_code=RuleChangeCode.FIRST_APPLIED,
                        target="",
                        params={},
                    ),
                )
                store.commit(policy.version, snapshot, items)
                return
            changes = diff_rules(
                state.snapshot, snapshot, set_by=policy.set_by_display, ts=policy.issued_at, version=policy.version
            )
            if policy.version > state.processed_version + 1:
                merged = {"merged": True, "from_version": state.processed_version, "to_version": policy.version}
                changes = tuple(item.model_copy(update={"params": item.params | merged}) for item in changes)
            store.commit(policy.version, snapshot, state.items + changes)
        except (OSError, ValueError):
            log.warning("rule_changes_store_failed")
