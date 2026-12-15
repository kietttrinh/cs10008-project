"""Record changes when a verified policy becomes active, including at startup.

Owner: SV-Client · Task: T-075
"""

from __future__ import annotations

import asyncio

import structlog
from ogk_core.domain.policy import Policy
from ogk_core.domain.rule_diff import RuleChange, RuleChangeCode, RulesSnapshot, diff_rules

from ogk_agent.modules.base import AgentContext, Module
from ogk_agent.service.bus_messages import PolicyActivated
from ogk_agent.service.event_bus import EventBus
from ogk_agent.store.rule_changes import RuleChangeStore

log = structlog.get_logger()


class RuleChangeRecorder(Module):
    """Keep the local history in sync with the latest signed policy.

    Owner: SV-Client · Task: T-075
    """

    name = "rule_changes"

    def __init__(self, bus: EventBus, ctx: AgentContext, *, store: RuleChangeStore) -> None:
        super().__init__(bus, ctx)
        self._store = store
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
            state = self._store.load()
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
                self._store.commit(policy.version, snapshot, items)
                return
            changes = diff_rules(
                state.snapshot, snapshot, set_by=policy.set_by_display, ts=policy.issued_at, version=policy.version
            )
            if policy.version > state.processed_version + 1:
                merged = {"merged": True, "from_version": state.processed_version, "to_version": policy.version}
                changes = tuple(item.model_copy(update={"params": item.params | merged}) for item in changes)
            self._store.commit(policy.version, snapshot, state.items + changes)
        except (OSError, ValueError):
            log.warning("rule_changes_store_failed")
