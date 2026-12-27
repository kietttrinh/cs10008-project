"""Record activated policies and applied commands in the child's local history.

One log per child of a shared PC (T-084): their versions are unrelated, so one shared log
would drop Minh's updates after An's v10 and compare one child's rules with the other's.

Owner: SV-Client · Task: T-075, T-084
"""

from __future__ import annotations

import asyncio
import socket
from collections.abc import Callable

import structlog
from ogk_core.domain.policy import Policy
from ogk_core.domain.rule_diff import RuleChange, RuleChangeCode, RuleChangeView, RuleParam, RulesSnapshot, diff_rules

from ogk_agent.modules.base import AgentContext, Module
from ogk_agent.modules.command_body import CommandBody
from ogk_agent.service.bus_messages import PolicyActivated
from ogk_agent.service.event_bus import EventBus
from ogk_agent.store.rule_changes import MAX_ITEMS, RuleChangeState, RuleChangeStore

log = structlog.get_logger()


class RuleChangeRecorder(Module):
    """Keep a local history of signed policies and applied parent commands.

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
        accepts: Callable[[str], bool] | None = None,
        policy_of: Callable[[str], Policy | None] | None = None,
    ) -> None:
        super().__init__(bus, ctx)
        # `store` serves a PC that was never paired; `store_for` gives each child his own log.
        self._store, self._store_for = store, store_for
        self._lock = asyncio.Lock()
        self._accepts = accepts
        self._policy_of = policy_of
        self._pending: set[asyncio.Task[None]] = set()
        # The engine also publishes when it starts with a cached policy.
        bus.subscribe(PolicyActivated, self._activated)

    async def start(self) -> None:
        """Leave the listener registered so cached policy activation can reach it.

        Owner: SV-Client · Task: T-075
        """

    async def stop(self) -> None:
        """Finish queued history writes before the service exits.

        Owner: SV-Client · Task: T-075
        """
        if self._pending:
            await asyncio.gather(*self._pending)
        await self.wait_for_write()

    async def wait_for_write(self) -> None:
        """Let an already admitted write finish before files are erased.

        Owner: SV-Client · Task: T-075
        """
        async with self._lock:
            pass

    def record_command(self, command: CommandBody, minutes: int) -> None:
        """Queue an executed command without waiting for its history file.

        Owner: SV-Client · Task: T-075
        """
        child = command.child_id
        if child is None:
            return
        policy = self._policy_of(child) if command.actor_display is None and self._policy_of is not None else None
        task = asyncio.create_task(self._write(child, lambda: self._append_command(command, minutes, policy)))
        self._pending.add(task)
        task.add_done_callback(self._pending.discard)

    def _append_command(self, command: CommandBody, minutes: int, policy: Policy | None) -> None:
        store = self._store_of(command.child_id)
        if store is None:
            return
        params: dict[str, RuleParam] = {} if command.kind == "lock" else {"minutes": minutes}
        actor = command.actor_display
        if actor is None and policy is not None and policy.version > 0:
            actor = policy.set_by_display
            params["actor_assumed"] = True
        # Without a signed name or policy, an empty actor lets the tray show its system label.
        item = RuleChange(
            version=0,
            ts=command.issued_at.isoformat(),
            actor_display=actor or "",
            action_code=RuleChangeCode(f"command.{command.kind}"),
            target=socket.gethostname()[:253],
            params=params,
        )
        store.append_command(command.cmd_id, item)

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
        await self._write(event.policy.child_id, lambda: self._record(event.policy))

    async def _write(self, child_id: str, write: Callable[[], None]) -> None:
        async with self._lock:
            # Removal fences new writes before waiting for a writer that has already started.
            if self._accepts is not None and not self._accepts(child_id):
                return
            worker = asyncio.create_task(asyncio.to_thread(self._try_write, write))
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

    @staticmethod
    def _try_write(write: Callable[[], None]) -> None:
        try:
            write()
        except (OSError, ValueError):
            log.warning("rule_changes_store_failed")

    def _record(self, policy: Policy) -> None:
        store = self._store_of(policy.child_id)
        if store is None:
            return
        state = store.load()
        if state is not None and policy.version <= state.processed_version:
            return
        snapshot = RulesSnapshot.from_policy(policy)
        changes = self._policy_changes(policy, snapshot, state)
        items = () if state is None else state.items
        last_cmd_ids = () if state is None else state.last_cmd_ids
        store.commit(policy.version, snapshot, items + changes, last_cmd_ids=last_cmd_ids)

    @staticmethod
    def _policy_changes(
        policy: Policy, snapshot: RulesSnapshot, state: RuleChangeState | None
    ) -> tuple[RuleChange, ...]:
        if state is None or state.snapshot is None:
            return (
                RuleChange(
                    version=policy.version,
                    ts=policy.issued_at.isoformat(),
                    actor_display=policy.set_by_display,
                    action_code=RuleChangeCode.FIRST_APPLIED,
                    target="",
                    params={},
                ),
            )
        changes = diff_rules(
            state.snapshot, snapshot, set_by=policy.set_by_display, ts=policy.issued_at, version=policy.version
        )
        if policy.version > state.processed_version + 1:
            merged = {"merged": True, "from_version": state.processed_version, "to_version": policy.version}
            return tuple(item.model_copy(update={"params": item.params | merged}) for item in changes)
        return changes
