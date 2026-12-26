"""Collect site activity without taking part in DNS decisions. Owner: SV-Client · Task: T-103, T-084."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Sequence
from datetime import datetime

import structlog
from ogk_core.domain.query_tally import QueryTally
from ogk_core.domain.registrable import PublicSuffixes, registrable_domain
from ogk_core.domain.usage_buckets import BucketContext, ClosedBucket

from ogk_agent.modules.base import AgentContext, Module
from ogk_agent.modules.profile_scope import ProfileScope
from ogk_agent.modules.reporting_gate import ReportingGate
from ogk_agent.service.bus_messages import ActiveProfileChanged, PolicyActivated, PowerEvent
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.resources import find_public_suffixes

log = structlog.get_logger()


class DomainQueryUsage(Module):
    """Own the tally and its flushes so DNS listeners can stop and restart independently."""

    name = "domain_query_usage"

    def __init__(
        self,
        bus: EventBus,
        ctx: AgentContext,
        gate: ReportingGate,
        sink: Callable[[Sequence[ClosedBucket]], None],
    ) -> None:
        super().__init__(bus, ctx)
        self._gate = gate
        self._sink = sink
        self._suffixes: PublicSuffixes | None = None
        self._tally = QueryTally()
        self._pending: list[ClosedBucket] = []
        self._last_trusted: datetime | None = None
        self._context: BucketContext | None = None
        self._versions: dict[str, int] = {}  # newest policy seen per child: they are unrelated
        self._task: asyncio.Task[None] | None = None
        self._suspended = False
        self._loaded = False
        self._reported_drops = 0
        self._purge_epoch = 0  # grows on every local purge, so a lookup that began before one can be recognised
        self._scope = ProfileScope()
        bus.subscribe(ActiveProfileChanged, self._on_profile)
        bus.subscribe(PolicyActivated, self._on_policy)
        bus.subscribe(PowerEvent, self._on_power)

    async def start(self) -> None:
        # Load once per agent instance, including if the supervisor restarts this module.
        if not self._loaded:
            self._suffixes = find_public_suffixes(self.ctx.data_dir)
            self._loaded = True
        if self._suffixes is not None and self._task is None:
            self._task = asyncio.create_task(self._tick())

    async def stop(self) -> None:
        task, self._task = self._task, None
        if task is not None:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        self._flush()

    def admit(self) -> int | None:
        """Called when a lookup ARRIVES: a ticket (the purge epoch) if it may be counted, else `None`.

        Why a ticket: the reply can leave much later than the query arrived. `observe` needs to know the state at
        arrival (locked screen, purge) and not only the state at the moment the reply is sent.
        """
        if self._task is None or self._suspended or self._context is None or self._suffixes is None:
            return None
        if not self.ctx.trusted_time.has_server_time():
            return None  # `observe` would also refuse until the clock has met the server; match it at arrival
        return self._purge_epoch if self._gate.open() else None

    def observe(self, qname: str, qtype: str, blocked: bool, nt6: bool, ticket: object | None = None) -> None:
        """Reduce an eligible query to its site before putting anything in the tally.

        The query counts only if it was admitted on arrival, no purge happened since, and the reporting gate is
        still open now (a lock while the reply was in flight also stops it).
        """
        context, suffixes = self._context, self._suffixes
        now = self._trusted_now()
        if now is None or blocked or nt6 or qtype not in {"A", "AAAA", "CNAME"}:
            return
        if self._task is None or self._suspended or context is None or suffixes is None:
            return
        # `type(...) is int`: a bool equals 0 or 1 in Python and must never pass for an epoch.
        if type(ticket) is not int or ticket != self._purge_epoch or not self._gate.open():
            return
        if qname.lower().removesuffix(".").endswith((".arpa", ".local")):
            return
        site = registrable_domain(qname, suffixes)
        if site is None:
            return
        # The timer writes rows outside the reply handler, even if this query closed a bucket.
        self._pending.extend(self._tally.observe(context, site, now))

    def discard(self, child_id: str | None = None) -> None:
        """Delete in-flight and closed-but-unwritten rows during a local purge.

        With a `child_id`, only that child's rows go; a sibling's stay queued.
        """
        current = None if self._context is None else self._context.child_id
        if child_id is None or child_id == current:
            self._purge_epoch += 1  # lookups still waiting for their reply must not bring the data back
        if child_id is None:
            self._drop_unwritten()
            return
        self._tally.discard(child_id)
        self._pending = [row for row in self._pending if row.context.child_id != child_id]

    def _drop_unwritten(self) -> None:
        self._tally.discard()
        self._pending.clear()

    async def _tick(self) -> None:
        # An idle hour must close even if the device never makes another query.
        while True:
            await asyncio.sleep(1)
            self.close_due()

    def close_due(self) -> None:
        self._flush(elapsed_only=True)

    def _flush(self, *, elapsed_only: bool = False) -> None:
        try:
            now = self._trusted_now()
            if now is None:
                return
            rows = self._pending
            self._pending = []
            rows.extend(self._tally.close_due(now) if elapsed_only else self._tally.flush_all(now))
            if rows:
                self._sink(rows)
            dropped = self._tally.dropped_sites - self._reported_drops
            if dropped:
                log.warning("dns_usage_sites_dropped", count=dropped)
                self._reported_drops += dropped
        except Exception:
            log.warning("dns_usage_flush_failed")

    def _trusted_now(self) -> datetime | None:
        trusted = self.ctx.trusted_time
        if not trusted.has_server_time():
            return None
        now = trusted.now()
        if self._last_trusted is not None and now < self._last_trusted:
            # Even rows that already closed can have future timestamps after a correction. This is not a purge:
            # a lookup that arrived before the correction was made with a correct clock reading and may still count.
            self._drop_unwritten()
        self._last_trusted = now
        return now

    async def _on_profile(self, event: ActiveProfileChanged) -> None:
        """Close the previous child's rows; a reply still in flight is counted for nobody."""
        if not self._scope.switch(event):
            return
        self._flush()
        self._context = None
        self._purge_epoch += 1

    async def _on_policy(self, event: PolicyActivated) -> None:
        policy = event.policy
        if self._scope.told and not self._scope.accepts(policy.child_id):
            return
        self._scope.learn(policy.child_id)
        if policy.version < self._versions.get(policy.child_id, -1):
            return
        # A revised policy can reuse its id. Flush on activation just as the screen-time meter does.
        self._flush()
        self._context = BucketContext(policy.child_id, policy.policy_id, policy.tz.key)
        self._versions[policy.child_id] = policy.version

    async def _on_power(self, event: PowerEvent) -> None:
        self._suspended = event.kind == "suspend"
        if self._suspended:
            self._flush()
