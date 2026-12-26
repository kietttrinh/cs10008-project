"""Keep the latest trusted policy in force and track offline enforcement.

One `PolicySlot` per bound child (T-084). Only the slot of the child at the console is
announced on the bus; an update for another child is verified and saved quietly.

Order when the console switches from one child to another: every consumer subscribes to
`ActiveProfileChanged` in its constructor, the engine subscribes in `start()`, so it runs
LAST. Each consumer has dropped the old child's rules before the new `PolicyActivated`
arrives, and each also ignores a policy whose `child_id` is not its current child.

Owner: SV-Client · Task: T-010, T-084
"""

from __future__ import annotations

import asyncio
import contextvars
from collections.abc import Callable, Iterable
from datetime import UTC, datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo

import structlog
from ogk_core.domain.offline import NORMAL_RULES, EffectiveRules, ModeName, OfflinePolicyStrategy, offline_age
from ogk_core.domain.policy import Policy, safe_default_policy
from ogk_core.domain.policy_parser import ParseResult, parse_policy_body_with_report
from ogk_core.protocol.messages import SignedEnvelope

from ogk_agent.modules.base import AgentContext, HealthReport, Module
from ogk_agent.modules.policy_slot import PolicySlot
from ogk_agent.modules.policy_verifier import PolicyVerifier, Rejected
from ogk_agent.service.bus_messages import (
    ActiveProfileChanged,
    OfflineModeChanged,
    PolicyActivated,
    PolicyReceived,
    PolicyRejected,
    ServerContact,
)
from ogk_agent.service.event_bus import EventBus
from ogk_agent.store.policy_cache import PolicyCache

log = structlog.get_logger()

# True while this task is inside the update lock. A subscriber that publishes a new
# PolicyReceived from INSIDE an activation or rejection handler would otherwise wait for
# a lock that its own task holds (asyncio locks are not re-entrant), so such an event is
# queued as a separate task instead.
_IN_UPDATE: contextvars.ContextVar[bool] = contextvars.ContextVar("policy_engine_in_update", default=False)

# Builds the verifier and the cache of one child.
SlotFactory = Callable[[str], tuple[PolicyVerifier | None, PolicyCache]]


def _parse(body: dict[str, Any], *, exempt_domains: tuple[str, ...]) -> ParseResult:
    """Looked up at call time, so a test that replaces the parser reaches every slot."""
    return parse_policy_body_with_report(body, exempt_domains=exempt_domains)


class PolicyEngine(Module):
    """Give other modules a trusted policy even if the latest update cannot be used.

    `cache` (with `verifier` and `child_id`) is the slot that is active from the start: the
    single child of an older pairing, or the PC that was never paired. Leave `cache` out and
    pass `children` with `slot_for` when the child at the console has to be found first.

    Owner: SV-Client · Task: T-010, T-084
    """

    name = "policy_engine"

    def __init__(
        self,
        bus: EventBus,
        ctx: AgentContext,
        *,
        verifier: PolicyVerifier | None = None,
        child_id: str | None = None,
        cache: PolicyCache | None = None,
        strategy: OfflinePolicyStrategy,
        standalone: bool,
        exempt_domains: Iterable[str],
        fallback_block_suffixes: Iterable[str] = (),
        tz_name_for_default: str = "UTC",
        offline_check_interval_sec: float = 60.0,
        slot_for: SlotFactory | None = None,
        children: Iterable[str] = (),
    ) -> None:
        super().__init__(bus, ctx)
        if verifier is not None and child_id is not None and verifier.child_id != child_id:
            raise ValueError("engine and verifier must use the same child_id")
        self._verifier = verifier
        self._child_id = child_id
        self._strategy = strategy
        self._standalone = standalone
        self._exempt_domains = tuple(exempt_domains)  # A generator must work for every policy.
        self._fallback_block_suffixes = tuple(fallback_block_suffixes)
        self._lifecycle_lock = asyncio.Lock()
        self._update_lock = asyncio.Lock()
        self._default_tz = ZoneInfo(tz_name_for_default)
        self._offline_check_interval_sec = offline_check_interval_sec
        self._last_contact_mono: float | None = None
        self._last_server_time: datetime | None = None
        self._running = self._subscribed = False
        self._ticker: asyncio.Task[None] | None = None
        self._late_updates: set[asyncio.Task[None]] = set()
        self.active_policy: Policy | None = None
        self.last_policy_error: str | None = None
        self.offline_mode: ModeName = "normal"
        self._accepts_child: Callable[[str], bool] = lambda _child: True
        self._effective_rules = NORMAL_RULES
        self._slot_for = slot_for
        self._slots: dict[str | None, PolicySlot] = {}
        self._active: PolicySlot | None = None
        if cache is not None:
            self._active = self._slots[child_id] = self._new_slot(child_id, verifier, cache)
        for child in children:
            self.add_child(child)

    # ------------------------------------------------------------ children

    @property
    def active_child(self) -> str | None:
        """The child whose policy is in force, or None.

        Owner: SV-Client · Task: T-084
        """
        return None if self._active is None else self._active.child_id

    def children(self) -> frozenset[str]:
        """Every child bound to this PC.

        Owner: SV-Client · Task: T-084
        """
        return frozenset(child for child in self._slots if child is not None)

    def policy_versions(self) -> dict[str, int]:
        """Version of each child's signed policy, 0 when there is none.

        Owner: SV-Client · Task: T-084
        """
        return {child: slot.version for child, slot in self._slots.items() if child is not None}

    def policy_of(self, child_id: str) -> Policy | None:
        """The signed policy of one bound child, active or not.

        Owner: SV-Client · Task: T-084
        """
        slot = self._slots.get(child_id)
        return None if slot is None else slot.policy

    def set_child_filter(self, accepts: Callable[[str], bool]) -> None:
        """Never load or activate a child `accepts` refuses: his data is being deleted.

        Owner: SV-Client · Task: T-084
        """
        self._accepts_child = accepts

    def add_child(self, child_id: str) -> None:
        """Bind a child and load its saved policy. Binding it twice changes nothing.

        Owner: SV-Client · Task: T-084
        """
        if child_id in self._slots or not self._accepts_child(child_id):
            return
        if self._slot_for is None:
            raise ValueError("no_slot_factory")
        verifier, cache = self._slot_for(child_id)
        slot = self._slots[child_id] = self._new_slot(child_id, verifier, cache)
        slot.load()

    async def remove_child(self, child_id: str) -> None:
        """Forget a child. The lock makes sure no update is still writing its files.

        Owner: SV-Client · Task: T-084
        """
        async with self._update_lock:
            slot = self._slots.pop(child_id, None)
            if slot is None or slot is not self._active:
                return
            self._deactivate()
        # Outside the lock: this engine's own handler takes it.
        await self.bus.publish(ActiveProfileChanged(None, False))

    def _new_slot(self, child_id: str | None, verifier: PolicyVerifier | None, cache: PolicyCache) -> PolicySlot:
        return PolicySlot(child_id, verifier, cache, self._exempt_domains, _parse)

    # ------------------------------------------------------------ lifecycle

    async def start(self) -> None:
        """Wait for any stop or start to finish so there is only one ticker."""
        async with self._lifecycle_lock:
            await self._start()

    async def _start(self) -> None:
        """Recheck the disk copies and reset the state that subscribers see on each start."""
        if self._running:
            return
        self.offline_mode = "normal"
        self._effective_rules = NORMAL_RULES
        self.last_policy_error = None
        if not self._subscribed:
            self.bus.subscribe(PolicyReceived, self._on_policy_received)
            self.bus.subscribe(ServerContact, self._on_server_contact)
            self.bus.subscribe(ActiveProfileChanged, self._on_profile)
            self._subscribed = True
        for slot in list(self._slots.values()):
            slot.load()
        active = self._active
        policy = None if active is None else active.policy or self._fallback_policy()
        self.active_policy = policy
        self._running = True
        try:
            if active is not None and policy is not None:
                await self._announce_start(active, policy)
            self._ticker = asyncio.create_task(self._tick_offline())
        except BaseException:
            # Cancellation must leave the module able to start again.
            self._running = False
            raise

    async def _announce_start(self, slot: PolicySlot, policy: Policy) -> None:
        """Report a refused cache first, then the policy in force."""
        self.last_policy_error = slot.error
        if slot.rejection is not None:
            await self._reject(slot.rejection, slot)
        async with self._update_lock:
            # A rejection subscriber can deliver a replacement before startup resumes.
            if self.active_policy is policy:
                await self._announce_activation(policy)

    # ------------------------------------------------------------ profile switch

    async def _on_profile(self, event: ActiveProfileChanged) -> None:
        """Change which child's policy is in force. The same child is never announced twice."""
        async with self._update_lock:
            token = _IN_UPDATE.set(True)
            try:
                await self._switch(event.child_id)
            finally:
                _IN_UPDATE.reset(token)

    async def _switch(self, child_id: str | None) -> None:
        if child_id is not None and not self._accepts_child(child_id):
            child_id = None  # he signed in while being removed
        if child_id is not None and child_id == self.active_child:
            return
        if child_id is None:
            self._deactivate()
            return
        self.add_child(child_id)  # the resolver reads the local map, which is the bound set
        slot = self._active = self._slots[child_id]
        slot.retry_load()
        self.active_policy = slot.policy or self._fallback_policy()
        self.last_policy_error = slot.error
        if not self._running:
            return
        if slot.rejection is not None:
            await self._reject(slot.rejection, slot)
        await self._announce_activation(self.active_policy)

    def _deactivate(self) -> None:
        self._active = None
        self.active_policy = None
        self.last_policy_error = None
        self.offline_mode = "normal"
        self._effective_rules = NORMAL_RULES

    def _fallback_policy(self) -> Policy:
        """The built-in policy used when no valid one exists (first start, refused cache)."""
        return safe_default_policy(
            child_id=self.active_child or "",
            now=self.ctx.trusted_time.now(),
            tz=self._default_tz,
            block_suffixes=self._fallback_block_suffixes,
        )

    async def stop(self) -> None:
        """Pause the subscribers and wait for the timer to finish cancelling."""
        async with self._lifecycle_lock:
            self._running = False
            ticker, self._ticker = self._ticker, None
            if ticker is not None and ticker is not asyncio.current_task():
                ticker.cancel()
                await asyncio.gather(ticker, return_exceptions=True)

    async def health(self) -> HealthReport:
        """Report whether the engine is accepting policy and contact events."""
        return HealthReport(True) if self._running else HealthReport(False, "not_started")

    def flags(self) -> frozenset[str]:
        """Let the heartbeat tell whether the agent is using a fallback or an expired policy."""
        flags = set()
        policy = self.active_policy
        if policy is not None:
            if policy.version == 0:
                flags.add("policy_invalid")
            elif self.ctx.trusted_time.now() > policy.expires_at:
                flags.add("policy_expired")
        if any(slot.write_failed for slot in self._slots.values()):
            flags.add("policy_cache_error")
        return frozenset(flags)

    async def _on_policy_received(self, event: PolicyReceived) -> None:
        """Finish publishing one update before the next can reach any subscriber."""
        if _IN_UPDATE.get():
            # Published from inside one of our own notifications: handle it after the lock is free.
            # A fresh context: a copy of ours would still say "inside the lock" and defer forever.
            task = asyncio.create_task(self._on_policy_received(event), context=contextvars.Context())
            self._late_updates.add(task)
            task.add_done_callback(self._late_updates.discard)
            return
        async with self._update_lock:
            token = _IN_UPDATE.set(True)
            try:
                await self._apply_received(event)
            finally:
                _IN_UPDATE.reset(token)

    async def _apply_received(self, event: PolicyReceived) -> None:
        """Verify and store one update under the update lock; announce it if its child is active."""
        if not self._running:
            return
        try:
            slot = self._slot_claimed(event.envelope)
            if slot is None:
                await self._reject(self._refuse_unbound(event.envelope), None)
                return
            floor = slot.cache.read_floor()  # once: a second read could fail and look like a rollback
            if floor is None:
                # Not a refusal: saying "rollback" would stop the sync client from asking again.
                log.warning("policy_floor_unreadable")
                return
            if not slot.accepts_source(event.source):
                await self._reject(Rejected("rollback", None), slot)
                return
            incoming = slot.check(event.envelope, slot.current_version(floor))
            if isinstance(incoming, Rejected):
                await self._reject(incoming, slot)
                return
            await self._store(slot, event, incoming)
        except Exception:
            log.error("policy_event_failed")

    def _slot_claimed(self, envelope: SignedEnvelope) -> PolicySlot | None:
        """The slot the body names. Unverified here: that slot's verifier then proves it."""
        claimed = envelope.body.get("child_id") if isinstance(envelope.body, dict) else None
        return self._slots.get(claimed) if isinstance(claimed, str) else None

    def _refuse_unbound(self, envelope: SignedEnvelope) -> Rejected:
        """Ask any verifier for the reason: a bad signature must still be called a bad signature."""
        probe = self._active or next(iter(self._slots.values()), None)
        outcome = None if probe is None else probe.check(envelope, 0)
        return outcome if isinstance(outcome, Rejected) else Rejected("wrong_child", None)

    async def _store(self, slot: PolicySlot, event: PolicyReceived, incoming: Policy) -> None:
        if event.source != "cache":
            slot.save(event.envelope, incoming.version)
        else:
            slot.remember_floor(incoming.version)
        slot.policy, slot.error, slot.rejection = incoming, None, None
        slot.load_due = False  # the saved copy is not newer than this one
        if slot is not self._active:
            log.info("policy_stored_background", version=incoming.version)
            return
        self.active_policy = incoming
        self.last_policy_error = None
        await self._announce_activation(incoming)

    async def _reject(self, rejected: Rejected, slot: PolicySlot | None) -> None:
        """A refusal for a child who is not active must not show up as the active child's error."""
        if slot is not None:
            slot.error = rejected.code
        if slot is None or slot is self._active:
            self.last_policy_error = rejected.code
        log.warning("policy_rejected", code=rejected.code, version=rejected.version)
        child_id = None if slot is None else slot.child_id
        await self.bus.publish(PolicyRejected(rejected.code, rejected.version, child_id=child_id))

    async def _announce_activation(self, policy: Policy) -> None:
        log.info("policy_activated", version=policy.version)
        # Judged first: a PolicyActivated handler must not see the previous child's mode.
        mode = self._evaluate_offline()
        await self.bus.publish(PolicyActivated(policy))
        if mode is not None:
            await self.bus.publish(OfflineModeChanged(mode))

    async def _on_server_contact(self, event: ServerContact) -> None:
        """Refresh enforcement when a heartbeat carries a newer server time."""
        if not self._running:
            return
        if event.server_time.utcoffset() is None:
            log.warning("contact_ignored")
            return
        server_time = event.server_time.astimezone(UTC)
        if self._last_server_time is not None and server_time <= self._last_server_time:
            return
        self._last_server_time = server_time
        self._last_contact_mono = self.ctx.clock.monotonic()
        await self.refresh_offline()

    async def _tick_offline(self) -> None:
        """Check for expiry even when no policy or heartbeat arrives."""
        while self._running:
            await asyncio.sleep(self._offline_check_interval_sec)
            await self.retry_storage()
            await self.refresh_offline()

    async def retry_storage(self) -> None:
        """Finish what a held floor file stopped: storing a floor, or loading a saved policy.

        Without it an offline PC would run on the default policy until the next restart.

        Owner: SV-Client · Task: T-084
        """
        if not any(slot.load_due or slot.floor_due for slot in self._slots.values()):
            return
        async with self._update_lock:
            token = _IN_UPDATE.set(True)
            try:
                for slot in list(self._slots.values()):
                    slot.retry_floor()
                    if slot.retry_load() and slot is self._active:
                        await self._use_late_policy(slot)
            except Exception:  # the ticker must go on
                log.error("policy_storage_retry_failed")
            finally:
                _IN_UPDATE.reset(token)

    async def _use_late_policy(self, slot: PolicySlot) -> None:
        """Announce the policy that could be read at last.

        A refused copy is not published here: the sync client could be waiting for this lock and
        would take the refusal for one of the server's version.
        """
        self.last_policy_error = slot.error
        if slot.policy is not None and self._running:
            self.active_policy = slot.policy
            await self._announce_activation(slot.policy)

    async def refresh_offline(self) -> None:
        """Update enforcement rules and tell subscribers only when the mode changes."""
        mode = self._evaluate_offline()
        if mode is not None:
            await self.bus.publish(OfflineModeChanged(mode))

    def _evaluate_offline(self) -> ModeName | None:
        """Recompute the rules in force; return the mode only when it changed."""
        policy = self.active_policy
        if not self._running or policy is None:
            return None
        try:
            trusted_now = self.ctx.trusted_time.now().astimezone(UTC)
            last_contact = None
            if self._last_contact_mono is not None:
                # Measure heartbeat age independently of any correction to trusted time.
                elapsed = max(0.0, self.ctx.clock.monotonic() - self._last_contact_mono)
                last_contact = trusted_now - timedelta(seconds=elapsed)
            age = offline_age(
                trusted_now=trusted_now,
                expires_at=policy.expires_at,
                last_contact=last_contact,
                standalone=self._standalone,
            )
            self._effective_rules = self._strategy.effective(offline_age=age, local_now=policy.local(trusted_now))
            mode = self._effective_rules.mode
            if mode != self.offline_mode:
                self.offline_mode = mode
                return mode
        except Exception:
            log.error("policy_offline_refresh_failed")
        return None

    def effective_rules(self) -> EffectiveRules:
        """Return the last computed rules so the meter can apply the same offline decision."""
        return self._effective_rules
