"""Keep the latest trusted policy in force and track offline enforcement.

Owner: SV-Client · Task: T-010
"""

from __future__ import annotations

import asyncio
import contextvars
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

import structlog
from ogk_core.domain.offline import NORMAL_RULES, EffectiveRules, ModeName, OfflinePolicyStrategy, offline_age
from ogk_core.domain.policy import Policy, safe_default_policy
from ogk_core.domain.policy_parser import PolicyParseError, parse_policy_body_with_report
from ogk_core.protocol.messages import SignedEnvelope

from ogk_agent.modules.base import AgentContext, HealthReport, Module
from ogk_agent.modules.policy_verifier import PolicyVerifier, Rejected
from ogk_agent.service.bus_messages import (
    OfflineModeChanged,
    PolicyActivated,
    PolicyReceived,
    PolicyRejected,
    ServerContact,
)
from ogk_agent.service.event_bus import EventBus
from ogk_agent.store.policy_cache import MAX_CACHE_BYTES, PolicyCache, PolicyCacheCorrupt

log = structlog.get_logger()

# True while this task is inside the update lock. A subscriber that publishes a new
# PolicyReceived from INSIDE an activation or rejection handler would otherwise wait for
# a lock that its own task holds (asyncio locks are not re-entrant), so such an event is
# queued as a separate task instead.
_IN_UPDATE: contextvars.ContextVar[bool] = contextvars.ContextVar("policy_engine_in_update", default=False)


class PolicyEngine(Module):
    """Give other modules a trusted policy even if the latest update cannot be used.

    Owner: SV-Client · Task: T-010
    """

    name = "policy_engine"

    def __init__(
        self,
        bus: EventBus,
        ctx: AgentContext,
        *,
        verifier: PolicyVerifier | None,
        child_id: str | None,
        cache: PolicyCache,
        strategy: OfflinePolicyStrategy,
        standalone: bool,
        exempt_domains: Iterable[str],
        fallback_block_suffixes: Iterable[str] = (),
        tz_name_for_default: str = "UTC",
        offline_check_interval_sec: float = 60.0,
    ) -> None:
        super().__init__(bus, ctx)
        if verifier is not None and child_id is not None and verifier.child_id != child_id:
            raise ValueError("engine and verifier must use the same child_id")
        self._verifier = verifier
        self._child_id = child_id
        self._cache = cache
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
        self._cache_error = False
        self._version_floor = 0  # highest version this process has accepted; never lowered
        self._late_updates: set[asyncio.Task[None]] = set()
        self.active_policy: Policy | None = None
        self.last_policy_error: str | None = None
        self.offline_mode: ModeName = "normal"
        self._effective_rules = NORMAL_RULES

    async def start(self) -> None:
        """Wait for any stop or start to finish so there is only one ticker."""
        async with self._lifecycle_lock:
            await self._start()

    async def _start(self) -> None:
        """Recheck the disk copy and reset the state that subscribers see on each start."""
        if self._running:
            return
        self.offline_mode = "normal"
        self._effective_rules = NORMAL_RULES
        self.last_policy_error = None
        if not self._subscribed:
            self.bus.subscribe(PolicyReceived, self._on_policy_received)
            self.bus.subscribe(ServerContact, self._on_server_contact)
            self._subscribed = True

        cached = self._load_cached_policy()
        if isinstance(cached, Policy):
            # A policy placed on disk by hand or by the dev signer has no floor file yet:
            # write it now so a later older copy cannot roll the agent back.
            self._remember_floor(cached.version)
        policy = cached if isinstance(cached, Policy) else self._fallback_policy()
        self.active_policy = policy
        self._running = True
        try:
            if isinstance(cached, Rejected):
                await self._reject(cached)
            async with self._update_lock:
                # A rejection subscriber can deliver a replacement before startup resumes.
                if self.active_policy is policy:
                    await self._announce_activation(policy)
            self._ticker = asyncio.create_task(self._tick_offline())
        except BaseException:
            # Cancellation must leave the module able to start again.
            self._running = False
            raise

    def _fallback_policy(self) -> Policy:
        """The built-in policy used when no valid one exists (first start, refused cache)."""
        return safe_default_policy(
            child_id=self._child_id or "",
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
        if self._cache_error:
            flags.add("policy_cache_error")
        return frozenset(flags)

    def _load_cached_policy(self) -> Policy | Rejected | None:
        """Accept the saved version again at startup, while refusing older disk copies."""
        try:
            envelope = self._cache.load()
        except PolicyCacheCorrupt:
            return Rejected("malformed", None)
        return None if envelope is None else self._check_policy(envelope, current_version=self._floor() - 1)

    def _check_policy(self, envelope: SignedEnvelope, current_version: int) -> Policy | Rejected:
        """Read settings only after verification so unsigned values cannot affect enforcement."""
        if self._verifier is None:
            # With no pinned keys, every key identifier is unknown to this device.
            return Rejected("unknown_kid", None)
        version: int | None = None
        try:
            verified = self._verifier.check(envelope, current_version)
            version = verified.version if isinstance(verified, Rejected) else verified.body["version"]
            if version is not None and len(envelope.model_dump_json().encode("utf-8")) > MAX_CACHE_BYTES:
                return Rejected("malformed", version)
            if isinstance(verified, Rejected):
                return verified
            parsed = parse_policy_body_with_report(verified.body, exempt_domains=self._exempt_domains)
        except PolicyParseError:
            return Rejected("malformed", version)
        except Exception:
            return Rejected("malformed", None)
        if parsed.dropped_exempt_rules:
            log.warning("nt6_rule_ignored", count=len(parsed.dropped_exempt_rules))
        return parsed.policy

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
        """Verify, store and announce one update. Runs under the update lock."""
        if not self._running or self.active_policy is None:
            return
        try:
            current_version = max(self.active_policy.version, self._floor() - 1)
            incoming = self._check_policy(event.envelope, current_version)
            if isinstance(incoming, Rejected):
                await self._reject(incoming)
                return
            if event.source != "cache":
                self._save(event.envelope, incoming.version)
            else:
                self._remember_floor(incoming.version)
            self.active_policy = incoming
            self.last_policy_error = None
            await self._announce_activation(incoming)
        except Exception:
            log.error("policy_event_failed")

    def _save(self, envelope: SignedEnvelope, version: int) -> None:
        """Try to persist a verified policy while allowing enforcement if the disk is unavailable."""
        try:
            self._cache.save(envelope)
            self._cache.save_floor(max(version, self._floor()))
        except OSError:
            self._cache_error = True
            log.warning("policy_cache_write_failed")
        else:
            self._cache_error = False
        self._version_floor = max(self._version_floor, version)

    def _floor(self) -> int:
        """The version floor: the larger of the file and what this process already accepted."""
        return max(self._version_floor, self._cache.load_floor())

    def _remember_floor(self, version: int) -> None:
        """Keep the floor in memory and try to persist it (a failed write only sets the flag)."""
        self._version_floor = max(self._version_floor, version)
        if self._cache.load_floor() >= version:
            return
        try:
            self._cache.save_floor(version)
        except OSError:
            self._cache_error = True
            log.warning("policy_cache_write_failed")

    async def _reject(self, rejected: Rejected) -> None:
        self.last_policy_error = rejected.code
        log.warning("policy_rejected", code=rejected.code, version=rejected.version)
        await self.bus.publish(PolicyRejected(rejected.code, rejected.version))

    async def _announce_activation(self, policy: Policy) -> None:
        log.info("policy_activated", version=policy.version)
        await self.bus.publish(PolicyActivated(policy))
        await self.refresh_offline()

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
            await self.refresh_offline()

    async def refresh_offline(self) -> None:
        """Update enforcement rules and tell subscribers only when the mode changes."""
        policy = self.active_policy
        if not self._running or policy is None:
            return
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
                await self.bus.publish(OfflineModeChanged(mode))
        except Exception:
            log.error("policy_offline_refresh_failed")

    def effective_rules(self) -> EffectiveRules:
        """Return the last computed rules so the meter can apply the same offline decision."""
        return self._effective_rules
