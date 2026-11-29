"""Keep the latest trusted policy in force and track offline enforcement.

Owner: SV-Client · Task: T-010
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterable
from datetime import datetime
from zoneinfo import ZoneInfo

import structlog
from ogk_core.domain.offline import NORMAL_RULES, EffectiveRules, ModeName, OfflinePolicyStrategy, offline_age
from ogk_core.domain.policy import Policy, safe_default_policy
from ogk_core.domain.policy_parser import PolicyParseError, parse_policy_body_with_report
from ogk_core.protocol.messages import SignedEnvelope

from ogk_agent.modules.base import AgentContext, HealthReport, Module
from ogk_agent.modules.policy_verifier import PolicyVerifier, Rejected
from ogk_agent.service.bus_events import (
    OfflineModeChanged,
    PolicyActivated,
    PolicyReceived,
    PolicyRejected,
    ServerContact,
)
from ogk_agent.service.event_bus import EventBus
from ogk_agent.store.policy_cache import PolicyCache, PolicyCacheCorrupt

log = structlog.get_logger()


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
        exempt_domains: Iterable[str] = (),
        tz_name_for_default: str = "UTC",
        offline_check_interval_sec: float = 60.0,
    ) -> None:
        super().__init__(bus, ctx)
        self._verifier = verifier
        self._child_id = child_id
        self._cache = cache
        self._strategy = strategy
        self._standalone = standalone
        self._exempt_domains = tuple(exempt_domains)  # A generator must work for every policy.
        self._default_tz = ZoneInfo(tz_name_for_default)
        self._offline_check_interval_sec = offline_check_interval_sec
        self._last_contact: datetime | None = None
        self._running = False
        self._subscribed = False
        self._ticker: asyncio.Task[None] | None = None
        self._cache_error = False
        self.active_policy: Policy | None = None
        self.last_policy_error: str | None = None
        self.offline_mode: ModeName = "normal"
        self._effective_rules = NORMAL_RULES

    async def start(self) -> None:
        """Recheck the disk copy before letting other modules enforce it."""
        if self._running:
            return
        if not self._subscribed:
            self.bus.subscribe(PolicyReceived, self._on_policy_received)
            self.bus.subscribe(ServerContact, self._on_server_contact)
            self._subscribed = True

        cached = self._load_cached_policy()
        policy = (
            cached
            if isinstance(cached, Policy)
            else safe_default_policy(
                child_id=self._child_id or "",
                now=self.ctx.trusted_time.now(),
                tz=self._default_tz,
            )
        )
        self._running = True
        try:
            self.active_policy = policy
            self.last_policy_error = None
            if isinstance(cached, Rejected):
                await self._reject(cached)
            # A rejection subscriber can deliver a replacement before startup resumes.
            if self._running and self.active_policy is policy:
                await self._announce_activation(policy)
            if self._running:
                self._ticker = asyncio.create_task(self._tick_offline())
        except BaseException:
            # Cancellation must leave the module able to start again.
            self._running = False
            raise

    async def stop(self) -> None:
        """Pause the subscribers and wait for the timer to finish cancelling."""
        self._running = False
        ticker, self._ticker = self._ticker, None
        if ticker is not None and ticker is not asyncio.current_task():
            ticker.cancel()
            await asyncio.gather(ticker, return_exceptions=True)

    async def health(self) -> HealthReport:
        """Report whether the engine is accepting policy and contact events."""
        return HealthReport(True) if self._running else HealthReport(False, "not_started")

    def flags(self) -> frozenset[str]:
        """Report fallback use and persistence errors for the heartbeat."""
        flags = set()
        if self.active_policy is not None and self.active_policy.version == 0:
            flags.add("policy_invalid")
        if self._cache_error:
            flags.add("policy_cache_error")
        return frozenset(flags)

    def _load_cached_policy(self) -> Policy | Rejected | None:
        """Check cached policies from version zero because the cache is the startup baseline."""
        try:
            envelope = self._cache.load()
        except PolicyCacheCorrupt:
            return Rejected("malformed", None)
        return None if envelope is None else self._check_policy(envelope, current_version=0)

    def _check_policy(self, envelope: SignedEnvelope, current_version: int) -> Policy | Rejected:
        """Read settings only after verification so unsigned values cannot affect enforcement."""
        if self._verifier is None:
            # With no pinned keys, every key identifier is unknown to this device.
            return Rejected("unknown_kid", None)
        version: int | None = None
        try:
            verified = self._verifier.check(envelope, current_version)
            if isinstance(verified, Rejected):
                return verified
            version = verified.body["version"]
            parsed = parse_policy_body_with_report(verified.body, exempt_domains=self._exempt_domains)
        except PolicyParseError:
            return Rejected("malformed", version)
        except Exception:
            return Rejected("malformed", None)
        if parsed.dropped_exempt_rules:
            log.warning("nt6_rule_ignored", count=len(parsed.dropped_exempt_rules))
        return parsed.policy

    async def _on_policy_received(self, event: PolicyReceived) -> None:
        """Keep the current policy and cache intact when an incoming update is refused."""
        if not self._running or self.active_policy is None:
            return
        try:
            incoming = self._check_policy(event.envelope, self.active_policy.version)
            if isinstance(incoming, Rejected):
                await self._reject(incoming)
                return
            if event.source != "cache":
                self._save(event.envelope)
            self.active_policy = incoming
            self.last_policy_error = None
            await self._announce_activation(incoming)
        except Exception:
            log.error("policy_event_failed")

    def _save(self, envelope: SignedEnvelope) -> None:
        """Try to persist a verified policy while allowing enforcement if the disk is unavailable."""
        try:
            self._cache.save(envelope)
        except OSError:
            self._cache_error = True
            log.warning("policy_cache_write_failed")
        else:
            self._cache_error = False

    async def _reject(self, rejected: Rejected) -> None:
        self.last_policy_error = rejected.code
        await self.bus.publish(PolicyRejected(rejected.code, rejected.version))

    async def _announce_activation(self, policy: Policy) -> None:
        await self.bus.publish(PolicyActivated(policy))
        await self.refresh_offline()

    async def _on_server_contact(self, event: ServerContact) -> None:
        """Recompute enforcement after a successful heartbeat so a child can leave offline mode promptly."""
        if self._running:
            self._last_contact = event.server_time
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
            trusted_now = self.ctx.trusted_time.now()
            age = offline_age(
                trusted_now=trusted_now,
                expires_at=policy.expires_at,
                last_contact=self._last_contact,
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
