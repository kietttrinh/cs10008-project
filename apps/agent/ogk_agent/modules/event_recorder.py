"""Record selected bus messages using the usage event schema.

Owner: SV-Client · Task: T-014
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Sequence
from ipaddress import ip_address
from uuid import NAMESPACE_URL, UUID, uuid5

import structlog
from ogk_core.domain.events import EventType, UsageEvent
from ogk_core.domain.policy import AppRule, DomainRule, ProcessInfo
from ogk_core.domain.usage_buckets import ClosedBucket

from ogk_agent.modules.base import AgentContext, HealthReport, Module
from ogk_agent.modules.dns_guard.pipeline import Verdict
from ogk_agent.modules.subjects import normalize_domain, sanitize_app_name, usage_subject
from ogk_agent.service.bus_messages import (
    ActiveProfileChanged,
    AppBlocked,
    ChildRequested,
    DomainBlocked,
    LockRequested,
    PolicyActivated,
    QuotaWarning,
    UnlockGranted,
)
from ogk_agent.service.event_bus import EventBus
from ogk_agent.store.outbox import Outbox
from ogk_agent.store.uuid7 import UUID7Generator

log = structlog.get_logger()
_REPEAT_LIMIT_SEC = 60
# The lock coordinator also treats five seconds without a periodic request as stale.
_LOCK_IDLE_SEC = 5


def make_dns_block_publisher(bus: EventBus) -> Callable[[str, Verdict], None]:
    """Schedule a block notification on the DNS loop using only its matched rule."""

    def on_block(_qname: str, verdict: Verdict) -> None:
        # The DNS handler can return its reply without waiting for any subscribers.
        if verdict.blocked and (suffix := normalize_domain(verdict.rule_suffix)):
            bus.publish_nowait(DomainBlocked(suffix, verdict.category, verdict.reason, verdict.set_by))

    return on_block


def _query_subject(name: str) -> str | None:
    subject = normalize_domain(name)
    if subject is None or "." not in subject:
        return None  # Block events can use a one-label suffix, but site usage needs a registrable name.
    try:
        ip_address(subject)
    except ValueError:
        return subject
    return None


def _uuid(value: str | UUID | None) -> UUID | None:
    if isinstance(value, UUID) or value is None:
        return value
    try:
        return UUID(value)
    except ValueError:
        return None


def _policy_uuid(policy_id: str | UUID) -> UUID:
    """A policy id that is not a UUID (the local safe default) gets a stable UUID derived from its text."""
    return _uuid(policy_id) or uuid5(NAMESPACE_URL, f"ogk:policy:{policy_id}")


class EventRecorder(Module):
    """Save usage events while running, with repeat suppression for busy producers.

    Owner: SV-Client · Task: T-014
    """

    name = "event_recorder"

    def __init__(
        self,
        bus: EventBus,
        ctx: AgentContext,
        outbox: Outbox,
        *,
        device_id: str | UUID | None = None,
        child_id: str | UUID | None = None,
        accepts: Callable[[str], bool] | None = None,
    ) -> None:
        super().__init__(bus, ctx)
        self._outbox = outbox
        self._device_id = _uuid(device_id)
        self._child_id = _uuid(child_id)
        self._shared = child_id is None  # several children: a report nobody owns is not guessed
        self._accepts = accepts
        self._policy_id: UUID | None = None
        self._domain_rules: tuple[DomainRule, ...] = ()
        self._app_rules: tuple[AppRule, ...] = ()
        self._policies: dict[UUID, tuple[UUID, tuple[DomainRule, ...], tuple[AppRule, ...]]] = {}
        self._new_id = UUID7Generator()
        self._running = False
        self._recent: dict[tuple[UUID, EventType, str], float] = {}
        self._last_lock: dict[UUID, tuple[str, str, float]] = {}
        for event_type in (
            ActiveProfileChanged,
            AppBlocked,
            DomainBlocked,
            QuotaWarning,
            LockRequested,
            UnlockGranted,
            ChildRequested,
            PolicyActivated,
        ):
            bus.subscribe(event_type, self._on_event)

    async def start(self) -> None:
        """Accept events once the service starts the module."""
        self._running = True

    async def stop(self) -> None:
        """Pause collection while the service keeps ownership of the shared outbox."""
        self._running = False

    async def health(self) -> HealthReport:
        """Report whether SQLite had to replace the previous queue."""
        return HealthReport(ok=True, code=self._outbox.health_code)

    async def _on_event(self, event: object) -> None:
        # Policy and active-profile changes must apply even while collection is stopped.
        if isinstance(event, ActiveProfileChanged):
            self._apply_active_child(_uuid(event.child_id))
            return
        if isinstance(event, PolicyActivated):
            self._apply_policy(event)
            return
        if not self._running:
            return
        if isinstance(event, ChildRequested) and self._shared and event.child_id is None:
            return
        child_id, policy_id = self._capture_context(event)
        match event:
            case AppBlocked(exe_name=name):
                self._record_throttled("blocked_app", sanitize_app_name(name) or "unknown", child_id, policy_id)
            case DomainBlocked(domain=domain):
                self._record_throttled("blocked_domain", normalize_domain(domain) or "unknown", child_id, policy_id)
            case QuotaWarning():
                self._record("quota_warning", "quota", child_id, policy_id)
            case LockRequested():
                self._record_lock(event, child_id, policy_id)
            case UnlockGranted(source=source):
                if child_id is not None:
                    self._last_lock.pop(child_id, None)  # the lock episode ended either way
                if source == "command":  # a new day lifts the lock without any parent decision
                    self._record("override_granted", "override", child_id, policy_id)
            case ChildRequested():
                self._record_throttled("unlock_request", self._request_subject(event, child_id), child_id, policy_id)

    def _apply_active_child(self, child_id: UUID | None) -> None:
        self._child_id = child_id
        cached = self._policies.get(child_id) if child_id is not None else None
        if cached is not None:
            self._policy_id, self._domain_rules, self._app_rules = cached
        else:
            self._policy_id, self._domain_rules, self._app_rules = None, (), ()

    def _apply_policy(self, event: PolicyActivated) -> None:
        policy = event.policy
        pid = _policy_uuid(policy.policy_id)
        cid = _uuid(policy.child_id)
        if cid is not None:
            self._policies[cid] = (pid, policy.domain_rules, policy.app_rules)
        if cid is None or cid == self._child_id:
            self._policy_id = pid
            self._domain_rules = policy.domain_rules
            self._app_rules = policy.app_rules

    def _capture_context(self, event: object) -> tuple[UUID | None, UUID | None]:
        """Freeze the child and policy active when `event` was captured (T-084 §2)."""
        explicit_child = _uuid(getattr(event, "child_id", None))
        child_id = explicit_child if explicit_child is not None else self._child_id
        explicit_policy = getattr(event, "policy_id", None)
        if explicit_policy is not None:
            return child_id, _policy_uuid(explicit_policy)
        if child_id is None:
            return None, None
        cached = self._policies.get(child_id)
        if cached is not None:
            return child_id, cached[0]
        return child_id, self._policy_id if child_id == self._child_id else None

    def _request_subject(self, event: ChildRequested, child_id: UUID | None = None) -> str:
        if event.kind == "more_time":
            return "more_time"
        cached = self._policies.get(child_id) if child_id is not None else None
        domain_rules = cached[1] if cached is not None else self._domain_rules
        app_rules = cached[2] if cached is not None else self._app_rules
        domain = normalize_domain(event.subject)
        if domain is not None:
            domain_rule = max(
                (rule for rule in domain_rules if rule.matches(domain)),
                key=lambda rule: len(rule.suffix),
                default=None,
            )
            if domain_rule is not None:
                return normalize_domain(domain_rule.suffix) or "wrong_block"
        # Only keep an app name when it matches a rule in the active policy, to avoid leaking free text.
        app = sanitize_app_name(event.subject)
        if app is not None:
            proc = ProcessInfo(app, None)
            app_rule = next((rule for rule in app_rules if rule.matches(proc)), None)
            if app_rule is not None:
                return sanitize_app_name(app_rule.exe_name) or "wrong_block"
        return "wrong_block"

    def record_usage(self, buckets: Sequence[ClosedBucket]) -> None:
        """Write one `app_stop` row per closed bucket, all in one transaction (T-103).

        Called directly by the screen-time meter (not over the bus: the bus closes first at shutdown and a
        message could not say whose usage it was). Each bucket carries the child and policy that were active
        when its seconds were counted, so a later policy change cannot relabel them. A bucket without a
        usable child id is skipped. A failed write drops these seconds and never touches enforcement.
        """
        self._record_buckets(buckets, "app_stop")

    def record_domain_usage(self, buckets: Sequence[ClosedBucket]) -> None:
        """Write site activity using the same batch transaction as foreground usage."""
        self._record_buckets(buckets, "domain_query")

    def _erased(self, child_id: UUID) -> bool:
        """Whether this child's data was (or is being) deleted from the PC."""
        return self._accepts is not None and not self._accepts(str(child_id))

    def _record_buckets(self, buckets: Sequence[ClosedBucket], kind: EventType) -> None:
        if self._device_id is None:
            return
        now = self.ctx.trusted_time.now()
        events: list[UsageEvent] = []
        for bucket in buckets:
            child_id = _uuid(bucket.context.child_id)
            subject = (
                _query_subject(bucket.subject)
                if kind == "domain_query"
                else usage_subject(bucket.subject, allow_other=True)
            )
            if child_id is None or subject is None or bucket.seconds <= 0 or self._erased(child_id):
                continue
            events.append(
                UsageEvent(
                    eid=self._new_id(now),
                    ts=bucket.start,
                    device_id=self._device_id,
                    child_id=child_id,
                    type=kind,
                    subject=subject,
                    duration_sec=min(bucket.seconds, 86400),
                    policy_id=_policy_uuid(bucket.context.policy_id),
                )
            )
        try:
            self._outbox.add_many(events)
        except sqlite3.Error:
            log.warning("outbox_write_failed")  # a code only: the error text could contain a program name

    def _record_throttled(self, kind: EventType, subject: str, child_id: UUID | None, policy_id: UUID | None) -> None:
        if child_id is None:
            return
        now = self.ctx.clock.monotonic()
        # The oldest entry is first. Expire old keys so the map only keeps recent events.
        while self._recent:
            oldest = next(iter(self._recent))
            if now - self._recent[oldest] < _REPEAT_LIMIT_SEC:
                break
            del self._recent[oldest]
        key = child_id, kind, subject.lower()
        if key not in self._recent and self._record(kind, subject, child_id, policy_id):
            self._recent[key] = now

    def _record_lock(self, event: LockRequested, child_id: UUID | None, policy_id: UUID | None) -> None:
        if child_id is None:
            return
        now = self.ctx.clock.monotonic()
        previous = self._last_lock.get(child_id)
        if previous is not None:
            reason, setter, last_seen = previous
            if (reason, setter) == (event.reason_code, event.set_by):
                # A parent lock stays suppressed for the same reason and setter until unlock.
                if reason == "parent_lock":
                    return
                if now - last_seen < _LOCK_IDLE_SEC:
                    self._last_lock[child_id] = reason, setter, now
                    return
        if self._record("locked", event.reason_code, child_id, policy_id):
            self._last_lock[child_id] = event.reason_code, event.set_by, now

    def _record(self, kind: EventType, subject: str, child_id: UUID | None, policy_id: UUID | None) -> bool:
        if self._device_id is None or child_id is None or policy_id is None or self._erased(child_id):
            return False
        now = self.ctx.trusted_time.now()
        self._outbox.add(
            UsageEvent(
                eid=self._new_id(now),
                ts=now,
                device_id=self._device_id,
                child_id=child_id,
                type=kind,
                subject=subject,
                duration_sec=0,
                policy_id=policy_id,
            )
        )
        return True
