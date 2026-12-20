"""Record selected bus messages using the usage event schema.

Owner: SV-Client · Task: T-014
"""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Callable, Sequence
from uuid import NAMESPACE_URL, UUID, uuid5

import structlog
from ogk_core.domain.events import EventType, UsageEvent
from ogk_core.domain.policy import HOSTNAME_MAX_LENGTH, HOSTNAME_PATTERN, AppRule, DomainRule, ProcessInfo
from ogk_core.domain.usage_buckets import SUBJECT_OTHER, ClosedBucket

from ogk_agent.modules.base import AgentContext, HealthReport, Module
from ogk_agent.modules.dns_guard.pipeline import Verdict
from ogk_agent.service.bus_messages import (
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
SUBJECT_UNKNOWN = "unknown"  # metered time whose foreground program is not known or not a safe exe name
_REPEAT_LIMIT_SEC = 60
# The lock coordinator also treats five seconds without a periodic request as stale.
_LOCK_IDLE_SEC = 5
_HOSTNAME = re.compile(HOSTNAME_PATTERN, re.ASCII)
_UNSAFE_SUBJECT = re.compile(r"[^A-Za-z0-9._ -]")


def make_dns_block_publisher(bus: EventBus) -> Callable[[str, Verdict], None]:
    """Schedule a block notification on the DNS loop using only its matched rule."""

    def on_block(_qname: str, verdict: Verdict) -> None:
        # The DNS handler can return its reply without waiting for any subscribers.
        if verdict.blocked and (suffix := _domain_subject(verdict.rule_suffix)):
            bus.publish_nowait(DomainBlocked(suffix, verdict.category, verdict.reason, verdict.set_by))

    return on_block


def _domain_subject(name: str) -> str | None:
    subject = name.lower().rstrip(".")
    if len(subject) <= HOSTNAME_MAX_LENGTH and _HOSTNAME.fullmatch(subject):
        return subject
    return None


def _app_subject(name: str) -> str | None:
    # A path or URL could turn into a convincing label if its separators were stripped.
    if any(char in name for char in "/\\:?#@\0\r\n\t"):
        return None
    name = name.strip()
    if not name.lower().endswith((".exe", ".com")):
        return None
    stem = _UNSAFE_SUBJECT.sub("", name[:-4]).strip(" .")
    return stem[:249].rstrip() + name[-4:] if stem else None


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


def _usage_subject(subject: str) -> str:
    """Exe file name, lower-cased; the two reserved words pass; anything else becomes `unknown` (NT2)."""
    if subject in (SUBJECT_UNKNOWN, SUBJECT_OTHER):
        return subject
    clean = _app_subject(subject)
    return clean.lower() if clean is not None else SUBJECT_UNKNOWN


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
    ) -> None:
        super().__init__(bus, ctx)
        self._outbox = outbox
        self._device_id = _uuid(device_id)
        self._child_id = _uuid(child_id)
        self._policy_id: UUID | None = None
        self._domain_rules: tuple[DomainRule, ...] = ()
        self._app_rules: tuple[AppRule, ...] = ()
        self._new_id = UUID7Generator()
        self._running = False
        self._recent: dict[tuple[EventType, str], float] = {}
        self._last_lock: tuple[str, str, float] | None = None
        for event_type in (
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
        # Policy changes must apply even while collection is stopped.
        if isinstance(event, PolicyActivated):
            policy = event.policy
            self._policy_id = _policy_uuid(policy.policy_id)
            self._domain_rules = policy.domain_rules
            self._app_rules = policy.app_rules
            return
        if not self._running:
            return
        match event:
            case AppBlocked(exe_name=name):
                self._record_throttled("blocked_app", _app_subject(name) or "unknown")
            case DomainBlocked(domain=domain):
                self._record_throttled("blocked_domain", _domain_subject(domain) or "unknown")
            case QuotaWarning():
                self._record("quota_warning", "quota")
            case LockRequested():
                self._record_lock(event)
            case UnlockGranted(source=source):
                self._last_lock = None  # the lock episode ended either way
                if source == "command":  # a new day lifts the lock without any parent decision
                    self._record("override_granted", "override")
            case ChildRequested():
                self._record_throttled("unlock_request", self._request_subject(event))

    def _request_subject(self, event: ChildRequested) -> str:
        if event.kind == "more_time":
            return "more_time"
        domain = _domain_subject(event.subject)
        if domain is not None:
            domain_rule = max(
                (rule for rule in self._domain_rules if rule.matches(domain)),
                key=lambda rule: len(rule.suffix),
                default=None,
            )
            if domain_rule is not None:
                return _domain_subject(domain_rule.suffix) or "wrong_block"
        # Only keep an app name when it matches a rule in the active policy, to avoid leaking free text.
        app = _app_subject(event.subject)
        if app is not None:
            proc = ProcessInfo(app, None)
            app_rule = next((rule for rule in self._app_rules if rule.matches(proc)), None)
            if app_rule is not None:
                return _app_subject(app_rule.exe_name) or "wrong_block"
        return "wrong_block"

    def record_usage(self, buckets: Sequence[ClosedBucket]) -> None:
        """Write one `app_stop` row per closed bucket, all in one transaction (T-103).

        Called directly by the screen-time meter (not over the bus: the bus closes first at shutdown and a
        message could not say whose usage it was). Each bucket carries the child and policy that were active
        when its seconds were counted, so a later policy change cannot relabel them. A bucket without a
        usable child id is skipped. A failed write drops these seconds and never touches enforcement.
        """
        if self._device_id is None:
            return
        now = self.ctx.trusted_time.now()
        events: list[UsageEvent] = []
        for bucket in buckets:
            child_id = _uuid(bucket.context.child_id)
            if child_id is None or bucket.seconds <= 0:
                continue
            events.append(
                UsageEvent(
                    eid=self._new_id(now),
                    ts=bucket.start,
                    device_id=self._device_id,
                    child_id=child_id,
                    type="app_stop",
                    subject=_usage_subject(bucket.subject),
                    duration_sec=min(bucket.seconds, 86400),
                    policy_id=_policy_uuid(bucket.context.policy_id),
                )
            )
        try:
            self._outbox.add_many(events)
        except sqlite3.Error:
            log.warning("outbox_write_failed")  # a code only: the error text could contain a program name

    def _record_throttled(self, kind: EventType, subject: str) -> None:
        now = self.ctx.clock.monotonic()
        # The oldest entry is first. Expire old keys so the map only keeps recent events.
        while self._recent:
            oldest = next(iter(self._recent))
            if now - self._recent[oldest] < _REPEAT_LIMIT_SEC:
                break
            del self._recent[oldest]
        key = kind, subject.lower()
        if key not in self._recent and self._record(kind, subject):
            self._recent[key] = now

    def _record_lock(self, event: LockRequested) -> None:
        now = self.ctx.clock.monotonic()
        previous = self._last_lock
        if previous is not None:
            reason, setter, last_seen = previous
            if (reason, setter) == (event.reason_code, event.set_by):
                # A parent lock stays suppressed for the same reason and setter until unlock.
                if reason == "parent_lock":
                    return
                if now - last_seen < _LOCK_IDLE_SEC:
                    self._last_lock = reason, setter, now
                    return
        if self._record("locked", event.reason_code):
            self._last_lock = event.reason_code, event.set_by, now

    def _record(self, kind: EventType, subject: str) -> bool:
        if self._device_id is None or self._child_id is None or self._policy_id is None:
            return False
        now = self.ctx.trusted_time.now()
        self._outbox.add(
            UsageEvent(
                eid=self._new_id(now),
                ts=now,
                device_id=self._device_id,
                child_id=self._child_id,
                type=kind,
                subject=subject,
                duration_sec=0,
                policy_id=self._policy_id,
            )
        )
        return True
