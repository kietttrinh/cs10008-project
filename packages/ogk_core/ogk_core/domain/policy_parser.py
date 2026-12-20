"""Validate the signed body before turning its settings into policy rules."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, cast
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from ogk_core.domain.policy import DEFAULT_RULE_REGISTRY, AppRule, DomainRule, Policy, Verdict
from ogk_core.domain.schedule import Schedule
from ogk_core.protocol import canonical

# The wire model is shared with the server (T-012): one definition in the agent <-> server contract.
from ogk_core.protocol.messages import PolicyBody, PolicyDomain


class PolicyParseError(ValueError):
    """Carry the error code without exposing the rejected settings."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class ParseResult:
    """Keep dropped suffixes available to the caller for safe reporting."""

    policy: Policy
    dropped_exempt_rules: tuple[str, ...]


def parse_policy_body(body: dict[str, Any], *, exempt_domains: Iterable[str] = ()) -> Policy:
    """Return the validated policy with any exempt domain rules removed."""
    return parse_policy_body_with_report(body, exempt_domains=exempt_domains).policy


def parse_policy_body_with_report(body: dict[str, Any], *, exempt_domains: Iterable[str] = ()) -> ParseResult:
    """Return the policy and the suffixes dropped to keep exempt domains reachable."""
    try:
        data = PolicyBody.model_validate(body)
        canonical.jcs(body)
        issued_at = _utc_timestamp(data.issued_at)
        expires_at = _utc_timestamp(data.expires_at)
        if expires_at <= issued_at:
            raise ValueError("expires_at must be after issued_at")
        set_by_at = _utc_timestamp(data.set_by.at)
        tz = ZoneInfo(data.tz)
        schedule_weekday = Schedule.from_b64(data.schedule.weekday)
        schedule_weekend = Schedule.from_b64(data.schedule.weekend)
    except (ValueError, TypeError, OverflowError, OSError, ZoneInfoNotFoundError):
        # Validation errors can contain raw settings, so expose only the public error code.
        raise PolicyParseError("malformed") from None

    domains, dropped = _filter_exempt_domains(data.domains, exempt_domains)
    parent = data.set_by.display
    registry = DEFAULT_RULE_REGISTRY
    policy = Policy(
        policy_id=data.policy_id,
        child_id=data.child_id,
        version=data.version,
        issued_at=issued_at,
        expires_at=expires_at,
        tz=tz,
        quota_min_weekday=data.quota_min.weekday,
        quota_min_weekend=data.quota_min.weekend,
        schedule_weekday=schedule_weekday,
        schedule_weekend=schedule_weekend,
        budgets={budget.category: budget.minutes for budget in data.budgets},
        app_rules=tuple(cast(AppRule, registry.create("app", rule.model_dump(), set_by=parent)) for rule in data.apps),
        domain_rules=tuple(
            cast(DomainRule, registry.create("domain", rule.model_dump(), set_by=parent)) for rule in domains
        ),
        category_verdicts={category: Verdict(verdict) for category, verdict in data.category_verdicts.items()},
        safesearch=data.safesearch,
        set_by_display=parent,
        set_by_at=set_by_at,
    )
    return ParseResult(policy, tuple(dropped))


def _utc_timestamp(value: str) -> datetime:
    """Require an explicit offset so the host time zone cannot change the instant."""
    timestamp = datetime.fromisoformat(value)
    if timestamp.utcoffset() is None:
        raise ValueError("timestamp must include a timezone")
    return timestamp.astimezone(UTC)


def _suffixes(name: str) -> Iterator[str]:
    """Yield the name and each parent by removing one complete label at a time."""
    while name:
        yield name
        name = name.partition(".")[2]


def _filter_exempt_domains(
    rules: list[PolicyDomain], exempt_domains: Iterable[str]
) -> tuple[list[PolicyDomain], list[str]]:
    exempt = {name.lower().rstrip(".") for name in exempt_domains}
    exempt_or_parent = {suffix for name in exempt for suffix in _suffixes(name)}
    kept = []
    dropped = []
    for rule in rules:
        # A rule conflicts if it covers an exempt domain or sits within one.
        if rule.suffix in exempt_or_parent or any(suffix in exempt for suffix in _suffixes(rule.suffix)):
            dropped.append(rule.suffix)
        else:
            kept.append(rule)
    return kept, dropped
