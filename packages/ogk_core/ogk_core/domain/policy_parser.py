"""Validate the signed body before turning its settings into policy rules."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Annotated, Any, Literal, cast
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, field_validator

from ogk_core.domain.policy import (
    DEFAULT_RULE_REGISTRY,
    HOSTNAME_MAX_LENGTH,
    HOSTNAME_PATTERN,
    AppRule,
    DomainRule,
    Policy,
    ProcessInfo,
    Verdict,
)
from ogk_core.domain.schedule import B64_LENGTH, MINUTES_PER_DAY, Schedule
from ogk_core.protocol import canonical

Category = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,31}$")]
Identifier = Annotated[str, Field(min_length=1, max_length=128)]
Timestamp = Annotated[str, Field(min_length=1, max_length=64)]
Quota = Annotated[int, Field(ge=0, le=MINUTES_PER_DAY)]
EncodedSchedule = Annotated[str, Field(min_length=B64_LENGTH, max_length=B64_LENGTH)]
Hash = Annotated[str, Field(pattern=r"^[0-9a-fA-F]{64}$"), AfterValidator(str.lower)]
VerdictText = Literal["allow", "block", "limit"]
Hostname = Annotated[str, Field(min_length=1, max_length=HOSTNAME_MAX_LENGTH, pattern=HOSTNAME_PATTERN)]


class _WireModel(BaseModel):
    # Signed fields must already have the right types, since coercion can change their meaning.
    model_config = ConfigDict(extra="forbid", strict=True)


class _QuotaData(_WireModel):
    weekday: Quota
    weekend: Quota


class _ScheduleData(_WireModel):
    weekday: EncodedSchedule
    weekend: EncodedSchedule


class _BudgetData(_WireModel):
    category: Category
    minutes: Quota | None


class _AppData(_WireModel):
    sha256: Hash | None = None
    name: Annotated[str, Field(max_length=255)]
    category: Category
    verdict: VerdictText

    @field_validator("name")
    @classmethod
    def _file_name(cls, name: str) -> str:
        # A name-only rule must use the same file name format as the process it can match.
        return ProcessInfo(name, None).exe_name


class _DomainData(_WireModel):
    suffix: Hostname
    category: Category
    verdict: VerdictText


class _SetByData(_WireModel):
    display: Annotated[str, Field(min_length=1, max_length=64)]
    at: Timestamp

    @field_validator("display")
    @classmethod
    def _nonblank_display(cls, display: str) -> str:
        # A restriction needs a visible name so the child knows who set it.
        if not display.strip():
            raise ValueError("display must contain a visible name")
        return display


class _PolicyBody(_WireModel):
    schema_version: Annotated[int, Field(ge=1, le=1)] = 1
    policy_id: Identifier
    child_id: Identifier
    version: Annotated[int, Field(ge=1)]
    issued_at: Timestamp
    expires_at: Timestamp
    # An IANA name only (letters, digits, "_", "+", "-", up to three "/" parts). The pattern also keeps
    # hostile text out of `ZoneInfo`, which on Windows turns it into a file path and can fail with
    # PermissionError or OSError instead of a "not found" error (found by the fuzz test on Windows).
    tz: Annotated[str, Field(pattern=r"^[A-Za-z][A-Za-z0-9_+\-]*(/[A-Za-z0-9_+\-]+){0,2}$", max_length=64)]
    quota_min: _QuotaData
    schedule: _ScheduleData
    budgets: Annotated[list[_BudgetData], Field(max_length=64)]
    apps: Annotated[list[_AppData], Field(max_length=2000)]
    domains: Annotated[list[_DomainData], Field(max_length=20000)]
    category_verdicts: dict[Category, VerdictText]
    safesearch: Literal["off", "moderate", "strict"]
    set_by: _SetByData

    @field_validator("budgets")
    @classmethod
    def _unique_budget_categories(cls, budgets: list[_BudgetData]) -> list[_BudgetData]:
        """Reject competing limits so the order of entries cannot decide a child's allowance."""
        if len({budget.category for budget in budgets}) != len(budgets):
            raise ValueError("each category must have at most one budget")
        return budgets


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
        data = _PolicyBody.model_validate(body)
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
    rules: list[_DomainData], exempt_domains: Iterable[str]
) -> tuple[list[_DomainData], list[str]]:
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
