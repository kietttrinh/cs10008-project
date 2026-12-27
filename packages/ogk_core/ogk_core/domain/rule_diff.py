"""Compare the lasting settings of two policies for the child's local history.

Owner: SV-Client · Task: T-075
"""

from __future__ import annotations

import base64
from collections.abc import Iterator
from datetime import datetime
from enum import StrEnum
from typing import Annotated, Literal, TypedDict

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from ogk_core.domain.policy import HOSTNAME_MAX_LENGTH, HOSTNAME_PATTERN, Policy, Verdict
from ogk_core.domain.schedule import MINUTES_PER_DAY

MAX_ACTOR_LENGTH = 64
MAX_TARGET_LENGTH = 253
MAX_PER_CODE = 20

type RuleParam = str | int | bool | None
type Minutes = Annotated[int, Field(ge=0, le=MINUTES_PER_DAY)]
type Category = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,31}$")]
type ScheduleRow = Annotated[str, Field(pattern=r"^[0-9a-f]{12}$")]
type ChangeDetails = tuple[RuleChangeCode, str, dict[str, RuleParam]]
type AppKey = tuple[str, str]
type SafeSearch = Literal["off", "moderate", "strict"]

MAX_CATEGORIES = 1024
MAX_DOMAIN_RULES = 20000  # the same limit as the signed policy parser
MAX_APP_RULES = 2000


class RuleChangeCode(StrEnum):
    """Use stable codes so the tray can translate each entry.

    Owner: SV-Client · Task: T-075
    """

    FIRST_APPLIED = "policy.first_applied"
    QUOTA_UPDATED = "policy.quota_updated"
    SCHEDULE_UPDATED = "policy.schedule_updated"
    BUDGET_UPDATED = "policy.budget_updated"
    DOMAIN_BLOCKED = "policy.domain_blocked"
    DOMAIN_UNBLOCKED = "policy.domain_unblocked"
    APP_BLOCKED = "policy.app_blocked"
    APP_UNBLOCKED = "policy.app_unblocked"
    CATEGORY_BLOCKED = "policy.category_blocked"
    CATEGORY_UNBLOCKED = "policy.category_unblocked"
    SAFESEARCH_UPDATED = "policy.safesearch_updated"
    COMMAND_LOCK = "command.lock"
    COMMAND_UNLOCK = "command.unlock"
    COMMAND_ADD_MINUTES = "command.add_minutes"


class RuleChangeView(TypedDict):
    """Match the audit fields the tray can consume.

    Owner: SV-Client · Task: T-075
    """

    ts: str
    actor_display: str
    action_code: str
    target: str
    params: dict[str, RuleParam]


class _StrictRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class RuleChange(_StrictRecord):
    """Keep the policy version on disk so history can be checked against its header.

    Owner: SV-Client · Task: T-075
    """

    version: Annotated[int, Field(ge=0)]
    ts: Annotated[str, Field(min_length=1, max_length=64)]
    actor_display: Annotated[str, Field(max_length=MAX_ACTOR_LENGTH)]
    action_code: RuleChangeCode
    target: Annotated[str, Field(max_length=MAX_TARGET_LENGTH)]
    params: dict[str, RuleParam]

    def as_view(self) -> RuleChangeView:
        """Return only the audit fields that the tray needs.

        Owner: SV-Client · Task: T-075
        """
        return {
            "ts": self.ts,
            "actor_display": self.actor_display,
            "action_code": self.action_code.value,
            "target": self.target,
            "params": dict(self.params),
        }


class RulesSnapshotDecodeError(ValueError):
    """Signal that a saved snapshot cannot be used, without printing its settings.

    Owner: SV-Client · Task: T-075
    """


class _DomainSetting(_StrictRecord):
    suffix: Annotated[str, Field(max_length=HOSTNAME_MAX_LENGTH, pattern=HOSTNAME_PATTERN)]
    verdict: Verdict


class _AppSetting(_StrictRecord):
    name: Annotated[str, Field(max_length=255, pattern=r"^[^/\\:\x00]+$")]
    sha256: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")] | None
    verdict: Verdict


class RulesSnapshot(_StrictRecord):
    """Store only the settings that can change the local rule history.

    Owner: SV-Client · Task: T-075
    """

    quota_weekday: Minutes
    quota_weekend: Minutes
    schedule: Annotated[tuple[ScheduleRow, ...], Field(min_length=7, max_length=7)]
    budgets: Annotated[dict[Category, Minutes | None], Field(max_length=64)]
    domains: Annotated[tuple[_DomainSetting, ...], Field(max_length=MAX_DOMAIN_RULES)]
    apps: Annotated[tuple[_AppSetting, ...], Field(max_length=MAX_APP_RULES)]
    # None means a file written before these settings were stored. It gives no baseline, so no false change.
    category_verdicts: Annotated[dict[Category, Verdict], Field(max_length=MAX_CATEGORIES)] | None = None
    safesearch: SafeSearch | None = None

    @classmethod
    def from_policy(cls, policy: Policy) -> RulesSnapshot:
        """Copy the settings that can show up in a diff, without policy metadata.

        Owner: SV-Client · Task: T-075
        """
        weekday = base64.b64decode(policy.schedule_weekday.to_b64())
        weekend = base64.b64decode(policy.schedule_weekend.to_b64())
        # Each row takes six bytes. Policy.is_weekend uses rows 5 and 6 for the weekend.
        rows = tuple((weekday if day < 5 else weekend)[day * 6 : (day + 1) * 6].hex() for day in range(7))
        return cls(
            quota_weekday=policy.quota_min_weekday,
            quota_weekend=policy.quota_min_weekend,
            schedule=rows,
            budgets=dict(policy.budgets),
            domains=tuple(_DomainSetting(suffix=rule.suffix, verdict=rule.verdict) for rule in policy.domain_rules),
            apps=tuple(
                _AppSetting(name=rule.exe_name, sha256=rule.sha256, verdict=rule.verdict) for rule in policy.app_rules
            ),
            category_verdicts=dict(policy.category_verdicts),
            safesearch=policy.safesearch,
        )

    def to_json(self) -> str:
        """Encode the snapshot so it can be saved with the log.

        Owner: SV-Client · Task: T-075
        """
        return self.model_dump_json()

    @classmethod
    def from_json(cls, raw: str | bytes) -> RulesSnapshot:
        """Require the saved fields and types so a corrupt baseline cannot skew the diff.

        Owner: SV-Client · Task: T-075
        """
        try:
            return cls.model_validate_json(raw)
        except ValidationError:
            raise RulesSnapshotDecodeError("invalid_rules_snapshot") from None


def _minute_changes(old: RulesSnapshot, new: RulesSnapshot) -> Iterator[ChangeDetails]:
    for day_type, before, after in (
        ("weekday", old.quota_weekday, new.quota_weekday),
        ("weekend", old.quota_weekend, new.quota_weekend),
    ):
        if before != after:
            yield RuleChangeCode.QUOTA_UPDATED, "", {"day_type": day_type, "from_min": before, "to_min": after}
    for category in sorted(old.budgets.keys() | new.budgets.keys()):
        old_budget, new_budget = old.budgets.get(category), new.budgets.get(category)
        if old_budget != new_budget:
            yield (
                RuleChangeCode.BUDGET_UPDATED,
                "",
                {"category": category, "from_min": old_budget, "to_min": new_budget},
            )


def _schedule_changes(old: RulesSnapshot, new: RulesSnapshot) -> Iterator[ChangeDetails]:
    for day, (before_hex, after_hex) in enumerate(zip(old.schedule, new.schedule, strict=True)):
        if before_hex != after_hex:
            before, after = int(before_hex, 16), int(after_hex, 16)
            # Keep bits that are open on one side and closed on the other.
            yield (
                RuleChangeCode.SCHEDULE_UPDATED,
                "",
                {
                    "day": day,
                    "slots_opened": (after & ~before).bit_count(),
                    "slots_closed": (before & ~after).bit_count(),
                },
            )


def _safesearch_changes(old: RulesSnapshot, new: RulesSnapshot) -> Iterator[ChangeDetails]:
    if old.safesearch is not None and new.safesearch is not None and old.safesearch != new.safesearch:
        yield RuleChangeCode.SAFESEARCH_UPDATED, "", {"from_level": old.safesearch, "to_level": new.safesearch}


def _blocked_categories(categories: dict[str, Verdict]) -> dict[str, str]:
    return {category: category for category, verdict in categories.items() if verdict == Verdict.BLOCK}


def _category_changes(old: RulesSnapshot, new: RulesSnapshot) -> Iterator[ChangeDetails]:
    if old.category_verdicts is None or new.category_verdicts is None:
        return
    yield from _block_changes(
        _blocked_categories(old.category_verdicts),
        _blocked_categories(new.category_verdicts),
        RuleChangeCode.CATEGORY_BLOCKED,
        RuleChangeCode.CATEGORY_UNBLOCKED,
    )


def _blocked_domains(snapshot: RulesSnapshot) -> dict[str, str]:
    # The policy uses the last rule when two rules have the same suffix.
    by_suffix = {rule.suffix: rule.verdict for rule in snapshot.domains}
    return {suffix: suffix for suffix, verdict in by_suffix.items() if verdict == Verdict.BLOCK}


def _blocked_apps(snapshot: RulesSnapshot) -> dict[str, str]:
    by_id: dict[AppKey, _AppSetting] = {}
    for rule in snapshot.apps:
        # The policy takes the first matching hash or name within each group.
        key = ("name", rule.name.casefold()) if rule.sha256 is None else ("sha256", rule.sha256)
        by_id.setdefault(key, rule)
    # The child sees the app name. A new hash for a still-blocked name does not change that view.
    return {rule.name.casefold(): rule.name for rule in by_id.values() if rule.verdict == Verdict.BLOCK}


def _block_changes(
    old: dict[str, str], new: dict[str, str], blocked: RuleChangeCode, unblocked: RuleChangeCode
) -> Iterator[ChangeDetails]:
    for key in sorted(new.keys() - old.keys()):
        yield blocked, new[key], {}
    for key in sorted(old.keys() - new.keys()):
        yield unblocked, old[key], {}


def diff_rules(
    old: RulesSnapshot, new: RulesSnapshot, *, set_by: str, ts: datetime, version: int
) -> tuple[RuleChange, ...]:
    """Report changes the child can read without revealing the stored executable hashes.

    Owner: SV-Client · Task: T-075
    """
    by_code: dict[RuleChangeCode, list[tuple[str, dict[str, RuleParam]]]] = {}
    for changes in (
        _minute_changes(old, new),
        _schedule_changes(old, new),
        _safesearch_changes(old, new),
        _category_changes(old, new),
        _block_changes(
            _blocked_domains(old), _blocked_domains(new), RuleChangeCode.DOMAIN_BLOCKED, RuleChangeCode.DOMAIN_UNBLOCKED
        ),
        _block_changes(
            _blocked_apps(old), _blocked_apps(new), RuleChangeCode.APP_BLOCKED, RuleChangeCode.APP_UNBLOCKED
        ),
    ):
        for code, target, params in changes:
            by_code.setdefault(code, []).append((target, params))
    timestamp = ts.isoformat()
    return tuple(
        RuleChange(
            version=version,
            ts=timestamp,
            actor_display=set_by[:MAX_ACTOR_LENGTH],
            action_code=code,
            target=target[:MAX_TARGET_LENGTH],
            params=params,
        )
        for code, entries in by_code.items()
        for target, params in _collapse(entries)
    )


def _collapse(entries: list[tuple[str, dict[str, RuleParam]]]) -> list[tuple[str, dict[str, RuleParam]]]:
    # Give a single total when a long list would crowd out every other kind of change.
    return entries if len(entries) <= MAX_PER_CODE else [("", {"count": len(entries)})]
