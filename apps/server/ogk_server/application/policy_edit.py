"""Pure functions that turn a parent's edit into the next policy body and its audit rows (F1.1, F1.2).

No I/O: the use case (``publish_policy.py``) does the reading, signing and writing. The body is
always validated with the agent's own ``PolicyBody`` (strict) before it can be signed, so the
server can never sign something an agent would reject. T-020 edits only the quotas and the two
7×48 grids; everything else in the latest body (time zone, budgets, apps, domains, verdicts,
SafeSearch) is carried over unchanged.

Owner: SV-Server · Task: T-020, T-032
"""

from __future__ import annotations

import base64
import copy
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from ogk_core.domain.schedule import Schedule
from ogk_core.protocol.messages import PolicyBody

from ogk_server.application.policy_changes import AuditChange, JsonObject, PolicyChange
from ogk_server.application.rule_audit import rule_audit_changes

POLICY_QUOTA_UPDATED = "policy.quota_updated"  # the T-075 RuleChangeCode, so parent and child logs agree
POLICY_SCHEDULE_UPDATED = "policy.schedule_updated"
POLICY_LIFETIME = timedelta(days=7)
DEFAULT_TZ = "Asia/Ho_Chi_Minh"  # spec T-020 §8 Q2

# Fields of the default body that ``next_body`` always replaces; they only make it a valid PolicyBody.
_PLACEHOLDER_TIME = "1970-01-01T00:00:00Z"
_PLACEHOLDER_EXPIRY = "1970-01-08T00:00:00Z"

_ROW_BYTES = 6  # one day = 48 half-hour cells = 6 bytes
_WEEKDAY_ROWS = 5  # Mon-Fri read the ``weekday`` grid; Sat-Sun read the ``weekend`` grid (Policy.schedule_for)


@dataclass(frozen=True)
class PolicyEdit:
    """What a parent can change in T-020: the daily quotas and the two weekly grids."""

    quota_weekday: int
    quota_weekend: int
    schedule_weekday: Schedule
    schedule_weekend: Schedule

    def apply(self, body: JsonObject) -> JsonObject:
        """``body`` with the quotas and both grids replaced; every other field carried over."""
        out = copy.deepcopy(body)
        out["quota_min"] = {"weekday": self.quota_weekday, "weekend": self.quota_weekend}
        out["schedule"] = {"weekday": self.schedule_weekday.to_b64(), "weekend": self.schedule_weekend.to_b64()}
        return out

    def same_as(self, body: JsonObject) -> bool:
        """True if this edit changes neither the quotas nor an effective schedule row of ``body``."""
        return body["quota_min"] == {"weekday": self.quota_weekday, "weekend": self.quota_weekend} and _effective(
            body["schedule"]
        ) == effective_rows(self.schedule_weekday.to_b64(), self.schedule_weekend.to_b64())


def _rfc3339(at: datetime) -> str:
    """Whole seconds and a ``Z``: the form the body and the ``policy`` columns both use."""
    return at.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def default_policy_body(child_id: uuid.UUID) -> JsonObject:
    """The baseline of a child without a policy: no restriction, SafeSearch strict (spec §8 Q2).

    Identity, version and time fields are placeholders that ``next_body`` replaces; they are here so
    the result is itself a valid ``PolicyBody``. ``POST /children`` (T-084) will use it for v1.
    """
    body: JsonObject = {
        "schema_version": 1,
        "policy_id": str(uuid.UUID(int=0)),
        "child_id": str(child_id),
        "version": 1,
        "issued_at": _PLACEHOLDER_TIME,
        "expires_at": _PLACEHOLDER_EXPIRY,
        "tz": DEFAULT_TZ,
        "quota_min": {"weekday": 1440, "weekend": 1440},
        "schedule": {"weekday": Schedule.all_open().to_b64(), "weekend": Schedule.all_open().to_b64()},
        "budgets": [],
        "apps": [],
        "domains": [],
        "category_verdicts": {"uncategorized": "allow"},
        "safesearch": "strict",
        "set_by": {"display": "-", "at": _PLACEHOLDER_TIME},
    }
    return PolicyBody.model_validate(body, strict=True).model_dump(mode="json")


def effective_rows(weekday_b64: str, weekend_b64: str) -> tuple[bytes, ...]:
    """The 7 rows (Mon..Sun) the agent really reads: Mon-Fri from the weekday grid, Sat-Sun from the weekend grid.

    The other 7 of the 14 rows are never read (``Policy.schedule_for``, ``RulesSnapshot.from_policy``),
    so a change confined to them is not a change of the child's rules.
    """
    weekday, weekend = base64.b64decode(weekday_b64), base64.b64decode(weekend_b64)
    return tuple(
        (weekday if day < _WEEKDAY_ROWS else weekend)[day * _ROW_BYTES : (day + 1) * _ROW_BYTES] for day in range(7)
    )


def _effective(schedule: JsonObject) -> tuple[bytes, ...]:
    return effective_rows(schedule["weekday"], schedule["weekend"])


def next_body(
    base: JsonObject,
    change: PolicyChange,
    *,
    policy_id: uuid.UUID,
    version: int,
    issued_at: datetime,
    display: str,
) -> JsonObject:
    """``change`` applied to ``base`` and the new identity, version and author stamped.

    ``base`` is never changed. Raises pydantic's ``ValidationError`` if the result is not a valid
    strict ``PolicyBody`` (for example a blank ``display``): nothing invalid is ever signed.
    """
    body = change.apply(base)
    stamp = _rfc3339(issued_at)
    body["policy_id"] = str(policy_id)
    body["version"] = version
    body["issued_at"] = stamp
    body["expires_at"] = _rfc3339(issued_at + POLICY_LIFETIME)
    body["set_by"] = {"display": display, "at": stamp}
    return PolicyBody.model_validate(body, strict=True).model_dump(mode="json")


def renewed_body(base: JsonObject, *, policy_id: uuid.UUID, version: int, issued_at: datetime) -> JsonObject:
    """``base`` with a new identity, version and lifetime, and **nothing else** changed (T-020 renewal).

    The rules, and ``set_by`` (who set them, and when), stay as the parent left them: the child must
    not see "rule changed" for a policy that only got a later ``expires_at``. Validated like ``next_body``.
    """
    body = copy.deepcopy(base)
    body["policy_id"] = str(policy_id)
    body["version"] = version
    body["issued_at"] = _rfc3339(issued_at)
    body["expires_at"] = _rfc3339(issued_at + POLICY_LIFETIME)
    return PolicyBody.model_validate(body, strict=True).model_dump(mode="json")


def _quota_summary(body: JsonObject) -> JsonObject:
    """Keys named like the ``ScheduleVM`` fields, so T-047 can show them without renaming."""
    return {"quota_weekday_min": body["quota_min"]["weekday"], "quota_weekend_min": body["quota_min"]["weekend"]}


def _schedule_summary(body: JsonObject) -> JsonObject:
    return {"weekday_b64": body["schedule"]["weekday"], "weekend_b64": body["schedule"]["weekend"]}


def _quota_key(body: JsonObject) -> object:
    return body["quota_min"]


def _schedule_key(body: JsonObject) -> object:
    return _effective(body["schedule"])


def audit_changes(old_body: JsonObject | None, new_body: JsonObject, *, list_rules: bool = True) -> list[AuditChange]:
    """One ``(action, old, new)`` per group (quota, schedule) that differs; ``old`` is ``None`` for a first policy.

    Rule groups (categories, budgets, domains, apps, SafeSearch) follow, one row per changed rule
    (``rule_audit.py``); ``list_rules=False`` leaves out the domain and app rows.

    The schedule group differs only when one of the 7 effective rows does (see ``effective_rows``).

    ``new`` also names the ``policy_version`` it took effect in. Only ints and strings: the audit hash is JCS.
    """
    version = {"policy_version": new_body["version"]}
    changes: list[AuditChange] = []
    for action, summary, key in (
        (POLICY_QUOTA_UPDATED, _quota_summary, _quota_key),
        (POLICY_SCHEDULE_UPDATED, _schedule_summary, _schedule_key),
    ):
        if old_body is not None and key(old_body) == key(new_body):
            continue
        old = None if old_body is None else summary(old_body)
        changes.append((action, old, {**summary(new_body), **version}))
    if old_body is not None:  # a first policy has nothing to compare with: no per-rule rows (spec T-032 §2)
        changes += rule_audit_changes(old_body, new_body, list_rules=list_rules)
    return changes
