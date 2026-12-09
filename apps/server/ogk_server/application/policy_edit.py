"""Pure functions that turn a parent's edit into the next policy body and its audit rows (F1.1, F1.2).

No I/O: the use case (``publish_policy.py``) does the reading, signing and writing. The body is
always validated with the agent's own ``PolicyBody`` (strict) before it can be signed, so the
server can never sign something an agent would reject. T-020 edits only the quotas and the two
7×48 grids; everything else in the latest body (time zone, budgets, apps, domains, verdicts,
SafeSearch) is carried over unchanged.

Owner: SV-Server · Task: T-020
"""

from __future__ import annotations

import copy
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from ogk_core.domain.schedule import Schedule
from ogk_core.protocol.messages import PolicyBody

POLICY_QUOTA_UPDATED = "policy.quota_updated"  # the T-075 RuleChangeCode, so parent and child logs agree
POLICY_SCHEDULE_UPDATED = "policy.schedule_updated"
POLICY_LIFETIME = timedelta(days=7)
DEFAULT_TZ = "Asia/Ho_Chi_Minh"  # spec T-020 §8 Q2

# Fields of the default body that ``next_body`` always replaces; they only make it a valid PolicyBody.
_PLACEHOLDER_TIME = "1970-01-01T00:00:00Z"
_PLACEHOLDER_EXPIRY = "1970-01-08T00:00:00Z"

JsonObject = dict[str, Any]
AuditChange = tuple[str, JsonObject | None, JsonObject]  # (action, old, new)


@dataclass(frozen=True)
class PolicyEdit:
    """What a parent can change in T-020: the daily quotas and the two weekly grids."""

    quota_weekday: int
    quota_weekend: int
    schedule_weekday: Schedule
    schedule_weekend: Schedule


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


def same_settings(body: JsonObject, edit: PolicyEdit) -> bool:
    """True if ``edit`` would change neither the quotas nor a grid of ``body`` (a no-op publish)."""
    return (
        body["quota_min"] == {"weekday": edit.quota_weekday, "weekend": edit.quota_weekend}
        and body["schedule"]["weekday"] == edit.schedule_weekday.to_b64()
        and body["schedule"]["weekend"] == edit.schedule_weekend.to_b64()
    )


def next_body(
    base: JsonObject,
    edit: PolicyEdit,
    *,
    policy_id: uuid.UUID,
    version: int,
    issued_at: datetime,
    display: str,
) -> JsonObject:
    """``base`` with the edited fields replaced and the new identity, version and author stamped.

    ``base`` is never changed. Raises pydantic's ``ValidationError`` if the result is not a valid
    strict ``PolicyBody`` (for example a blank ``display``): nothing invalid is ever signed.
    """
    body = copy.deepcopy(base)
    stamp = _rfc3339(issued_at)
    body["policy_id"] = str(policy_id)
    body["version"] = version
    body["issued_at"] = stamp
    body["expires_at"] = _rfc3339(issued_at + POLICY_LIFETIME)
    body["quota_min"] = {"weekday": edit.quota_weekday, "weekend": edit.quota_weekend}
    body["schedule"] = {"weekday": edit.schedule_weekday.to_b64(), "weekend": edit.schedule_weekend.to_b64()}
    body["set_by"] = {"display": display, "at": stamp}
    return PolicyBody.model_validate(body, strict=True).model_dump(mode="json")


def _quota_summary(body: JsonObject) -> JsonObject:
    """Keys named like the ``ScheduleVM`` fields, so T-047 can show them without renaming."""
    return {"quota_weekday_min": body["quota_min"]["weekday"], "quota_weekend_min": body["quota_min"]["weekend"]}


def _schedule_summary(body: JsonObject) -> JsonObject:
    return {"weekday_b64": body["schedule"]["weekday"], "weekend_b64": body["schedule"]["weekend"]}


def audit_changes(old_body: JsonObject | None, new_body: JsonObject) -> list[AuditChange]:
    """One ``(action, old, new)`` per group (quota, schedule) that differs; ``old`` is ``None`` for a first policy.

    ``new`` also names the ``policy_version`` it took effect in. Only ints and strings: the audit hash is JCS.
    """
    version = {"policy_version": new_body["version"]}
    changes: list[AuditChange] = []
    for action, summary in (
        (POLICY_QUOTA_UPDATED, _quota_summary),
        (POLICY_SCHEDULE_UPDATED, _schedule_summary),
    ):
        old = None if old_body is None else summary(old_body)
        new = summary(new_body)
        if old != new:
            changes.append((action, old, {**new, **version}))
    return changes
