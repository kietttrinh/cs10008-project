"""Signed policy body as a shared contract (F4.3). Owner: SV-Server · Review: SV-Client · Task: T-012.

The model moved from ``domain/policy_parser.py`` (T-010) to ``protocol/messages.py`` so the server
builds policies with the exact model the agent parses. ``test_policy_parser.py`` proves the
behaviour did not change; these tests pin the contract itself.
"""

from __future__ import annotations

from typing import Any

import pytest
from ogk_core.domain import policy_parser
from ogk_core.domain.schedule import Schedule
from ogk_core.protocol import canonical
from ogk_core.protocol import messages as m
from pydantic import ValidationError

CHILD_ID = "0193a0c4-7b1e-7c3d-9a2f-5e8d1c6b4a10"  # as EnrollResponse.child_id serializes it


def _body(**changes: Any) -> dict[str, Any]:
    return {
        "policy_id": "0193a0c4-0000-7000-8000-000000000001",
        "child_id": CHILD_ID,
        "version": 1,
        "issued_at": "2026-12-08T09:00:00Z",
        "expires_at": "2026-12-15T09:00:00Z",
        "tz": "Asia/Ho_Chi_Minh",
        "quota_min": {"weekday": 90, "weekend": 150},
        "schedule": {"weekday": Schedule.all_open().to_b64(), "weekend": Schedule.all_open().to_b64()},
        "budgets": [{"category": "games", "minutes": 45}],
        "apps": [{"sha256": "AB" * 32, "name": "Notes.EXE", "category": "tools", "verdict": "block"}],
        "domains": [{"suffix": "game.example", "category": "games", "verdict": "limit"}],
        "category_verdicts": {"uncategorized": "allow"},
        "safesearch": "strict",
        "set_by": {"display": "Mẹ", "at": "2026-12-08T08:59:00Z"},
    } | changes


def test_f4_3_parser_uses_the_shared_model() -> None:
    """One definition: the agent's parser validates with the very class the server builds with."""
    assert policy_parser.PolicyBody is m.PolicyBody
    assert policy_parser.PolicyDomain is m.PolicyDomain


def test_f4_3_policy_body_always_carries_schema_version_1() -> None:
    dumped = m.PolicyBody.model_validate(_body()).model_dump(mode="json")
    assert dumped["schema_version"] == 1


@pytest.mark.parametrize("version", [0, 2, "1", True])
def test_f4_3_policy_body_accepts_only_schema_version_1(version: object) -> None:
    """A new field needs schema_version 2 and a Client parser change first (extra="forbid")."""
    with pytest.raises(ValidationError):
        m.PolicyBody.model_validate(_body(schema_version=version))


def test_f4_3_policy_body_rejects_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        m.PolicyBody.model_validate(_body(next_field="x"))


def test_f4_3_policy_body_normalisation_is_stable() -> None:
    """The server signs what it dumps; the agent re-validates it, which must change nothing."""
    first = m.PolicyBody.model_validate(_body()).model_dump(mode="json")
    second = m.PolicyBody.model_validate(first).model_dump(mode="json")
    assert canonical.jcs(first) == canonical.jcs(second)
    assert first["apps"][0]["sha256"] == "ab" * 32  # hashes are lower-cased once, here


def test_f4_3_dumped_policy_body_parses_on_the_agent() -> None:
    body = m.PolicyBody.model_validate(_body()).model_dump(mode="json")
    policy = policy_parser.parse_policy_body(body)
    assert (policy.child_id, policy.version, policy.set_by_display) == (CHILD_ID, 1, "Mẹ")
