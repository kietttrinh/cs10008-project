"""Owner: SV-Client — F3.1 7-field schema."""

import uuid
from datetime import UTC, datetime

import pytest
from ogk_core.domain.events import UsageEvent
from pydantic import ValidationError

BASE = dict(
    eid=uuid.uuid4(),
    ts=datetime.now(UTC),
    device_id=uuid.uuid4(),
    child_id=uuid.uuid4(),
    type="app_start",
    subject="notepad.exe",
    duration_sec=60,
    policy_id=uuid.uuid4(),
)


def test_f3_1_exactly_seven_fields_plus_eid():
    assert set(UsageEvent.model_fields) == {
        "eid",
        "ts",
        "device_id",
        "child_id",
        "type",
        "subject",
        "duration_sec",
        "policy_id",
    }


@pytest.mark.parametrize(
    "bad", [{"window_title": "x"}, {"type": "keystroke"}, {"subject": "<script>"}, {"subject": "https://a.b/c?d"}]
)
def test_f3_1_rejects_extra_or_invalid(bad):
    with pytest.raises(ValidationError):
        UsageEvent(**{**BASE, **bad})
