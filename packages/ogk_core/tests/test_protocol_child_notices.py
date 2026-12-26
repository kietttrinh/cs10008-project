"""Check the server response the agent reads for child notices."""

import json
from datetime import datetime, timedelta, timezone

import pytest
from ogk_core.protocol import messages
from pydantic import ValidationError

NOTICE_TS = "2026-12-23T15:00:00+07:00"
NOTICE_CODE = "device.profile_unbound"


def test_nt5_child_notices_page_roundtrip() -> None:
    payload = {"entries": [{"ts": NOTICE_TS, "action_code": NOTICE_CODE}]}
    page = messages.ChildNoticesPage.model_validate_json(json.dumps(payload))

    assert page.entries == [
        messages.ChildNotice(
            ts=datetime(2026, 12, 23, 15, tzinfo=timezone(timedelta(hours=7))), action_code=NOTICE_CODE
        )
    ]
    assert json.loads(page.model_dump_json()) == payload
    assert messages.ChildNoticesPage.model_validate_json(page.model_dump_json()) == page


def test_nt5_child_notices_unknown_fields_ignored() -> None:
    entry = {"ts": NOTICE_TS, "action_code": NOTICE_CODE}
    page = messages.ChildNoticesPage.model_validate(
        {
            "entries": [{**entry, "seq": 42, "ip": "192.0.2.1", "name": "Parent", "target": "child", "params": {}}],
            "chain_valid": True,
        }
    )

    assert page.model_dump(mode="json") == {"entries": [entry]}


@pytest.mark.parametrize("ts", ["2026-12-23T15:00:00", "0", 0, 1700000000])
def test_nt5_child_notices_naive_or_numeric_ts_rejected(ts: str | int) -> None:
    with pytest.raises(ValidationError) as error:
        messages.ChildNotice.model_validate({"ts": ts, "action_code": NOTICE_CODE})

    assert error.value.errors()[0]["loc"] == ("ts",)


def test_nt5_child_notices_more_than_50_entries_rejected() -> None:
    entry = {"ts": NOTICE_TS, "action_code": NOTICE_CODE}

    assert len(messages.ChildNoticesPage.model_validate({"entries": [entry] * 50}).entries) == 50
    with pytest.raises(ValidationError) as error:
        messages.ChildNoticesPage.model_validate({"entries": [entry] * 51})

    assert error.value.errors()[0]["loc"] == ("entries",)


@pytest.mark.parametrize("code", ["", "x" * 65])
def test_nt5_child_notices_long_or_empty_code_rejected(code: str) -> None:
    assert messages.ChildNotice.model_validate({"ts": NOTICE_TS, "action_code": "x" * 64}).action_code == "x" * 64
    with pytest.raises(ValidationError) as error:
        messages.ChildNotice.model_validate({"ts": NOTICE_TS, "action_code": code})

    assert error.value.errors()[0]["loc"] == ("action_code",)


def test_nt5_child_notices_empty_list_parses() -> None:
    assert messages.ChildNoticesPage.model_validate_json(b'{"entries":[]}').entries == []


def test_nt5_child_notices_page_without_entries_is_refused() -> None:
    # A proxy or broken server answering 200 with "{}" must not read as "the server recorded nothing" (NT5).
    with pytest.raises(ValidationError) as error:
        messages.ChildNoticesPage.model_validate_json(b"{}")

    assert error.value.errors()[0]["loc"] == ("entries",)
