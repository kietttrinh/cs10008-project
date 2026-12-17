"""Agent ↔ server contract: heartbeat (F4.6, F1.5). Owner: SV-Server · Review: SV-Client · Task: T-012."""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any, get_args

import pytest
from ogk_core.protocol import messages as m
from pydantic import ValidationError

FIXTURE = Path(__file__).parent / "fixtures" / "heartbeat_t014.json"
CLIENT_FLAGS = ("policy_invalid", "policy_cache_error", "state_corrupt", "state_tampered")
INT32_MAX = 2**31 - 1


def _body(**changes: Any) -> dict[str, Any]:
    """The body the Client's SyncClient sends today (PR #59), with some fields changed."""
    return json.loads(FIXTURE.read_text(encoding="utf-8")) | changes


# --- Heartbeat: what agents send today ----------------------------------------------------


def test_f4_6_heartbeat_accepts_the_body_the_client_sends_today() -> None:
    """Contract fixture: built with the pre-T-012 model exactly as PR #59 encodes it."""
    hb = m.Heartbeat.model_validate_json(FIXTURE.read_bytes())
    assert (hb.state, hb.flags, hb.budget_used) == (
        "ACTIVE",
        ["clock_tamper", "tray_unavailable"],
        {"games": 20, "video": 0},
    )


def test_f4_6_heartbeat_round_trip() -> None:
    hb = m.Heartbeat.model_validate(_body())
    assert m.Heartbeat.model_validate_json(hb.model_dump_json()) == hb


@pytest.mark.parametrize("flag", get_args(m.HeartbeatFlag))
def test_f4_6_heartbeat_accepts_every_known_flag(flag: str) -> None:
    assert m.Heartbeat.model_validate(_body(flags=[flag])).flags == [flag]


def test_f4_6_heartbeat_with_client_flags_is_valid() -> None:
    """Raised by T-010/T-021 on the agent; a 422 would make a healthy agent look offline."""
    assert m.Heartbeat.model_validate(_body(flags=list(CLIENT_FLAGS))).flags == list(CLIENT_FLAGS)


def test_f4_6_heartbeat_flag_list_is_the_agreed_one() -> None:
    """Widening is compatible (deploy the server first); removing a flag is not. No dns_port_taken (spec §8 Q5)."""
    assert set(get_args(m.HeartbeatFlag)) == {
        "clock_tamper",
        "tls_pin_mismatch",
        "policy_expired",
        "tray_unavailable",
        *CLIENT_FLAGS,
    }


# --- Heartbeat: bounds (oversized or hostile bodies → 422 on the server) -------------------


@pytest.mark.parametrize(
    "flags",
    [
        ["dns_port_taken"],  # unknown: not agreed with the Client
        ["clock_tamper", "clock_tamper"],  # duplicate
        ["clock_tamper"] * 17,  # more than 16
    ],
)
def test_f4_6_heartbeat_rejects_bad_flags(flags: list[str]) -> None:
    with pytest.raises(ValidationError):
        m.Heartbeat.model_validate(_body(flags=flags))


def test_f4_6_heartbeat_accepts_64_budget_entries() -> None:
    """The policy allows at most 64 budgets (policy_parser), so a correct agent never sends more."""
    budget = {f"category_{i:02d}": 60 for i in range(64)}
    assert len(m.Heartbeat.model_validate(_body(budget_used=budget)).budget_used) == 64


@pytest.mark.parametrize(
    "budget",
    [
        {f"category_{i:02d}": 60 for i in range(65)},  # more than 64 entries
        {"Games": 60},  # not a category name: upper case
        {"1games": 60},  # starts with a digit
        {"": 60},  # empty
        {"g" * 33: 60},  # longer than 32
        {"games": -1},  # below zero
        {"games": 86_401},  # more than a day
    ],
)
def test_f4_6_heartbeat_rejects_bad_budget_used(budget: dict[str, int]) -> None:
    with pytest.raises(ValidationError):
        m.Heartbeat.model_validate(_body(budget_used=budget))


@pytest.mark.parametrize("version", ["1.0", "0.1.0+dev", "1.2.3-rc.1", "v" * 32])
def test_f4_6_heartbeat_accepts_agent_versions(version: str) -> None:
    assert m.Heartbeat.model_validate(_body(agent_version=version)).agent_version == version


@pytest.mark.parametrize("version", ["", "1.0 beta", "1.0\n", "v" * 33, "1.0/../x", "1.0é"])
def test_f4_6_heartbeat_rejects_bad_agent_versions(version: str) -> None:
    with pytest.raises(ValidationError):
        m.Heartbeat.model_validate(_body(agent_version=version))


@pytest.mark.parametrize(
    ("field", "good", "bad"),
    [
        ("policy_version", INT32_MAX, INT32_MAX + 1),  # fits the policy.version column
        ("wall_clock_skew_sec", INT32_MAX, INT32_MAX + 1),  # the whole int32 range: a diagnostic, never stored
        ("wall_clock_skew_sec", -INT32_MAX, -INT32_MAX - 1),
        ("wall_clock_skew_sec", 11 * 366 * 86_400, INT32_MAX + 1),  # >10 years is still reported (T-012 review)
        ("outbox_len", INT32_MAX, INT32_MAX + 1),
        ("mono_uptime_sec", INT32_MAX, INT32_MAX + 1),
    ],
)
def test_f4_6_heartbeat_number_bounds(field: str, good: int, bad: int) -> None:
    assert getattr(m.Heartbeat.model_validate(_body(**{field: good})), field) == good
    with pytest.raises(ValidationError):
        m.Heartbeat.model_validate(_body(**{field: bad}))


def test_f4_6_heartbeat_rejects_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        m.Heartbeat.model_validate(_body(next_heartbeat_sec=10))


# --- HeartbeatResponse: what the agent reads ----------------------------------------------

RESPONSE = {"server_time": "2026-12-08T09:15:02Z", "latest_policy_version": 1}


def test_f4_6_heartbeat_response_round_trip() -> None:
    response = m.HeartbeatResponse.model_validate(RESPONSE)
    assert m.HeartbeatResponse.model_validate_json(response.model_dump_json()) == response


def test_f4_6_old_agent_parses_a_newer_heartbeat_response() -> None:
    """A server field the agent does not know yet is ignored, never a parse error."""
    response = m.HeartbeatResponse.model_validate(RESPONSE | {"load_hint": "low"})
    assert response.latest_policy_version == 1


@pytest.mark.parametrize("bad", [0, "0", 1_765_185_302, "1765185302", "2026-12-08T09:15:02", "2026-12-08"])
def test_f4_6_heartbeat_response_server_time_is_rfc3339_with_offset(bad: object) -> None:
    """A number would be read as Unix time (1970) and reset the agent's trusted clock (review PR #50 item 5)."""
    with pytest.raises(ValidationError):
        m.HeartbeatResponse.model_validate(RESPONSE | {"server_time": bad})


def test_f4_6_heartbeat_response_next_heartbeat_sec_only_when_set() -> None:
    """The server sends it only to override the agent's jitter; the agent (PR #59) checks model_fields_set."""
    response = m.HeartbeatResponse.model_validate(RESPONSE)
    assert "next_heartbeat_sec" not in response.model_dump(exclude_unset=True)


# --- Revision 2: several profiles on one PC (spec T-012 §2, T-084 §3.2) ---------------------

CHILD_A = "0192aaa1-0000-7000-8000-000000000001"
CHILD_B = "0192bbb2-0000-7000-8000-000000000002"
CHILD_C = "0192ccc3-0000-7000-8000-000000000003"
CHILD_D = "0192ddd4-0000-7000-8000-000000000004"


def test_f4_6_single_profile_body_has_no_map() -> None:
    """A PC with one profile sends exactly today's body: both new fields are absent."""
    hb = m.Heartbeat.model_validate(_body())
    assert hb.active_child_id is None and hb.policy_versions is None


def test_f4_6_heartbeat_accepts_the_map_and_the_active_child() -> None:
    hb = m.Heartbeat.model_validate(_body(active_child_id=CHILD_A, policy_versions={CHILD_A: 42, CHILD_B: 0}))
    assert str(hb.active_child_id) == CHILD_A
    assert hb.policy_versions is not None and {str(k): v for k, v in hb.policy_versions.items()} == {
        CHILD_A: 42,
        CHILD_B: 0,
    }
    assert m.Heartbeat.model_validate_json(hb.model_dump_json()) == hb


def test_f4_6_absent_map_and_empty_map_are_different() -> None:
    """Only a present, empty map can be the deprovisioning acknowledgement (T-084 §3.10)."""
    absent = m.Heartbeat.model_validate(_body())
    empty = m.Heartbeat.model_validate(_body(policy_versions={}))
    assert absent.policy_versions is None
    assert empty.policy_versions == {}


def test_f4_6_active_child_may_be_null() -> None:
    """No mapped child is active (login screen, an unmapped account)."""
    assert m.Heartbeat.model_validate(_body(active_child_id=None, policy_versions={})).active_child_id is None


@pytest.mark.parametrize(
    "changes",
    [
        {"policy_versions": {CHILD_A: 1, CHILD_B: 1, CHILD_C: 1, CHILD_D: 1}},  # more than the cap of 3
        {"policy_versions": {"not-a-uuid": 1}},
        {"policy_versions": {CHILD_A: True}},
        {"policy_versions": {CHILD_A: "5"}},
        {"policy_versions": {CHILD_A: 5.0}},
        {"policy_versions": {CHILD_A: -1}},
        {"policy_versions": {CHILD_A: INT32_MAX + 1}},
        {"policy_versions": [CHILD_A]},
        {"active_child_id": "not-a-uuid"},
        {"active_child_id": 7},
    ],
)
def test_f4_6_heartbeat_map_bounds(changes: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        m.Heartbeat.model_validate(_body(**changes))


def test_f4_6_heartbeat_map_accepts_the_cap() -> None:
    body = _body(policy_versions={CHILD_A: 1, CHILD_B: 2, CHILD_C: INT32_MAX})
    assert len(m.Heartbeat.model_validate(body).policy_versions or {}) == m.MAX_PROFILES_PER_DEVICE == 3


def test_f4_6_response_without_the_map_is_unchanged() -> None:
    """A single-profile agent sees no new key: the field is left unset and stays off the wire."""
    response = m.HeartbeatResponse(server_time="2026-12-13T08:00:00Z", latest_policy_version=3, pending_commands=[])
    assert "latest_policy_versions" not in response.model_dump(mode="json", exclude_unset=True)
    assert response.latest_policy_versions is None


def test_f4_6_response_carries_the_map_and_an_idle_empty_map() -> None:
    wire = m.HeartbeatResponse(
        server_time="2026-12-13T08:00:00Z",
        latest_policy_version=0,
        pending_commands=[],
        latest_policy_versions={CHILD_A: 42},  # type: ignore[dict-item]
    ).model_dump(mode="json", exclude_unset=True)
    assert wire["latest_policy_versions"] == {CHILD_A: 42}
    idle = m.HeartbeatResponse(
        server_time="2026-12-13T08:00:00Z", latest_policy_version=0, pending_commands=[], latest_policy_versions={}
    ).model_dump(mode="json", exclude_unset=True)
    assert idle["latest_policy_versions"] == {}  # set and empty is not the same as unset


def test_f4_6_response_with_the_map_parses_and_an_old_one_still_does() -> None:
    new = m.HeartbeatResponse.model_validate_json(
        '{"server_time":"2026-12-13T08:00:00Z","latest_policy_version":1,"latest_policy_versions":{"'
        + CHILD_A
        + '":1}}'
    )
    old = m.HeartbeatResponse.model_validate_json('{"server_time":"2026-12-13T08:00:00Z","latest_policy_version":1}')
    assert new.latest_policy_versions is not None and old.latest_policy_versions is None


def test_f4_6_single_profile_serialization_has_no_new_keys() -> None:
    """The agent on main dumps the whole model: a one-profile PC must still send today's bytes."""
    wire = json.loads(m.Heartbeat.model_validate(_body()).model_dump_json())
    assert (
        wire == _body() | {"flags": wire["flags"]} and "active_child_id" not in wire and "policy_versions" not in wire
    )


def test_f4_6_multi_profile_serialization_keeps_an_explicit_null_active_child() -> None:
    """With the map present, ``active_child_id: null`` means "no mapped child is active", not "unknown"."""
    wire = json.loads(m.Heartbeat.model_validate(_body(policy_versions={}, active_child_id=None)).model_dump_json())
    assert wire["policy_versions"] == {} and wire["active_child_id"] is None


def test_f4_6_serialization_preserves_that_active_child_id_was_absent() -> None:
    """Absent and ``null`` mean different things to the server (``model_fields_set``): never turn one into the other."""
    wire = json.loads(m.Heartbeat.model_validate(_body(policy_versions={})).model_dump_json())
    assert wire["policy_versions"] == {} and "active_child_id" not in wire
    again = m.Heartbeat.model_validate_json(m.Heartbeat.model_validate(_body(policy_versions={})).model_dump_json())
    assert "active_child_id" not in again.model_fields_set


# --- The contract marker and the batch receipt (T-084 §3.2) -----------------------------------


def test_f4_6_response_without_contract_is_an_older_server() -> None:
    """An older server sends no ``contract``: the agent must read 1 and keep the scalar heartbeat."""
    assert m.HeartbeatResponse.model_validate(RESPONSE).contract == 1


def test_f4_6_contract_marker_is_set_on_the_wire() -> None:
    """The route serializes with ``exclude_unset``: the server sets the marker explicitly, so it is sent."""
    wire = m.HeartbeatResponse(
        server_time="2026-12-14T08:00:00Z", latest_policy_version=0, contract=m.CONTRACT_VERSION
    ).model_dump(mode="json", exclude_unset=True)
    assert wire["contract"] == m.CONTRACT_VERSION == 2


@pytest.mark.parametrize("bad", ["2", 2.0, True, 0])
def test_f4_6_contract_marker_is_a_strict_positive_int(bad: object) -> None:
    with pytest.raises(ValidationError):
        m.HeartbeatResponse.model_validate(RESPONSE | {"contract": bad})


EID_A = "0192aaa1-0000-7000-8000-0000000000e1"
EID_B = "0192bbb2-0000-7000-8000-0000000000e2"


def test_f4_6_batch_receipt_lists_rejected_rows() -> None:
    receipt = m.EventBatchReceipt(accepted=[EID_A], duplicate=[], rejected=[EID_B])  # type: ignore[list-item]
    wire = json.loads(receipt.model_dump_json())
    assert wire == {"accepted": [EID_A], "duplicate": [], "rejected": [EID_B]}


def test_f4_6_batch_receipt_rejected_defaults_to_empty() -> None:
    assert m.EventBatchReceipt.model_validate({"accepted": [], "duplicate": []}).rejected == []


@pytest.mark.parametrize("field", ["accepted", "duplicate", "rejected"])
def test_f4_6_batch_receipt_lists_are_bounded_by_the_batch(field: str) -> None:
    eids = [str(uuid.uuid4()) for _ in range(501)]
    with pytest.raises(ValidationError):
        m.EventBatchReceipt.model_validate({"accepted": [], "duplicate": []} | {field: eids})
