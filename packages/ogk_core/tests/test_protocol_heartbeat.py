"""Agent ↔ server contract: heartbeat (F4.6, F1.5). Owner: SV-Server · Review: SV-Client · Task: T-012."""

from __future__ import annotations

import json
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
        ("wall_clock_skew_sec", m.MAX_CLOCK_SKEW_SEC, m.MAX_CLOCK_SKEW_SEC + 1),
        ("wall_clock_skew_sec", -m.MAX_CLOCK_SKEW_SEC, -m.MAX_CLOCK_SKEW_SEC - 1),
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
