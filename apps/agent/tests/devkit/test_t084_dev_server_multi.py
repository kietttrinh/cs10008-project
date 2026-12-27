"""TDD tests for T-084 multi-profile dev_server routes and deprovision delivery.

Owner: SV-Client · Task: T-084
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from devkit.dev_server import DevServerState, create_app
from fastapi.testclient import TestClient
from ogk_core.crypto.signing import verify
from ogk_core.protocol.messages import CONTRACT_VERSION, SignedEnvelope


def _agent_headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}", "X-OGK-Agent": "0.1.0"}


def _admin_headers(token: str) -> dict[str, str]:
    return {"X-Dev-Token": token}


def _policy_body(child_id: uuid.UUID, version: int) -> dict[str, Any]:
    now = datetime.now(UTC)
    return {
        "policy_id": str(uuid.uuid4()),
        "child_id": str(child_id),
        "version": version,
        "issued_at": now.isoformat(),
        "expires_at": (now + timedelta(days=7)).isoformat(),
    }


def _heartbeat(
    device_id: uuid.UUID,
    *,
    active_child_id: uuid.UUID | None = None,
    policy_versions: dict[str, int] | None = None,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "device_id": str(device_id),
        "agent_version": "0.1.0",
        "policy_version": 1,
        "state": "ACTIVE",
        "used_today_sec": 30,
        "budget_used": {},
        "outbox_len": 0,
        "mono_uptime_sec": 60,
        "wall_clock_skew_sec": 0,
        "flags": [],
    }
    if policy_versions is not None:
        body["active_child_id"] = str(active_child_id) if active_child_id is not None else None
        body["policy_versions"] = policy_versions
    return body


def test_dev_profile_codes_bind_cap_3_single_use_and_idempotent_200() -> None:
    state = DevServerState()
    device_id = uuid.uuid4()
    child_a, child_b, child_c, child_d = (uuid.uuid4() for _ in range(4))
    token, _ = state.register_device(device_id, child_a)
    client = TestClient(create_app(state))
    admin = _admin_headers(state.admin_token)
    agent = _agent_headers(token)

    # Issue a code for child_b and bind -> 201
    code_b = client.post("/dev/profile-codes", json={"child_id": str(child_b)}, headers=admin)
    assert code_b.status_code == 201
    raw_b = code_b.json()["code"]

    bind_b = client.post(f"/api/v1/devices/{device_id}/profiles", json={"code": raw_b}, headers=agent)
    assert bind_b.status_code == 201
    assert bind_b.json() == {"child_id": str(child_b)}

    # Retry same code for same (device, child) pair -> 200 idempotent
    retry_b = client.post(f"/api/v1/devices/{device_id}/profiles", json={"code": raw_b}, headers=agent)
    assert retry_b.status_code == 200
    assert retry_b.json() == {"child_id": str(child_b)}

    # Same code used by another device -> 409 enroll_code_used
    other_dev = uuid.uuid4()
    other_tok, _ = state.register_device(other_dev, uuid.uuid4())
    reused = client.post(
        f"/api/v1/devices/{other_dev}/profiles", json={"code": raw_b}, headers=_agent_headers(other_tok)
    )
    assert reused.status_code == 409

    # Bind child_c (3rd profile) -> 201
    raw_c = client.post("/dev/profile-codes", json={"child_id": str(child_c)}, headers=admin).json()["code"]
    assert client.post(f"/api/v1/devices/{device_id}/profiles", json={"code": raw_c}, headers=agent).status_code == 201

    # Bind child_d (4th profile) -> 409 profile_limit
    raw_d = client.post("/dev/profile-codes", json={"child_id": str(child_d)}, headers=admin).json()["code"]
    over_cap = client.post(f"/api/v1/devices/{device_id}/profiles", json={"code": raw_d}, headers=agent)
    assert over_cap.status_code == 409


def test_dev_server_heartbeat_map_contract_2_and_per_child_policy_etag() -> None:
    state = DevServerState()
    device_id = uuid.uuid4()
    child_a, child_b = uuid.uuid4(), uuid.uuid4()
    token, _ = state.register_device(device_id, child_a)
    client = TestClient(create_app(state))
    admin = _admin_headers(state.admin_token)
    agent = _agent_headers(token)

    raw_b = client.post("/dev/profile-codes", json={"child_id": str(child_b)}, headers=admin).json()["code"]
    assert client.post(f"/api/v1/devices/{device_id}/profiles", json={"code": raw_b}, headers=agent).status_code == 201

    state.publish_policy(_policy_body(child_a, version=2))
    state.publish_policy(_policy_body(child_b, version=5))

    hb = client.post(
        "/api/v1/heartbeat",
        json=_heartbeat(device_id, active_child_id=child_a, policy_versions={str(child_a): 1, str(child_b): 1}),
        headers=agent,
    )
    assert hb.status_code == 200
    data = hb.json()
    assert data["contract"] == CONTRACT_VERSION
    assert data["latest_policy_version"] == 2
    assert data["latest_policy_versions"] == {str(child_a): 2, str(child_b): 5}

    # Omitting child_id when multiple children are bound -> 400
    assert client.get("/api/v1/policy", headers=agent).status_code == 400

    # Per-child GET /policy?child_id= with ETag "<child_id>:v<n>"
    pol_a = client.get(f"/api/v1/policy?child_id={child_a}", headers=agent)
    assert pol_a.status_code == 200
    assert pol_a.headers["etag"] == f'"{child_a}:v2"'
    not_mod = client.get(
        f"/api/v1/policy?child_id={child_a}",
        headers={**agent, "If-None-Match": f'"{child_a}:v2"'},
    )
    assert not_mod.status_code == 304

    # Unbound child -> 404 even if If-None-Match is set
    unbound = uuid.uuid4()
    assert client.get(f"/api/v1/policy?child_id={unbound}", headers={**agent, "If-None-Match": "*"}).status_code == 404


def test_dev_server_deprovision_signed_at_delivery_and_ack_clears_removal() -> None:
    state = DevServerState()
    device_id = uuid.uuid4()
    child_a, child_b = uuid.uuid4(), uuid.uuid4()
    token, _ = state.register_device(device_id, child_a)
    client = TestClient(create_app(state))
    admin = _admin_headers(state.admin_token)
    agent = _agent_headers(token)

    raw_b = client.post("/dev/profile-codes", json={"child_id": str(child_b)}, headers=admin).json()["code"]
    assert client.post(f"/api/v1/devices/{device_id}/profiles", json={"code": raw_b}, headers=agent).status_code == 201

    # Trigger deprovision for child_a
    dep = client.post(
        "/dev/deprovision",
        json={"device_id": str(device_id), "child_id": str(child_a)},
        headers=admin,
    )
    assert dep.status_code == 200

    # Two heartbeats before ack each deliver a freshly signed deprovision (different cmd_id)
    hb1 = client.post(
        "/api/v1/heartbeat",
        json=_heartbeat(device_id, active_child_id=child_b, policy_versions={str(child_a): 1, str(child_b): 1}),
        headers=agent,
    ).json()
    hb2 = client.post(
        "/api/v1/heartbeat",
        json=_heartbeat(device_id, active_child_id=child_b, policy_versions={str(child_a): 1, str(child_b): 1}),
        headers=agent,
    ).json()
    env1 = SignedEnvelope.model_validate(hb1["pending_commands"][0])
    env2 = SignedEnvelope.model_validate(hb2["pending_commands"][0])
    body1 = verify({state.kid: state.signing_key.public_key()}, env1)
    body2 = verify({state.kid: state.signing_key.public_key()}, env2)
    assert body1["kind"] == "deprovision"
    assert body1["child_id"] == str(child_a)
    assert body1["cmd_id"] != body2["cmd_id"]

    # Ack done clears the pending removal
    ack = client.post(
        f"/api/v1/commands/{body2['cmd_id']}/ack",
        json={"result": "done", "code": ""},
        headers=agent,
    )
    assert ack.status_code == 204
    hb3 = client.post(
        "/api/v1/heartbeat",
        json=_heartbeat(device_id, active_child_id=child_b, policy_versions={str(child_b): 1}),
        headers=agent,
    ).json()
    assert hb3["pending_commands"] == []


def test_profile_refusals_are_problem_bodies_like_the_real_server() -> None:
    """The agent reads the `code`; a 404 without one means the route does not exist (T-109)."""
    state = DevServerState()
    client = TestClient(create_app(state))
    device_id = uuid.uuid4()
    token, _ = state.register_device(device_id, uuid.uuid4())
    path = f"/api/v1/devices/{device_id}/profiles"
    unknown = client.post(path, json={"code": "0000-0000"}, headers=_agent_headers(token))
    malformed = client.post(path, json={"code": "nope"}, headers=_agent_headers(token))
    assert unknown.headers["content-type"] == malformed.headers["content-type"] == "application/problem+json"
    assert (unknown.status_code, unknown.json()["code"]) == (404, "enroll_code_not_found")
    assert (malformed.status_code, malformed.json()["code"]) == (422, "invalid_request")
