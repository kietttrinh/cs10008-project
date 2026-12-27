"""Tests for the FastAPI development server and provisioning helper.

Owner: SV-Client · Tasks: T-014, T-045
"""

from __future__ import annotations

import gzip
import json
import tomllib
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

import httpx
import pytest
from devkit.dev_server import DevServerState, create_app
from devkit.make_dev_ca import generate_dev_ca
from devkit.provision import DevFileSecretStore, provision_device
from devkit.provision import main as provision_main
from fastapi.testclient import TestClient
from ogk_agent.modules.base import AgentContext
from ogk_agent.modules.request_delivery import request_body
from ogk_agent.modules.sync_client import HeartbeatStatus, SyncClient
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.platform.fake.secrets import FakeSecretStore
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.sync_api import SyncApi
from ogk_agent.store.outbox import Outbox
from ogk_agent.store.pinned_keys import load_pinned_keys
from ogk_agent.store.request_store import StoredRequest
from ogk_agent.store.tokens import TokenStore
from ogk_core.crypto.signing import verify
from ogk_core.domain.clock import TrustedTime
from ogk_core.domain.events import UsageEvent
from ogk_core.protocol.messages import SignedEnvelope, TokenPair


def _make_server() -> tuple[DevServerState, TestClient, uuid.UUID, uuid.UUID, str, str]:
    state = DevServerState()
    device_id = uuid.uuid4()
    child_id = uuid.uuid4()
    access_token, refresh_token = state.register_device(device_id, child_id)
    client = TestClient(create_app(state))
    return state, client, device_id, child_id, access_token, refresh_token


def _agent_headers(access_token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {access_token}", "X-OGK-Agent": "0.1.0"}


def _admin_headers(admin_token: str) -> dict[str, str]:
    return {"X-Dev-Token": admin_token}


def _sample_policy(child_id: uuid.UUID, version: int) -> dict[str, Any]:
    now = datetime.now(UTC)
    return {
        "policy_id": str(uuid.uuid4()),
        "child_id": str(child_id),
        "version": version,
        "issued_at": now.isoformat(),
        "expires_at": (now + timedelta(days=7)).isoformat(),
    }


def _sample_heartbeat(device_id: uuid.UUID, policy_version: int = 1) -> dict[str, Any]:
    return {
        "device_id": str(device_id),
        "agent_version": "0.1.0",
        "policy_version": policy_version,
        "state": "ACTIVE",
        "used_today_sec": 60,
        "budget_used": {"games": 30},
        "outbox_len": 0,
        "mono_uptime_sec": 120,
        "wall_clock_skew_sec": 0,
        "flags": [],
    }


def _sample_event(device_id: uuid.UUID, child_id: uuid.UUID, eid: uuid.UUID | None = None) -> dict[str, Any]:
    return {
        "eid": str(eid or uuid.uuid4()),
        "ts": datetime.now(UTC).isoformat(),
        "device_id": str(device_id),
        "child_id": str(child_id),
        "type": "app_start",
        "subject": "notepad.exe",
        "duration_sec": 10,
        "policy_id": str(uuid.uuid4()),
    }


def test_f4_2_heartbeat_returns_server_time_and_policy_version() -> None:
    state, client, device_id, child_id, access_token, _ = _make_server()
    state.publish_policy(_sample_policy(child_id, version=2))

    resp = client.post("/api/v1/heartbeat", json=_sample_heartbeat(device_id), headers=_agent_headers(access_token))

    assert resp.status_code == 200
    data = resp.json()
    assert data["latest_policy_version"] == 2
    assert data["pending_commands"] == []
    assert data["next_heartbeat_sec"] == 55
    assert datetime.fromisoformat(data["server_time"]).tzinfo is not None


def test_f4_2_policy_etag_returns_304_when_unchanged() -> None:
    state, client, _, child_id, access_token, _ = _make_server()
    state.publish_policy(_sample_policy(child_id, version=3))
    headers = _agent_headers(access_token)

    first = client.get("/api/v1/policy", headers=headers)
    assert first.status_code == 200
    assert first.headers["etag"] == '"v3"'
    envelope = SignedEnvelope.model_validate(first.json())
    verified = verify({state.kid: state.signing_key.public_key()}, envelope)
    assert verified["version"] == 3

    second = client.get("/api/v1/policy", headers={**headers, "If-None-Match": '"v3"'})
    assert second.status_code == 304
    assert second.headers["etag"] == '"v3"'


def test_f4_2_event_batch_deduplicates_by_eid() -> None:
    state, client, device_id, child_id, access_token, _ = _make_server()
    eid1, eid2 = uuid.uuid4(), uuid.uuid4()
    headers = _agent_headers(access_token)

    first = client.post(
        "/api/v1/events:batch",
        json={"events": [_sample_event(device_id, child_id, eid1), _sample_event(device_id, child_id, eid2)]},
        headers=headers,
    )
    assert first.status_code == 200
    assert first.json() == {"accepted": [str(eid1), str(eid2)], "duplicate": [], "rejected": []}

    # Resending eid1 alongside a fresh event marks eid1 as duplicate without double-counting.
    eid3 = uuid.uuid4()
    second = client.post(
        "/api/v1/events:batch",
        json={"events": [_sample_event(device_id, child_id, eid1), _sample_event(device_id, child_id, eid3)]},
        headers=headers,
    )
    assert second.status_code == 200
    assert second.json() == {"accepted": [str(eid3)], "duplicate": [str(eid1)], "rejected": []}

    count_resp = client.get("/dev/events/count", headers=_admin_headers(state.admin_token))
    assert count_resp.status_code == 200
    assert count_resp.json() == {"count": 3, "by_type": {"app_start": 3}}  # T-103: A17 and A18 tell the types apart


def _upload(client: TestClient, token: str, events: list[dict[str, Any]]) -> None:
    resp = client.post("/api/v1/events:batch", json={"events": events}, headers=_agent_headers(token))
    assert resp.status_code == 200


def _typed_event(device_id: uuid.UUID, child_id: uuid.UUID, kind: str, subject: str, eid: uuid.UUID) -> dict[str, Any]:
    return {**_sample_event(device_id, child_id, eid), "type": kind, "subject": subject}


def test_t103_events_count_of_an_empty_server_is_zero() -> None:
    state, client, *_ = _make_server()
    resp = client.get("/dev/events/count", headers=_admin_headers(state.admin_token))
    assert resp.json() == {"count": 0, "by_type": {}}


def test_t103_events_count_splits_by_type_and_ignores_a_resent_eid() -> None:
    state, client, device_id, child_id, access_token, _ = _make_server()
    resent = uuid.uuid4()
    _upload(
        client,
        access_token,
        [
            _typed_event(device_id, child_id, "app_stop", "notepad.exe", resent),
            _typed_event(device_id, child_id, "domain_query", "news.example", uuid.uuid4()),
            _typed_event(device_id, child_id, "domain_query", "x.test", uuid.uuid4()),
        ],
    )
    _upload(client, access_token, [_typed_event(device_id, child_id, "app_stop", "notepad.exe", resent)])
    resp = client.get("/dev/events/count", headers=_admin_headers(state.admin_token))
    assert resp.json() == {"count": 3, "by_type": {"app_stop": 1, "domain_query": 2}}


@pytest.mark.parametrize(
    ("suffix", "expected"),
    [
        ("example", {"count": 2, "by_type": {"domain_query": 2}}),
        ("NOTEPAD.EXE", {"count": 1, "by_type": {"app_stop": 1}}),
        ("nothing.invalid", {"count": 0, "by_type": {}}),
        ("news.example", {"count": 1, "by_type": {"domain_query": 1}}),  # `dailynews.example` must not match
    ],
)
def test_t103_events_count_can_be_scoped_to_a_subject_suffix(suffix: str, expected: dict[str, Any]) -> None:
    state, client, device_id, child_id, access_token, _ = _make_server()
    _upload(
        client,
        access_token,
        [
            _typed_event(device_id, child_id, "app_stop", "notepad.exe", uuid.uuid4()),
            _typed_event(device_id, child_id, "domain_query", "news.example", uuid.uuid4()),
            _typed_event(device_id, child_id, "domain_query", "x.test", uuid.uuid4()),
            _typed_event(device_id, child_id, "domain_query", "dailynews.example", uuid.uuid4()),
        ],
    )
    resp = client.get("/dev/events/count", params={"subject_suffix": suffix}, headers=_admin_headers(state.admin_token))
    assert resp.json() == expected


def test_t103_events_count_refuses_an_empty_suffix() -> None:
    state, client, *_ = _make_server()
    resp = client.get("/dev/events/count", params={"subject_suffix": ""}, headers=_admin_headers(state.admin_token))
    assert resp.status_code == 422


def test_t103_events_count_refuses_a_suffix_longer_than_a_hostname() -> None:
    state, client, *_ = _make_server()
    resp = client.get(
        "/dev/events/count", params={"subject_suffix": "a" * 254}, headers=_admin_headers(state.admin_token)
    )
    assert resp.status_code == 422


def test_f4_6_refresh_rotation_and_reuse_revokes_device() -> None:
    _, client, device_id, _, old_access, refresh1 = _make_server()

    # First rotation succeeds and returns a fresh access/refresh pair.
    rot1 = client.post("/api/v1/token/refresh", json={"refresh_token": refresh1})
    assert rot1.status_code == 200
    tokens = rot1.json()
    TokenPair.model_validate(tokens)  # the real wire shape: a dotless access token would fail here
    assert tokens["access_token"] != old_access
    assert tokens["refresh_token"] != refresh1
    assert tokens["access_expires_in"] > 0
    assert tokens["refresh_expires_in"] > 0

    # Reusing the old refresh token revokes the device and returns 401.
    reuse = client.post("/api/v1/token/refresh", json={"refresh_token": refresh1})
    assert reuse.status_code == 401

    # Once revoked, neither the newly issued refresh token nor the access token works.
    after_revoke_refresh = client.post("/api/v1/token/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert after_revoke_refresh.status_code == 401

    after_revoke_hb = client.post(
        "/api/v1/heartbeat",
        json=_sample_heartbeat(device_id),
        headers=_agent_headers(tokens["access_token"]),
    )
    assert after_revoke_hb.status_code == 401


def test_f4_3_dev_command_is_signed_pushed_on_ws_and_cleared_on_ack() -> None:
    state, client, device_id, _, access_token, _ = _make_server()
    pinned = {state.kid: state.signing_key.public_key()}

    with client.websocket_connect("/api/v1/ws/agent", headers=_agent_headers(access_token)) as ws:
        cmd_resp = client.post(
            "/dev/commands",
            json={"kind": "add_minutes", "minutes": 15},
            headers=_admin_headers(state.admin_token),
        )
        assert cmd_resp.status_code == 200
        pushed = ws.receive_json()

    envelope = SignedEnvelope.model_validate(pushed)
    body = verify(pinned, envelope)
    assert body["kind"] == "add_minutes"
    assert body["args"] == {"minutes": 15}
    assert body["device_id"] == str(device_id)
    issued_at = datetime.fromisoformat(body["issued_at"])
    not_after = datetime.fromisoformat(body["not_after"])
    assert not_after - issued_at == timedelta(minutes=5)

    # Pending command stays queued for the next heartbeat until acknowledged.
    hb1 = client.post("/api/v1/heartbeat", json=_sample_heartbeat(device_id), headers=_agent_headers(access_token))
    assert len(hb1.json()["pending_commands"]) == 1

    ack_resp = client.post(
        f"/api/v1/commands/{body['cmd_id']}/ack",
        json={"result": "done", "code": ""},
        headers=_agent_headers(access_token),
    )
    assert ack_resp.status_code == 204

    hb2 = client.post("/api/v1/heartbeat", json=_sample_heartbeat(device_id), headers=_agent_headers(access_token))
    assert hb2.json()["pending_commands"] == []

    acks = client.get("/dev/acks", headers=_admin_headers(state.admin_token))
    assert acks.status_code == 200
    assert acks.json()["acks"][0]["cmd_id"] == body["cmd_id"]
    assert acks.json()["acks"][0]["result"] == "done"


def test_f4_6_dev_routes_refuse_missing_or_wrong_admin_token() -> None:
    _, client, _, child_id, _, _ = _make_server()
    bad_headers = {"X-Dev-Token": "wrong-token"}

    for method, path, payload in (
        ("POST", "/dev/policy", {"body": _sample_policy(child_id, version=2)}),
        ("POST", "/dev/commands", {"kind": "lock"}),
        ("GET", "/dev/events/count", None),
        ("GET", "/dev/acks", None),
    ):
        resp_missing = client.request(method, path, json=payload)
        resp_wrong = client.request(method, path, json=payload, headers=bad_headers)
        assert resp_missing.status_code == 401
        assert resp_wrong.status_code == 401


def test_f4_3_dev_policy_requires_strictly_increasing_version() -> None:
    state, client, _, child_id, _, _ = _make_server()
    headers = _admin_headers(state.admin_token)

    ok = client.post("/dev/policy", json={"body": _sample_policy(child_id, version=2)}, headers=headers)
    assert ok.status_code == 200

    same = client.post("/dev/policy", json={"body": _sample_policy(child_id, version=2)}, headers=headers)
    assert same.status_code == 409

    lower = client.post("/dev/policy", json={"body": _sample_policy(child_id, version=1)}, headers=headers)
    assert lower.status_code == 409


def _stored_request(child_id: uuid.UUID, kind: Literal["more_time", "wrong_block"], **fields: Any) -> StoredRequest:
    """A request as the agent keeps it; `request_body` turns it into the exact bytes the agent sends."""
    return StoredRequest(
        eid=str(uuid.uuid4()),
        child_id=str(child_id),
        kind=kind,
        state="queued",
        created_at=datetime.now(UTC),
        **fields,
    )


@pytest.mark.parametrize(
    "fields",
    [
        {"kind": "more_time", "minutes": 15, "reason": "homework"},
        {"kind": "wrong_block", "subject": "games.example"},
        {"kind": "wrong_block", "subject": "Game.exe"},
    ],
)
def test_nt3_child_request_accepts_the_body_the_agent_really_sends(fields: dict[str, Any]) -> None:
    state, client, _, child_id, access_token, _ = _make_server()
    entry = _stored_request(child_id, **fields)

    resp = client.post(
        "/api/v1/requests",
        content=request_body(entry),
        headers={**_agent_headers(access_token), "Content-Type": "application/json"},
    )

    assert resp.status_code == 201
    assert resp.json() == {"status": "pending"}
    assert [r["eid"] for r in state.child_requests] == [entry.eid]


def test_nt3_child_request_is_idempotent_by_eid() -> None:
    state, client, _, child_id, access_token, _ = _make_server()
    body = request_body(_stored_request(child_id, "more_time", minutes=10, reason="other"))
    headers = {**_agent_headers(access_token), "Content-Type": "application/json"}

    first = client.post("/api/v1/requests", content=body, headers=headers)
    again = client.post("/api/v1/requests", content=body, headers=headers)

    assert (first.status_code, again.status_code) == (201, 200)
    assert again.json() == {"status": "pending"}
    assert len(state.child_requests) == 1


def test_nt3_child_request_with_a_known_eid_but_another_sender_or_payload_is_409() -> None:
    state, client, _, child_id, access_token, _ = _make_server()
    other_child = uuid.uuid4()
    other_access, _ = state.register_device(uuid.uuid4(), other_child)
    entry = _stored_request(child_id, "more_time", minutes=10, reason="other")
    body = json.loads(request_body(entry))
    assert client.post("/api/v1/requests", json=body, headers=_agent_headers(access_token)).status_code == 201

    changed = client.post("/api/v1/requests", json={**body, "minutes": 30}, headers=_agent_headers(access_token))
    stolen = client.post(
        "/api/v1/requests", json={**body, "child_id": str(other_child)}, headers=_agent_headers(other_access)
    )

    for resp in (changed, stolen):
        assert (resp.status_code, resp.json()["code"]) == (409, "eid_conflict")
        assert resp.headers["content-type"] == "application/problem+json"
    assert len(state.child_requests) == 1


_DROP = "__drop__"  # in a mutation: remove this key from the body


@pytest.mark.parametrize(
    "mutation",
    [
        {"minutes": 241},  # the server's own ceiling
        {"extra": "x"},  # extra="forbid"
        {"reason": None},  # an explicit null, never "left out"
        {"subject": "games.example"},  # a more_time names nothing
        {"kind": "wrong_block", "minutes": _DROP, "reason": _DROP, "subject": "https://x.example/p"},  # a URL
        {"kind": "wrong_block", "minutes": _DROP, "reason": _DROP, "subject": "localhost"},  # no dot
        {"kind": "wrong_block", "minutes": _DROP, "reason": _DROP},  # a report must name its subject
        {"eid": "not-a-uuid"},
    ],
)
def test_nt3_child_request_refuses_what_the_real_server_refuses(mutation: dict[str, Any]) -> None:
    state, client, _, child_id, access_token, _ = _make_server()
    body = json.loads(request_body(_stored_request(child_id, "more_time", minutes=15, reason="homework")))
    body.update(mutation)
    body = {key: value for key, value in body.items() if value != _DROP}

    resp = client.post("/api/v1/requests", json=body, headers=_agent_headers(access_token))

    assert resp.status_code == 422
    assert state.child_requests == []


def test_nt3_child_request_for_another_child_is_404() -> None:
    state, client, _, _, access_token, _ = _make_server()
    entry = _stored_request(uuid.uuid4(), "more_time", minutes=15, reason="homework")

    resp = client.post(
        "/api/v1/requests",
        content=request_body(entry),
        headers={**_agent_headers(access_token), "Content-Type": "application/json"},
    )

    assert resp.status_code == 404
    assert resp.json()["code"] == "child_not_bound"
    assert state.child_requests == []


def test_f4_6_provision_writes_config_keys_and_registers_device(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bundle = generate_dev_ca(tmp_path / "ca")
    data_dir = tmp_path / "agent_data"
    state_file = tmp_path / "dev_state.json"

    result = provision_device(
        data_dir=data_dir,
        state_file=state_file,
        server_url="https://127.0.0.1:8443",
        ca_file=bundle.ca_pem,
        spki_pins=[bundle.pin],
    )

    # Default file secret store must print a development-only warning.
    captured = capsys.readouterr()
    assert "development only" in (captured.out + captured.err).lower()

    # config.toml contains every wire-contract key and keys.json loads with pinned_keys.
    config = tomllib.loads((data_dir / "config.toml").read_text(encoding="utf-8"))
    assert config == {
        "server_url": "https://127.0.0.1:8443",
        "device_id": str(result.device_id),
        "child_id": str(result.child_id),
        "ca_file": str(bundle.ca_pem),
        "spki_pins": [bundle.pin],
    }
    assert result.kid in load_pinned_keys(data_dir / "keys.json")

    # Refresh token was written to secrets/refresh_token and works against the loaded server state.
    stored_token = DevFileSecretStore(data_dir / "secrets").load("refresh_token")
    assert stored_token is not None
    client = TestClient(create_app(DevServerState.load_from_file(state_file)))
    assert client.post("/api/v1/token/refresh", json={"refresh_token": stored_token.decode("utf-8")}).status_code == 200


def test_f4_6_provision_uses_injected_secret_store(tmp_path: Path) -> None:
    bundle = generate_dev_ca(tmp_path / "ca")
    data_dir = tmp_path / "agent_data"
    state_file = tmp_path / "dev_state.json"
    injected = FakeSecretStore()

    provision_device(
        data_dir=data_dir,
        state_file=state_file,
        server_url="https://127.0.0.1:8443",
        ca_file=bundle.ca_pem,
        spki_pins=[bundle.pin],
        secret_store=injected,
    )

    assert injected.load("refresh_token") is not None
    assert not (data_dir / "secrets" / "refresh_token").exists()


def test_f5_provision_resolves_relative_ca_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    bundle = generate_dev_ca(Path("ca"))
    result = provision_device(
        data_dir=tmp_path / "agent",
        state_file=tmp_path / "server.json",
        server_url="https://127.0.0.1",
        ca_file=bundle.ca_pem,
        spki_pins=[bundle.pin],
        secret_store=FakeSecretStore(),
    )
    config = tomllib.loads(result.config_path.read_text(encoding="utf-8"))
    assert config["ca_file"] == str(tmp_path / bundle.ca_pem)


def test_windows_provision_cli_stores_token_through_dpapi(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from devkit import provision
    from ogk_agent.platform.windows import secrets

    bundle = generate_dev_ca(tmp_path / "ca")
    data_dir = tmp_path / "agent"
    fake = FakeSecretStore()

    def store(folder: Path) -> FakeSecretStore:
        assert folder == data_dir / "secrets"
        return fake

    monkeypatch.setattr(secrets, "DpapiSecretStore", store)
    assert (
        provision.main(
            [
                "--data-dir",
                str(data_dir),
                "--state",
                str(tmp_path / "state.json"),
                "--ca-file",
                str(bundle.ca_pem),
                "--pin-file",
                str(bundle.pin_txt),
            ],
            platform="win32",
        )
        == 0
    )
    assert fake.load("refresh_token")
    assert not (data_dir / "secrets" / "refresh_token").exists()


def test_t102_dev_server_accepts_gzip_batches() -> None:
    """Fresh and repeated events both get a receipt after decompression."""
    _, client, device_id, child_id, access_token, _ = _make_server()
    event_data = _sample_event(device_id, child_id)
    raw = json.dumps({"events": [event_data]}).encode()
    headers = {**_agent_headers(access_token), "Content-Encoding": "gzip", "Content-Type": "application/json"}
    # A gzip file can contain multiple members, so the size limit covers all of them.
    compressed = gzip.compress(raw[:40], compresslevel=6, mtime=0) + gzip.compress(raw[40:], compresslevel=6, mtime=0)
    fresh = client.post("/api/v1/events:batch", content=compressed, headers=headers)
    repeat = client.post("/api/v1/events:batch", content=compressed, headers=headers)
    assert fresh.status_code == repeat.status_code == 200
    assert fresh.json() == {"accepted": [event_data["eid"]], "duplicate": [], "rejected": []}
    assert repeat.json() == {"accepted": [], "duplicate": [event_data["eid"]], "rejected": []}


@pytest.mark.parametrize(
    ("encodings", "status_code"),
    [(("gzip",), 413), (("br",), 415), (("identity",), 415), (("gzip, br",), 415), (("gzip", "br"), 415)],
)
def test_t102_dev_server_refuses_oversized_gzip_and_other_encodings(
    encodings: tuple[str, ...], status_code: int
) -> None:
    """Bound the inflated body and reject encodings the lab server cannot read."""
    state, client, _, _, access_token, _ = _make_server()
    headers = [*_agent_headers(access_token).items(), ("Content-Type", "application/json")]
    headers.extend(("Content-Encoding", encoding) for encoding in encodings)
    content = gzip.compress(b" " * (512 * 1024), compresslevel=6, mtime=0) + gzip.compress(b" ")
    result = client.post("/api/v1/events:batch", content=content, headers=headers)
    assert result.status_code == status_code
    assert state.seen_events == {}


def test_t102_dev_server_allows_exactly_512_kib_after_inflating() -> None:
    """The maximum legal decoded size is inclusive."""
    _, client, device_id, child_id, access_token, _ = _make_server()
    raw = json.dumps({"events": [_sample_event(device_id, child_id)]}).encode()
    content = gzip.compress(raw.ljust(512 * 1024), compresslevel=6, mtime=0)
    headers = {**_agent_headers(access_token), "Content-Encoding": "gzip", "Content-Type": "application/json"}
    assert client.post("/api/v1/events:batch", content=content, headers=headers).status_code == 200


@pytest.mark.parametrize("content", [b"invalid gzip", gzip.compress(b"{}", compresslevel=6, mtime=0)[:-3]])
def test_t102_dev_server_refuses_broken_gzip(content: bytes) -> None:
    """A truncated or unreadable stream cannot enter the outbox receipt."""
    _, client, _, _, access_token, _ = _make_server()
    headers = {**_agent_headers(access_token), "Content-Encoding": "gzip", "Content-Type": "application/json"}
    assert client.post("/api/v1/events:batch", content=content, headers=headers).status_code == 422


def _lab_sync(
    client: httpx.AsyncClient, outbox: Outbox, tmp_path: Path, device_id: uuid.UUID, refresh_token: str
) -> SyncClient:
    secrets = FakeSecretStore()
    secrets.save("refresh_token", refresh_token.encode())
    clock = FakeClock(datetime.now(UTC))
    ctx = AgentContext(clock, TrustedTime(clock), tmp_path)

    async def ignore_command(_command: SignedEnvelope) -> None:
        pass

    return SyncClient(
        EventBus(),
        ctx,
        SyncApi(client, TokenStore(secrets)),
        outbox,
        device_id=device_id,
        agent_version="1.0",
        status=lambda: HeartbeatStatus("ACTIVE", 0, {}, 1),
        command_down=lambda: False,
        handle_command=ignore_command,
    )


async def test_t102_sync_with_dev_server_over_gzip(tmp_path: Path) -> None:
    """The normal agent drains several events through the lab server on its first attempt."""
    state = DevServerState()
    device_id, child_id = uuid.uuid4(), uuid.uuid4()
    _, refresh_token = state.register_device(device_id, child_id)
    outbox = Outbox(tmp_path / "outbox.db")
    encodings: list[str | None] = []

    async def record(request: httpx.Request) -> None:
        if request.url.path.endswith("/events:batch"):
            encodings.append(request.headers.get("Content-Encoding"))

    try:
        for _ in range(8):
            outbox.add(UsageEvent.model_validate(_sample_event(device_id, child_id)))
        async with httpx.AsyncClient(
            base_url="https://server.example.test/api/v1/",
            transport=httpx.ASGITransport(app=create_app(state)),
            event_hooks={"request": [record]},
        ) as client:
            await _lab_sync(client, outbox, tmp_path, device_id, refresh_token).sync_once()
        assert outbox.count() == 0
        assert len(state.seen_events) == 8
        assert encodings == ["gzip"]
    finally:
        outbox.close()


def test_dev_command_can_target_one_bound_child() -> None:
    state = DevServerState()
    device, first, second = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    state.register_device(device, first)
    state.devices[device].child_ids = [first, second]
    assert state.issue_command(device, "lock", child_id=second).body["child_id"] == str(second)
    with pytest.raises(LookupError):
        state.issue_command(device, "lock", child_id=uuid.uuid4())


def test_f1_1_provision_writes_the_lock_mode_only_when_asked(tmp_path: Path) -> None:
    """The bundle picks how a PC locks; by default nothing is written, so the service keeps its own default."""
    ca = generate_dev_ca(tmp_path / "ca")
    common = ["--state", str(tmp_path / "s.json"), "--ca-file", str(ca.ca_pem), "--pin-file", str(ca.pin_txt)]

    assert provision_main(["--data-dir", str(tmp_path / "a"), *common, "--for-installer"]) == 0
    assert (
        provision_main(["--data-dir", str(tmp_path / "b"), *common, "--for-installer", "--lock-mode", "overlay"]) == 0
    )

    assert "lock_mode" not in tomllib.loads((tmp_path / "a" / "config.toml").read_text(encoding="utf-8"))
    assert tomllib.loads((tmp_path / "b" / "config.toml").read_text(encoding="utf-8"))["lock_mode"] == "overlay"
