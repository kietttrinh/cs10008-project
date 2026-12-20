"""Contract with the agent: what the rule routes sign is what the agent verifies, parses and enforces (F4.3).

A parent edits through the API, the device downloads ``GET /policy`` with its token, and the test does
what the agent does: verify the signature with the pinned key, parse the body, ask the parsed policy.

Owner: SV-Server · Task: T-032
"""

from __future__ import annotations

import base64
from typing import TYPE_CHECKING

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import FastAPI
from ogk_core.crypto.signing import verify
from ogk_core.domain.policy import Policy, ProcessInfo, Verdict
from ogk_core.domain.policy_parser import parse_policy_body
from ogk_core.protocol.messages import SignedEnvelope
from ogk_server.application.ports import Actor
from ogk_server.auth.deps import current_parent

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    import httpx
    from conftest import Family

    Call = Callable[..., Awaitable[httpx.Response]]

HASH = "ab" * 32
BASE = "/api/v1/children"


async def _agent_policy(app: FastAPI, call: Call, family: Family) -> Policy:
    token = app.state.tokens.issue_access(family.device_id)
    response = await call("GET", "/api/v1/policy", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200, response.text
    envelope = SignedEnvelope.model_validate_json(response.content)
    pinned = {app.state.policy_kid: Ed25519PublicKey.from_public_bytes(base64.b64decode(app.state.server_pubkey))}
    return parse_policy_body(verify(pinned, envelope))  # the key the agent pinned at /enroll


async def test_f2_4_contract_preset_policy_verifies_and_parses(app: FastAPI, call: Call, family: Family) -> None:
    app.dependency_overrides[current_parent] = lambda: Actor.parent(family.parent_id, display="Mẹ")
    root = f"{BASE}/{family.child_id}"
    assert (await call("POST", f"{root}/preset", json={"base_version": 0, "preset": "6-11"})).json()["version"] == 1
    block_games = {"verdict": "block", "budget_min": None}
    assert (await call("PUT", f"{root}/categories/games", json=block_games)).json()["version"] == 2
    policy = await _agent_policy(app, call, family)
    # example-game.test is a ``limit`` row of the catalog: it follows its group, which the parent now blocks
    blocked = policy.evaluate_domain("example-game.test")
    assert (blocked.verdict, blocked.reason_code) == (Verdict.BLOCK, "category_blocked")
    assert policy.evaluate_domain("olm.vn").verdict == Verdict.ALLOW  # an education row stays reachable
    assert policy.evaluate_domain("moet.gov.vn").verdict == Verdict.ALLOW  # NT6: nothing ever blocks it


async def test_f2_1_contract_hash_rule_catches_renamed_exe(app: FastAPI, call: Call, family: Family) -> None:
    app.dependency_overrides[current_parent] = lambda: Actor.parent(family.parent_id, display="Mẹ")
    body = {"name": "minecraft.exe", "category": "games", "verdict": "block"}
    response = await call("PUT", f"{BASE}/{family.child_id}/apps/by-hash/{HASH}", json=body)
    assert response.json() == {"version": 1, "changed": True}
    policy = await _agent_policy(app, call, family)
    decision = policy.evaluate_app(ProcessInfo("notepad_renamed.exe", HASH))  # same bytes, another file name
    assert (decision.verdict, decision.reason_code) == (Verdict.BLOCK, "app_blocked")
    assert decision.set_by == "Mẹ"  # NT4: the child sees who set the rule
