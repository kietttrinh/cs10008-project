"""CommandSigner: a stored command always signs to the same bytes, and the agent accepts them.

Owner: SV-Server · Task: T-044, T-094, T-046
"""

from __future__ import annotations

import base64
import json
import os
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import get_args

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ogk_agent.modules.command_registry import CommandKind
from ogk_agent.modules.command_verifier import CommandAccepted, CommandRejected, CommandVerifier
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.store.seen_commands import SeenCommands
from ogk_core.crypto.signing import sign, verify
from ogk_core.domain.clock import TrustedTime
from ogk_core.protocol.messages import (
    COMMAND_KINDS,
    DEPROVISION,
    REQUEST_DECIDED,
    SYSTEM_COMMAND_KINDS,
    CommandAck,
    CommandBody,
)
from ogk_server.application.command_envelope import CommandSigner, wire_time
from ogk_server.application.ports import CommandRecord, EncryptedColumn, FieldDecryptError
from ogk_server.infra.field_cipher import AesGcmFieldCipher
from ogk_server.infra.models import COMMAND_KINDS as MODEL_KINDS

KEY = Ed25519PrivateKey.generate()
KID = "srv-test"
NOW = datetime(2026, 12, 19, 10, 0, 0, 123456, tzinfo=UTC)
DEVICE, CHILD = uuid.uuid4(), uuid.uuid4()


class _Signer:
    kid = KID

    def sign(self, body: dict[str, object]) -> bytes:
        return base64.b64decode(sign(KEY, body, KID).sig)


class _Cipher:
    """Visible in the test: ``enc:<row id>:<name>``, so a missing decrypt or a wrong row id shows up (T-051 AAD)."""

    def encrypt(self, column: EncryptedColumn, row_id: uuid.UUID, plaintext: str) -> str:
        assert column is EncryptedColumn.COMMAND_ACTOR_DISPLAY
        return f"enc:{row_id}:{plaintext}"

    def decrypt(self, column: EncryptedColumn, row_id: uuid.UUID, stored: str) -> str:
        assert column is EncryptedColumn.COMMAND_ACTOR_DISPLAY
        prefix = f"enc:{row_id}:"
        assert stored.startswith(prefix)
        return stored.removeprefix(prefix)


def _record(**changes: object) -> CommandRecord:
    cmd_id = changes.pop("id", None) or uuid.uuid4()
    base: dict[str, object] = {
        "id": cmd_id,
        "device_id": DEVICE,
        "child_id": CHILD,
        "kind": "add_minutes",
        "args": {"minutes": 15},
        "created_by": uuid.uuid4(),
        "actor_display_enc": f"enc:{cmd_id}:Mẹ",
        "created_at": NOW,
        "not_after": NOW + timedelta(minutes=5),
        "status": "pending",
        "result": None,
        "code": None,
        "acked_at": None,
    }
    return CommandRecord(**{**base, **changes})  # type: ignore[arg-type]


def _signer() -> CommandSigner:
    return CommandSigner(_Signer(), _Cipher())


def test_f4_2_command_kinds_match_everywhere() -> None:

    assert COMMAND_KINDS == tuple(get_args(CommandKind))


def test_nt3_stored_kinds_are_agent_kinds_plus_request_decided() -> None:
    """The table also stores ``request_decided`` (spec T-048 D6) before the agent's registry knows it."""
    assert set(MODEL_KINDS) == set(COMMAND_KINDS) | {REQUEST_DECIDED}


def test_f4_2_wire_time_is_whole_seconds_utc_z() -> None:
    assert wire_time(NOW) == "2026-12-19T10:00:00Z"
    assert wire_time(datetime(2026, 12, 19, 17, 0, tzinfo=UTC).astimezone()) == "2026-12-19T17:00:00Z"


def test_f4_2_command_envelope_deterministic() -> None:
    record = _record()
    first, second = _signer().sign(record), _signer().sign(record)
    assert first.model_dump_json() == second.model_dump_json()
    assert first.body == {
        "cmd_id": str(record.id),
        "device_id": str(DEVICE),
        "child_id": str(CHILD),
        "kind": "add_minutes",
        "args": {"minutes": 15},
        "actor_display": "Mẹ",
        "issued_at": "2026-12-19T10:00:00Z",
        "not_after": "2026-12-19T10:05:00Z",
    }


def test_f4_2_system_command_has_no_actor_display() -> None:
    record = _record(kind="refresh_policy", args={}, created_by=None, actor_display_enc=None)
    assert "actor_display" not in _signer().body(record)


def test_f4_2_sign_system_is_ephemeral_and_unsigned_by_a_person() -> None:
    env = _signer().sign_system("refresh_policy", DEVICE, CHILD, NOW)
    body = CommandBody.model_validate(verify({KID: KEY.public_key()}, env))
    assert (body.kind, body.child_id, body.actor_display) == ("refresh_policy", str(CHILD), None)
    assert wire_time(body.not_after) == "2026-12-19T10:05:00Z"
    assert _signer().sign_system("refresh_policy", DEVICE, CHILD, NOW).body["cmd_id"] != env.body["cmd_id"]


def test_f4_2_actor_display_decrypts_with_the_real_cipher() -> None:
    cipher, cmd_id = AesGcmFieldCipher(os.urandom(32)), uuid.uuid4()
    record = _record(id=cmd_id, actor_display_enc=cipher.encrypt(EncryptedColumn.COMMAND_ACTOR_DISPLAY, cmd_id, "Bố"))
    assert CommandSigner(_Signer(), cipher).body(record)["actor_display"] == "Bố"


def test_f4_2_actor_display_of_another_command_does_not_decrypt() -> None:
    """T-051 AAD: a name copied from another command row fails, it is never signed as is."""
    cipher = AesGcmFieldCipher(os.urandom(32))
    moved = cipher.encrypt(EncryptedColumn.COMMAND_ACTOR_DISPLAY, uuid.uuid4(), "Bố")
    with pytest.raises(FieldDecryptError):
        CommandSigner(_Signer(), cipher).body(_record(actor_display_enc=moved))


# ---- contract: what the server signs is what the agent accepts ----------------------------------
def _agent_verifier(folder: Path, child_id: uuid.UUID = CHILD) -> tuple[CommandVerifier, FakeClock]:
    clock = FakeClock()
    trusted = TrustedTime(clock)
    trusted.sync(NOW)
    verifier = CommandVerifier(
        {KID: KEY.public_key()},
        device_id=str(DEVICE),
        trusted_time=trusted,
        seen=SeenCommands(folder / "seen.json", trusted.now),
        knows_kind=set(COMMAND_KINDS).__contains__,
        child_id=str(child_id),
    )
    return verifier, clock


@pytest.mark.parametrize(
    ("kind", "args"),
    [("lock", {}), ("unlock", {}), ("unlock", {"minutes": 30}), ("add_minutes", {"minutes": 15})],
)
def test_f4_2_contract_agent_accepts_server_command(tmp_path: Path, kind: str, args: dict[str, int]) -> None:
    verifier, _ = _agent_verifier(tmp_path)
    verdict = verifier.check(_signer().sign(_record(kind=kind, args=args)))
    assert isinstance(verdict, CommandAccepted), verdict
    assert verdict.command.actor_display == "Mẹ"


def test_f4_2_contract_agent_accepts_the_nudge(tmp_path: Path) -> None:
    verifier, _ = _agent_verifier(tmp_path)
    assert isinstance(verifier.check(_signer().sign_system("refresh_policy", DEVICE, CHILD, NOW)), CommandAccepted)


def test_f4_2_contract_agent_refuses_a_command_for_another_child(tmp_path: Path) -> None:
    verifier, _ = _agent_verifier(tmp_path, child_id=uuid.uuid4())
    verdict = verifier.check(_signer().sign(_record()))
    assert isinstance(verdict, CommandRejected) and verdict.code == "wrong_child"


def test_f4_2_contract_tampered_command_is_refused(tmp_path: Path) -> None:
    verifier, _ = _agent_verifier(tmp_path)
    env = _signer().sign(_record(kind="add_minutes", args={"minutes": 15}))
    env.body["args"] = {"minutes": 240}
    verdict = verifier.check(env)
    assert isinstance(verdict, CommandRejected) and verdict.code == "bad_signature"


def test_f4_2_contract_ack_body() -> None:
    """The agent's ``acknowledge`` writes exactly ``json.dumps({"result", "code"})`` (connected_wiring.py)."""
    sent = json.dumps({"result": "rejected", "code": "gate_closed"}).encode("utf-8")
    ack = CommandAck.model_validate_json(sent)
    assert (ack.result, ack.code) == ("rejected", "gate_closed")


# ---- NT3, T-048: the decision of a child request -------------------------------------------------
def test_nt3_contract_today_agent_handles_new_commands(tmp_path: Path) -> None:
    """``request_decided`` parses and verifies but today's registry answers ``unknown_kind``;
    an ``add_minutes`` that names its request is accepted with its minutes unchanged."""
    verifier, _ = _agent_verifier(tmp_path)
    request_id = str(uuid.uuid4())
    decided = _record(
        kind=REQUEST_DECIDED, args={"request_id": request_id, "decision": "rejected", "reason_code": "by_parent"}
    )
    env = _signer().sign(decided)
    body = CommandBody.model_validate(verify({KID: KEY.public_key()}, env))
    assert (body.args.request_id, body.args.decision, body.args.reason_code) == (request_id, "rejected", "by_parent")
    verdict = verifier.check(env)
    assert isinstance(verdict, CommandRejected) and verdict.code == "unknown_kind"

    grant = verifier.check(_signer().sign(_record(args={"minutes": 15, "request_id": request_id})))
    assert isinstance(grant, CommandAccepted), grant
    assert (grant.command.args.minutes, grant.command.args.request_id) == (15, request_id)


# ---- deprovision (T-094): rebuilt from the removal row, same bytes until it expires -------------


def test_f4_1_sign_removal_is_deterministic_and_validates() -> None:
    cmd_id = uuid.uuid4()
    first = _signer().sign_removal(DEVICE, CHILD, cmd_id, NOW)
    assert first.model_dump_json() == _signer().sign_removal(DEVICE, CHILD, cmd_id, NOW).model_dump_json()
    assert first.body == {
        "cmd_id": str(cmd_id),
        "device_id": str(DEVICE),
        "child_id": str(CHILD),
        "kind": "deprovision",
        "args": {},
        "issued_at": "2026-12-19T10:00:00Z",
        "not_after": "2026-12-19T10:05:00Z",
    }  # no actor_display: a system command
    body = CommandBody.model_validate(verify({KID: KEY.public_key()}, first))
    assert (body.kind, body.child_id) == (DEPROVISION, str(CHILD))


def test_f4_1_contract_agent_accepts_deprovision_once_it_knows_the_kind(tmp_path: Path) -> None:
    clock = FakeClock()
    trusted = TrustedTime(clock)
    trusted.sync(NOW)
    verifier = CommandVerifier(
        {KID: KEY.public_key()},
        device_id=str(DEVICE),
        trusted_time=trusted,
        seen=SeenCommands(tmp_path / "seen.json", trusted.now),
        knows_kind={*COMMAND_KINDS, *SYSTEM_COMMAND_KINDS}.__contains__,
        child_id=str(CHILD),
    )
    assert isinstance(verifier.check(_signer().sign_removal(DEVICE, CHILD, uuid.uuid4(), NOW)), CommandAccepted)


def test_f4_1_contract_agent_without_the_kind_reports_unknown_kind(tmp_path: Path) -> None:
    """Today's agent (no `deprovision` yet, SV-Client's follow-up) erases nothing and says so: D3 waits."""
    verifier, _ = _agent_verifier(tmp_path)
    verdict = verifier.check(_signer().sign_removal(DEVICE, CHILD, uuid.uuid4(), NOW))
    assert isinstance(verdict, CommandRejected)
    assert (verdict.code, verdict.report) == ("unknown_kind", True)


# ---- purge (T-046): re-signed from the history_purge row like deprovision -----------------------


def test_f3_4_purge_body_signed_fields() -> None:
    cmd_id = uuid.uuid4()
    first = _signer().sign_row("purge", DEVICE, CHILD, cmd_id, NOW)
    assert first.model_dump_json() == _signer().sign_row("purge", DEVICE, CHILD, cmd_id, NOW).model_dump_json()
    assert first.body == {
        "cmd_id": str(cmd_id),
        "device_id": str(DEVICE),
        "child_id": str(CHILD),
        "kind": "purge",
        "args": {},
        "issued_at": "2026-12-19T10:00:00Z",
        "not_after": "2026-12-19T10:05:00Z",
    }  # no actor_display; 5 minutes, far under the agent's 24 h MAX_LIFETIME


def test_f3_4_contract_agent_accepts_purge(tmp_path: Path) -> None:
    verifier, _ = _agent_verifier(tmp_path)
    assert isinstance(verifier.check(_signer().sign_row("purge", DEVICE, CHILD, uuid.uuid4(), NOW)), CommandAccepted)
