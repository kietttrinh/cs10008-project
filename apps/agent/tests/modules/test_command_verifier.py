"""CommandVerifier: every way an urgent command can be refused, and the order of the checks.

Owner: SV-Client · Task: T-045
"""

from __future__ import annotations

import base64
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from hypothesis import given, settings
from hypothesis import strategies as st
from ogk_agent.modules.command_verifier import CommandAccepted, CommandRejected, CommandVerifier
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.store.seen_commands import SeenCommands
from ogk_core.crypto.signing import sign
from ogk_core.domain.clock import TrustedTime
from ogk_core.protocol.messages import SignedEnvelope

SK = Ed25519PrivateKey.generate()
KID = "srv-test"
DEVICE = "0192f0c4-7a1e-4c3b-9a55-1f2e3d4c5b6a"
OTHER_DEVICE = "0192f0c4-7a1e-4c3b-9a55-000000000000"
CHILD = "0192f0c4-7a1e-4c3b-9a55-0000000000c1"
OTHER_CHILD = "0192f0c4-7a1e-4c3b-9a55-0000000000c2"
CMD = "0192f0d1-0000-4000-8000-000000000001"
KINDS = frozenset({"lock", "unlock", "add_minutes", "refresh_policy", "purge"})


class Rig:
    """One verifier with a fake clock and a real seen store in a temp folder."""

    def __init__(self, folder: Path, *, synced: bool = True) -> None:
        self.clock = FakeClock()
        self.trusted = TrustedTime(self.clock)
        if synced:
            self.trusted.sync(self.clock.wall())
        self.seen = SeenCommands(folder / "seen_commands.json", self.trusted.now)
        self.verifier = CommandVerifier(
            {KID: SK.public_key()},
            device_id=DEVICE,
            trusted_time=self.trusted,
            seen=self.seen,
            knows_kind=KINDS.__contains__,
            child_id=CHILD,
        )

    def now(self) -> datetime:
        return self.trusted.now()

    def body(self, **changes: Any) -> dict[str, Any]:
        base: dict[str, Any] = {
            "cmd_id": CMD,
            "device_id": DEVICE,
            "child_id": CHILD,
            "kind": "lock",
            "args": {},
            "issued_at": self.now().isoformat(),
            "not_after": (self.now() + timedelta(minutes=5)).isoformat(),
        }
        return {**base, **changes}

    def check(self, body: dict[str, Any] | None = None, kid: str = KID) -> CommandAccepted | CommandRejected:
        return self.verifier.check(sign(SK, self.body() if body is None else body, kid))


@pytest.fixture
def rig(tmp_path: Path) -> Rig:
    return Rig(tmp_path)


def _code(verdict: CommandAccepted | CommandRejected) -> str:
    assert isinstance(verdict, CommandRejected)
    return verdict.code


def test_f4_2_command_bad_sig_ignored(rig: Rig) -> None:
    envelope = sign(SK, rig.body(), KID)
    edited = envelope.model_copy(update={"body": {**envelope.body, "kind": "unlock"}})
    assert rig.verifier.check(edited) == CommandRejected("bad_signature")
    raw = bytearray(base64.b64decode(envelope.sig))
    raw[0] ^= 0x01
    forged = envelope.model_copy(update={"sig": base64.b64encode(bytes(raw)).decode()})
    assert rig.verifier.check(forged) == CommandRejected("bad_signature")
    stranger = sign(Ed25519PrivateKey.generate(), rig.body(), KID)
    assert rig.verifier.check(stranger) == CommandRejected("bad_signature")


def test_f4_2_command_garbage_signature_ignored(rig: Rig) -> None:
    envelope = SignedEnvelope(body=rig.body(), kid=KID, sig="not base64 !!!")
    assert rig.verifier.check(envelope) == CommandRejected("bad_signature")


def test_f4_2_command_float_in_body_is_not_trusted(rig: Rig) -> None:
    envelope = SignedEnvelope(body={**rig.body(), "args": {"minutes": 1.5}}, kid=KID, sig="AAAA")
    assert rig.verifier.check(envelope) == CommandRejected("bad_signature")


def test_f4_2_command_unknown_kid_ignored(rig: Rig) -> None:
    assert rig.check(kid="attacker-key") == CommandRejected("unknown_kid")


def test_f4_2_unverified_body_is_never_used(rig: Rig) -> None:
    """A wrong device, an old date and a bad shape must stay invisible behind a bad signature."""
    body = rig.body(device_id=OTHER_DEVICE, not_after="2000-01-01T00:00:00Z", extra="x")
    envelope = sign(Ed25519PrivateKey.generate(), body, KID)
    verdict = rig.verifier.check(envelope)
    assert verdict == CommandRejected("bad_signature", cmd_id=None, report=False)


@pytest.mark.parametrize(
    "changes",
    [
        {"extra": "field"},
        {"cmd_id": "not-a-uuid"},
        {"cmd_id": 7},
        {"cmd_id": None},
        {"cmd_id": CMD.replace("-", "")},
        {"cmd_id": "{" + CMD + "}"},
        {"cmd_id": "urn:uuid:" + CMD},
        {"issued_at": "1790000000"},
        {"issued_at": "2026-10-27 09:00:00+00:00"},
        {"device_id": "x" * 200},
        {"kind": ""},
        {"kind": "x" * 33},
        {"kind": "lock now"},
        {"kind": 3},
        {"args": []},
        {"args": None},
        {"args": {"seconds": 5}},
        {"issued_at": 1_790_000_000},
        {"issued_at": "2026-10-27T09:00:00"},
        {"issued_at": "yesterday"},
        {"not_after": "2026-13-45T09:00:00Z"},
        {"not_after": "2026-10-27"},
        {"not_after": "2026-10-27T09:05:00+99:00"},
    ],
)
def test_f4_2_command_malformed_body_ignored(rig: Rig, changes: dict[str, Any]) -> None:
    assert rig.check(rig.body(**changes)) == CommandRejected("malformed")


@pytest.mark.parametrize("missing", ["cmd_id", "device_id", "kind", "args", "issued_at", "not_after"])
def test_f4_2_command_missing_field_ignored(rig: Rig, missing: str) -> None:
    body = rig.body()
    del body[missing]
    assert _code(rig.check(body)) == "malformed"


@pytest.mark.parametrize("minutes", [0, -5, 241, 100_000, True, "15", None])
def test_f4_2_add_minutes_out_of_range_ignored(rig: Rig, minutes: object) -> None:
    for kind in ("add_minutes", "unlock"):
        assert _code(rig.check(rig.body(kind=kind, args={"minutes": minutes}))) == "malformed"


def test_f4_2_add_minutes_needs_minutes(rig: Rig) -> None:
    assert _code(rig.check(rig.body(kind="add_minutes", args={}))) == "malformed"


@pytest.mark.parametrize("kind", ["lock", "refresh_policy", "purge"])
def test_f4_2_args_refused_for_kinds_without_args(rig: Rig, kind: str) -> None:
    assert _code(rig.check(rig.body(kind=kind, args={"minutes": 5}))) == "malformed"


def test_f4_2_command_wrong_device_ignored(rig: Rig) -> None:
    assert rig.check(rig.body(device_id=OTHER_DEVICE)) == CommandRejected("wrong_device")


def test_f4_2_command_wrong_child_reported(rig: Rig) -> None:
    assert rig.check(rig.body(child_id=OTHER_CHILD)) == CommandRejected("wrong_child", cmd_id=CMD, report=True)


def test_f4_2_command_own_child_accepted_and_device_wide_may_omit_it(rig: Rig) -> None:
    assert isinstance(rig.check(rig.body(child_id=CHILD, actor_display="Mẹ")), CommandAccepted)
    no_child = rig.body(cmd_id="0192f0d1-0000-4000-8000-000000000002", kind="refresh_policy")
    del no_child["child_id"]
    assert isinstance(rig.check(no_child), CommandAccepted)


@pytest.mark.parametrize("kind", ["lock", "unlock", "add_minutes"])
def test_f4_2_parent_command_without_child_is_malformed(rig: Rig, kind: str) -> None:
    """T-084: a parent's command names its child (review #123, item 5)."""
    body = rig.body(kind=kind, args={"minutes": 5} if kind == "add_minutes" else {})
    del body["child_id"]
    assert rig.check(body) == CommandRejected("malformed")


def test_f4_2_command_refused_before_server_time_is_known(tmp_path: Path) -> None:
    """Before the first server sync, a rolled-back PC clock must not let commands pass."""
    rig = Rig(tmp_path, synced=False)
    valid = rig.body()
    # Signature, shape and device checks still run before the time check.
    assert rig.check(rig.body(device_id=OTHER_DEVICE)) == CommandRejected("wrong_device")
    assert rig.check(valid) == CommandRejected("time_unknown", cmd_id=CMD, report=False)
    rig.trusted.sync(rig.clock.wall())
    assert isinstance(rig.check(valid), CommandAccepted)


@pytest.mark.parametrize("late_by", [timedelta(0), timedelta(seconds=1), timedelta(days=30)])
def test_f4_2_command_expired_ignored(rig: Rig, late_by: timedelta) -> None:
    verdict = rig.check(rig.body(not_after=(rig.now() - late_by).isoformat()))
    assert verdict == CommandRejected("expired", cmd_id=CMD, report=True)


def test_f4_2_expiry_uses_trusted_time_not_the_wall_clock(rig: Rig) -> None:
    """A child who sets the Windows clock back must not revive an old command."""
    body = rig.body()
    rig.clock.advance(600)
    rig.clock.w -= timedelta(days=2)
    assert _code(rig.check(body)) == "expired"


def test_f4_2_executed_command_that_expired_is_not_reported_again(rig: Rig) -> None:
    body = rig.body()
    rig.seen.record(CMD, rig.now() + timedelta(minutes=5))
    rig.clock.advance(600)
    assert rig.check(body) == CommandRejected("expired", cmd_id=CMD, report=False)


def test_f4_2_command_lifetime_over_24h_refused(rig: Rig) -> None:
    too_far = (rig.now() + timedelta(hours=24, seconds=1)).isoformat()
    assert rig.check(rig.body(not_after=too_far)) == CommandRejected("malformed", cmd_id=CMD, report=True)
    limit = (rig.now() + timedelta(hours=24)).isoformat()
    assert isinstance(rig.check(rig.body(not_after=limit)), CommandAccepted)


def test_f4_2_command_replay_ignored(rig: Rig) -> None:
    rig.seen.record(CMD, rig.now() + timedelta(minutes=5))
    assert rig.check() == CommandRejected("replay", cmd_id=CMD, report=False)
    assert _code(rig.check(rig.body(cmd_id=CMD.upper()))) == "replay"


def test_f4_2_command_unknown_kind_ignored(rig: Rig) -> None:
    verdict = rig.check(rig.body(kind="shutdown_now"))
    assert verdict == CommandRejected("unknown_kind", cmd_id=CMD, report=True)


@pytest.mark.parametrize(
    ("changes", "code"),
    [
        ({"device_id": OTHER_DEVICE, "extra": 1}, "malformed"),
        ({"device_id": OTHER_DEVICE, "not_after": "2000-01-01T00:00:00Z"}, "wrong_device"),
        ({"not_after": "2000-01-01T00:00:00Z", "kind": "dance"}, "expired"),
        ({"kind": "dance"}, "replay"),
    ],
)
def test_f4_2_check_order(rig: Rig, changes: dict[str, Any], code: str) -> None:
    rig.seen.record(CMD, rig.now() + timedelta(minutes=5))
    assert _code(rig.check(rig.body(**changes))) == code


@pytest.mark.parametrize(
    ("kind", "args"),
    [
        ("lock", {}),
        ("unlock", {}),
        ("unlock", {"minutes": 1}),
        ("add_minutes", {"minutes": 240}),
        ("refresh_policy", {}),
        ("purge", {}),
    ],
)
def test_f4_2_valid_command_accepted(rig: Rig, kind: str, args: dict[str, int]) -> None:
    verdict = rig.check(rig.body(kind=kind, args=args))
    assert isinstance(verdict, CommandAccepted)
    command = verdict.command
    assert (command.cmd_id, command.kind, command.args.minutes) == (CMD, kind, args.get("minutes"))


def test_f4_2_zulu_and_offset_times_accepted(rig: Rig) -> None:
    body = rig.body(issued_at="2026-10-27T16:00:00+07:00", not_after="2026-10-27T09:05:00Z")
    assert isinstance(rig.check(body), CommandAccepted)


def test_f4_2_check_does_not_record(rig: Rig) -> None:
    """Recording is the job of the intake, right before it publishes."""
    assert isinstance(rig.check(), CommandAccepted)
    assert isinstance(rig.check(), CommandAccepted)


def test_f4_2_check_never_raises(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_args: object) -> bool:
        raise RuntimeError("broken store")

    monkeypatch.setattr(rig.seen, "is_used", boom)
    assert rig.check() == CommandRejected("malformed")


_json = st.recursive(
    st.none() | st.booleans() | st.integers() | st.text(max_size=20),
    lambda inner: st.lists(inner, max_size=3) | st.dictionaries(st.text(max_size=8), inner, max_size=3),
    max_leaves=8,
)


@settings(max_examples=60, deadline=None)
@given(field=st.sampled_from(["cmd_id", "device_id", "kind", "args", "issued_at", "not_after"]), value=_json)
def test_f4_2_hostile_signed_values_never_crash(
    tmp_path_factory: pytest.TempPathFactory, field: str, value: object
) -> None:
    rig = Rig(tmp_path_factory.mktemp("fuzz"))
    assert isinstance(rig.check(rig.body(**{field: value})), (CommandAccepted, CommandRejected))


def test_t084_an_executed_command_is_a_replay_after_its_child_left(rig: Rig) -> None:
    rig.seen.record(CMD, rig.now() + timedelta(minutes=5))
    rig.verifier._bound_children = frozenset  # the child was removed since
    assert rig.check() == CommandRejected("replay", cmd_id=CMD, report=False)
