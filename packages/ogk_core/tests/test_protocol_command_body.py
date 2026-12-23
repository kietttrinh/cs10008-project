"""Wire models of an urgent command (F4.2, T-044): the body the server signs and the agent's ack."""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from ogk_core.protocol.messages import COMMAND_KINDS, REQUEST_DECIDED, CommandAck, CommandArgs, CommandBody
from pydantic import ValidationError

CMD = str(uuid.uuid4())
DEVICE = str(uuid.uuid4())
CHILD = str(uuid.uuid4())


def _body(**changes: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "cmd_id": CMD,
        "device_id": DEVICE,
        "child_id": CHILD,
        "kind": "lock",
        "args": {},
        "issued_at": "2026-12-19T10:00:00Z",
        "not_after": "2026-12-19T10:05:00Z",
    }
    body.update(changes)
    return body


def test_f4_2_command_kinds_are_the_five_known() -> None:
    assert COMMAND_KINDS == ("lock", "unlock", "add_minutes", "refresh_policy", "purge")


@pytest.mark.parametrize(
    ("kind", "args"),
    [
        ("lock", {}),
        ("unlock", {}),
        ("unlock", {"minutes": 30}),
        ("add_minutes", {"minutes": 15}),
        ("refresh_policy", {}),
    ],
)
def test_f4_2_command_body_valid(kind: str, args: dict[str, int]) -> None:
    assert CommandBody.model_validate(_body(kind=kind, args=args)).kind == kind


def _without_child(**changes: Any) -> dict[str, Any]:
    body = _body(**changes)
    del body["child_id"]
    return body


def test_f4_2_command_body_actor_is_optional() -> None:
    plain = CommandBody.model_validate(_body())
    assert (plain.child_id, plain.actor_display) == (CHILD, None)
    full = CommandBody.model_validate(_body(actor_display="Mẹ"))
    assert full.actor_display == "Mẹ"


@pytest.mark.parametrize(("kind", "args"), [("lock", {}), ("unlock", {}), ("add_minutes", {"minutes": 5})])
def test_f4_2_parent_command_requires_child_id(kind: str, args: dict[str, int]) -> None:
    """T-084: a PC with several profiles must know whose screen a parent's command is for (review #123)."""
    with pytest.raises(ValidationError, match="child_id_required"):
        CommandBody.model_validate(_without_child(kind=kind, args=args))


@pytest.mark.parametrize("kind", ["refresh_policy", "purge", "reboot_now"])
def test_f4_2_device_wide_command_may_omit_child_id(kind: str) -> None:
    assert CommandBody.model_validate(_without_child(kind=kind)).child_id is None


@pytest.mark.parametrize(
    "changes",
    [
        {"child_id": "not-a-uuid"},
        {"actor_display": ""},
        {"actor_display": "   "},
        {"actor_display": "x" * 65},
        {"extra": 1},
        {"cmd_id": CMD.replace("-", "")},
        {"issued_at": "2026-12-19T10:00:00"},
        {"issued_at": 0},
        {"kind": "Lock"},
        {"kind": "add_minutes"},  # minutes required
        {"kind": "lock", "args": {"minutes": 5}},
        {"kind": "add_minutes", "args": {"minutes": 0}},
        {"kind": "add_minutes", "args": {"minutes": 241}},
        {"kind": "add_minutes", "args": {"minutes": "15"}},
        {"kind": "add_minutes", "args": {"minutes": True}},
        {"kind": "unlock", "args": {"minutes": None}},
    ],
)
def test_f4_2_command_body_refused(changes: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        CommandBody.model_validate(_body(**changes))


def test_f4_2_command_body_unknown_but_well_formed_kind_parses() -> None:
    assert CommandBody.model_validate(_body(kind="reboot_now")).kind == "reboot_now"


def test_f4_2_command_args_are_strict() -> None:
    assert CommandArgs.model_validate({}).minutes is None
    with pytest.raises(ValidationError):
        CommandArgs.model_validate({"minutes": 5, "x": 1})


def test_f4_2_command_ack_model() -> None:
    assert CommandAck.model_validate({"result": "done", "code": ""}).result == "done"
    assert CommandAck.model_validate({"result": "rejected", "code": "gate_closed"}).code == "gate_closed"
    for bad in (
        {"result": "ok", "code": ""},
        {"result": "done", "code": "Gate"},
        {"result": "done", "code": "a" * 33},
        {"result": "done", "code": "", "extra": 1},
        {"result": "done"},
    ):
        with pytest.raises(ValidationError):
            CommandAck.model_validate(bad)


# ---- NT3, T-048: the decision of a child request ------------------------------------------------
REQ = str(uuid.uuid4())


def test_nt3_request_decided_is_outside_the_agent_kinds() -> None:
    """Server-made until the agent's registry knows it (spec T-048 D6); then SV-Client moves it."""
    assert REQUEST_DECIDED == "request_decided"
    assert REQUEST_DECIDED not in COMMAND_KINDS


@pytest.mark.parametrize(
    "args",
    [
        {"request_id": REQ, "decision": "approved"},
        {"request_id": REQ, "decision": "rejected", "reason_code": "by_parent"},
        {"request_id": REQ, "decision": "rejected", "reason_code": "not_delivered"},
    ],
)
def test_nt3_request_decided_args_valid(args: dict[str, str]) -> None:
    body = CommandBody.model_validate(_body(kind=REQUEST_DECIDED, args=args))
    assert (body.args.request_id, body.args.decision) == (REQ, args["decision"])


def test_nt3_add_minutes_may_carry_request_id() -> None:
    body = CommandBody.model_validate(_body(kind="add_minutes", args={"minutes": 15, "request_id": REQ}))
    assert (body.args.minutes, body.args.request_id) == (15, REQ)


@pytest.mark.parametrize(
    ("changes", "code"),
    [
        ({"kind": REQUEST_DECIDED, "args": {"decision": "approved"}}, "request_id_required"),
        ({"kind": REQUEST_DECIDED, "args": {"request_id": REQ}}, "decision_required"),
        ({"kind": REQUEST_DECIDED, "args": {"request_id": REQ, "decision": "approved", "minutes": 5}}, "minutes_not"),
        ({"kind": "lock", "args": {"request_id": REQ}}, "request_id_not_allowed"),
        ({"kind": "unlock", "args": {"minutes": 5, "request_id": REQ}}, "request_id_not_allowed"),
        ({"kind": "add_minutes", "args": {"minutes": 5, "decision": "approved"}}, "decision_not_allowed"),
        ({"kind": "add_minutes", "args": {"minutes": 5, "reason_code": "by_parent"}}, "decision_not_allowed"),
    ],
)
def test_nt3_request_decided_args_rules(changes: dict[str, Any], code: str) -> None:
    with pytest.raises(ValidationError, match=code):
        CommandBody.model_validate(_body(**changes))


@pytest.mark.parametrize(
    "args",
    [
        {"request_id": REQ, "decision": "maybe"},
        {"request_id": "r1", "decision": "approved"},
        {"request_id": REQ, "decision": "rejected", "reason_code": "Expired"},
        {"request_id": REQ, "decision": "rejected", "reason_code": "a" * 33},
        {"request_id": REQ, "decision": "rejected", "reason_code": ""},
        {"request_id": REQ, "decision": None},
        {"request_id": None, "decision": "approved"},
        {"request_id": REQ, "decision": "approved", "reason_code": None},
    ],
)
def test_nt3_request_decided_args_refused(args: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        CommandBody.model_validate(_body(kind=REQUEST_DECIDED, args=args))


def test_nt3_request_decided_needs_child_id() -> None:
    with pytest.raises(ValidationError, match="child_id_required"):
        CommandBody.model_validate(
            _without_child(kind=REQUEST_DECIDED, args={"request_id": REQ, "decision": "approved"})
        )


# ---- deprovision: a kind only the server creates (T-094, spec T-084 §3.10) ----------------------


def test_f4_1_system_command_kinds() -> None:
    from ogk_core.protocol.messages import DEPROVISION, SYSTEM_COMMAND_KINDS

    assert SYSTEM_COMMAND_KINDS == (DEPROVISION,) == ("deprovision",)
    assert DEPROVISION not in COMMAND_KINDS  # never stored in `command`, never sent by a parent


def test_f4_1_deprovision_body_validates() -> None:
    body = CommandBody.model_validate(_body(kind="deprovision"))
    assert (body.kind, body.child_id, body.args.minutes, body.actor_display) == ("deprovision", CHILD, None, None)


@pytest.mark.parametrize(
    ("changes", "error"),
    [({"child_id": None}, "child_id_required"), ({"args": {"minutes": 5}}, "minutes_not_allowed")],
)
def test_f4_1_deprovision_names_one_child_and_takes_no_minutes(changes: dict[str, Any], error: str) -> None:
    with pytest.raises(ValidationError, match=error):
        CommandBody.model_validate(_body(kind="deprovision", **changes))
