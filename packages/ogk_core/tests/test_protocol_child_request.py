"""Wire models of a child request (NT3, T-048): the agent's `POST /requests` body and the server's reply."""

from __future__ import annotations

import json
import uuid
from typing import Any

import pytest
from ogk_core.protocol.messages import ChildRequestReply, ChildRequestUpload, is_request_subject
from pydantic import ValidationError

EID = str(uuid.uuid4())
CHILD = str(uuid.uuid4())


def _more_time(**changes: Any) -> dict[str, Any]:
    body: dict[str, Any] = {"eid": EID, "child_id": CHILD, "kind": "more_time", "minutes": 15, "reason": "homework"}
    body.update(changes)
    return body


def _wrong_block(**changes: Any) -> dict[str, Any]:
    body: dict[str, Any] = {"eid": EID, "child_id": CHILD, "kind": "wrong_block", "subject": "games.example"}
    body.update(changes)
    return body


def test_nt3_post_request_body_more_time_valid() -> None:
    req = ChildRequestUpload.model_validate_json(json.dumps(_more_time()))
    assert (req.kind, req.minutes, req.reason, req.subject) == ("more_time", 15, "homework", None)


def test_nt3_post_request_body_wrong_block_valid() -> None:
    req = ChildRequestUpload.model_validate_json(json.dumps(_wrong_block()))
    assert (req.kind, req.subject, req.minutes, req.reason) == ("wrong_block", "games.example", None, None)


def test_nt3_post_request_body_is_what_the_agent_sends() -> None:
    """The exact bytes of T-100 `request_body` (fields that do not apply are left out)."""
    sent = b'{"eid":"%s","child_id":"%s","kind":"more_time","minutes":120,"reason":"other"}' % (
        EID.encode(),
        CHILD.encode(),
    )
    assert ChildRequestUpload.model_validate_json(sent).minutes == 120


@pytest.mark.parametrize(
    "body",
    [
        _more_time(minutes=0),
        _more_time(minutes=241),
        _more_time(minutes="15"),
        _more_time(minutes=15.0),
        _more_time(minutes=True),
        _more_time(reason="bored"),
        _more_time(subject="games.example"),
        _more_time(minutes=None),
        _more_time(reason=None),
        {k: v for k, v in _more_time().items() if k != "minutes"},
        {k: v for k, v in _more_time().items() if k != "reason"},
        _wrong_block(minutes=5),
        _wrong_block(reason="homework"),
        _wrong_block(subject=None),
        {k: v for k, v in _wrong_block().items() if k != "subject"},
        _more_time(kind="unlock"),
        _more_time(extra=1),
        _more_time(eid="not-a-uuid"),
        _more_time(child_id="{" + CHILD + "}"),
        _more_time(device_id=str(uuid.uuid4())),
    ],
)
def test_nt3_post_request_body_rules(body: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        ChildRequestUpload.model_validate_json(json.dumps(body))


@pytest.mark.parametrize(
    "subject",
    [
        "games.example",
        "www.games.example",
        "a.b",
        "xn--bcher-kva.example",
        "game.exe",
        "Game-1_x.EXE",
        "x" * 249 + ".exe",
    ],
)
def test_nt3_wrong_block_subject_is_host_or_exe(subject: str) -> None:
    assert is_request_subject(subject)
    assert ChildRequestUpload.model_validate(_wrong_block(subject=subject)).subject == subject


@pytest.mark.parametrize(
    "subject",
    [
        "",
        "localhost",
        "Games.example",
        "games.example.",
        "https://games.example",
        "games.example/path",
        "games.example:443",
        "user@games.example",
        "games example",
        "C:\\Games\\game.exe",
        "game .exe",
        ".exe",
        "gämes.example",
        "games.example\n",
        "-games.example",
        "x" * 250 + ".exe",
        "a." * 126 + "ab",
        "I think this was blocked by mistake",
    ],
)
def test_nt3_wrong_block_subject_refuses_urls_and_text(subject: str) -> None:
    assert not is_request_subject(subject)
    with pytest.raises(ValidationError):
        ChildRequestUpload.model_validate(_wrong_block(subject=subject))


def test_nt3_reply_leaves_out_fields_not_set() -> None:
    assert ChildRequestReply(status="pending").wire() == {"status": "pending"}
    assert ChildRequestReply(status="approved", minutes=15).wire() == {"status": "approved", "minutes": 15}
    assert ChildRequestReply(status="rejected", reason_code="expired").wire() == {
        "status": "rejected",
        "reason_code": "expired",
    }
